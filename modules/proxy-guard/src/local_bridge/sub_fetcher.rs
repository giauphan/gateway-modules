//! SSRF-Protected Clash Subscription Downloader (`User-Agent: Clash/1.18.0`) and
//! Pure-Rust `.zip` Mihomo Backup Extractor (`config.yaml` + `clash-rules/*`).

use super::DEFAULT_CLASH_SUB_USER_AGENT;
use crate::proxy_server::probe::validate_probe_target_url;
use crate::proxy_server::upstream_stream::UpstreamStream;
use crate::proxy_server::utils::{
    find_header_end, is_chunked_transfer_encoding, is_private_or_restricted, resolve_cached_addrs,
};
use flate2::read::{DeflateDecoder, GzDecoder};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Component, Path};
use std::time::Duration;

const MAX_SUBSCRIPTION_BYTES: usize = 4 * 1024 * 1024;
const MAX_ZIP_UNPACKED_BYTES: usize = 32 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;

fn parse_status_and_headers(raw_head: &[u8]) -> Result<(u16, Vec<(String, String)>), String> {
    let text = std::str::from_utf8(raw_head)
        .map_err(|_| "Subscription response contained invalid UTF-8 headers".to_string())?;
    let mut lines = text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "Empty HTTP response from subscription server".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Malformed HTTP status line: {status_line}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok((status_code, headers))
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).unwrap_or("");
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 || pos + chunk_len > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    if out.is_empty() {
        raw.to_vec()
    } else {
        out
    }
}

/// Downloads a Clash / Mihomo YAML subscription URL directly with `User-Agent: Clash/1.18.0`
/// (or custom `user_agent`) and strict SSRF protection on both initial and redirect targets.
pub fn fetch_clash_subscription_yaml(
    initial_url: &str,
    user_agent: Option<&str>,
    timeout_secs: u64,
) -> Result<String, String> {
    let ua = user_agent
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control()))
        .unwrap_or(DEFAULT_CLASH_SUB_USER_AGENT);
    let timeout = Duration::from_secs(timeout_secs.clamp(3, 30));
    let mut current_url = initial_url.trim().to_string();

    for _hop in 0..=MAX_REDIRECTS {
        let (is_https, host, port, path_and_query) = validate_probe_target_url(&current_url)?;
        let host_clean = host.trim().trim_matches(['[', ']']);
        let addr_str = if host_clean.contains(':') {
            format!("[{host_clean}]:{port}")
        } else {
            format!("{host_clean}:{port}")
        };
        let addrs = resolve_cached_addrs(&addr_str)
            .ok_or_else(|| format!("Failed to resolve subscription host '{host}'"))?;
        let safe_addr = addrs
            .into_iter()
            .find(|a| !is_private_or_restricted(&a.ip()))
            .ok_or_else(|| {
                format!("Subscription host '{host}' resolved to restricted IP (SSRF blocked)")
            })?;

        let tcp = TcpStream::connect_timeout(&safe_addr, timeout)
            .map_err(|e| format!("Failed to connect to subscription '{host}:{port}': {e}"))?;
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));

        let mut stream = if is_https {
            UpstreamStream::connect_tls(tcp, host_clean)?
        } else {
            UpstreamStream::Plain(tcp)
        };

        let host_hdr = if (is_https && port == 443) || (!is_https && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| format!("Failed sending subscription HTTP request: {e}"))?;

        let mut raw = Vec::with_capacity(32 * 1024);
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > MAX_SUBSCRIPTION_BYTES {
                        return Err("Subscription response exceeds 4 MiB safety limit".to_string());
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                    ) && !raw.is_empty() =>
                {
                    break;
                }
                Err(e) => return Err(format!("Failed reading subscription response: {e}")),
            }
        }

        let hdr_end = find_header_end(&raw)
            .ok_or_else(|| "Invalid HTTP response (missing header terminator)".to_string())?;
        let (status, headers) = parse_status_and_headers(&raw[..hdr_end])?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = headers
                .iter()
                .find(|(k, _)| k == "location")
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| format!("HTTP {status} redirect missing Location header"))?;
            current_url = if loc.starts_with("https://") || loc.starts_with("http://") {
                loc.to_string()
            } else if loc.starts_with('/') {
                let scheme = if is_https { "https" } else { "http" };
                format!("{scheme}://{host_hdr}{loc}")
            } else {
                return Err(format!("Unsupported relative redirect Location '{loc}'"));
            };
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(format!(
                "Subscription URL returned HTTP {status} (verify token & Clash=1 flag)"
            ));
        }

        let mut body_bytes = raw[hdr_end..].to_vec();
        if is_chunked_transfer_encoding(&raw[..hdr_end]) {
            body_bytes = decode_chunked_body(&body_bytes);
        }
        let is_gzip = headers
            .iter()
            .any(|(k, v)| k == "content-encoding" && v.to_ascii_lowercase().contains("gzip"));
        if is_gzip {
            let mut decoder = GzDecoder::new(&body_bytes[..]);
            let mut unpacked = Vec::new();
            decoder
                .read_to_end(&mut unpacked)
                .map_err(|e| format!("Failed to gunzip subscription body: {e}"))?;
            if unpacked.len() > MAX_SUBSCRIPTION_BYTES {
                return Err("Decompressed subscription exceeds 4 MiB limit".to_string());
            }
            body_bytes = unpacked;
        }

        let text = String::from_utf8(body_bytes)
            .map_err(|_| "Subscription body is not valid UTF-8 YAML".to_string())?;
        return Ok(text);
    }

    Err("Subscription URL exceeded maximum redirect limit (3)".to_string())
}

/// Flexible Base64 decoder (accepts `data:...;base64,` prefix, whitespace, standard & URL-safe).
pub fn base64_decode_flexible(raw: &str) -> Result<Vec<u8>, String> {
    let payload = match raw.split_once(";base64,") {
        Some((_, b64)) => b64,
        None => raw,
    };
    let mut out = Vec::with_capacity(payload.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in payload.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("Invalid base64 character '{}'", b as char)),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn sanitize_zip_rel_path(raw_name: &str) -> Option<String> {
    let normalized = raw_name.trim().trim_start_matches('/');
    let stripped = normalized
        .strip_prefix("mihomo/")
        .unwrap_or(normalized)
        .trim_start_matches('/');
    if stripped.is_empty() || stripped.ends_with('/') {
        return None;
    }
    let mut clean_parts = Vec::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str()?;
                if s.is_empty() || s.starts_with('.') && s != ".keep" {
                    return None;
                }
                clean_parts.push(s);
            }
            _ => return None,
        }
    }
    if clean_parts.is_empty() {
        return None;
    }
    let rel = clean_parts.join("/");
    let lower = rel.to_ascii_lowercase();
    let allowed = lower == "config.yaml"
        || lower == "config.yml"
        || (lower.starts_with("clash-rules/")
            && (lower.ends_with(".txt") || lower.ends_with(".yaml") || lower.ends_with(".mrs")));
    allowed.then_some(rel)
}

/// Extracts `config.yaml` and `clash-rules/*` from an uploaded `mihomo_backup.zip` buffer
/// using pure Rust (`Stored` + `Deflate`), skipping untrusted binaries (`mihomo/mihomo`).
pub fn extract_mihomo_zip_archive(
    zip_bytes: &[u8],
    dest_dir: &Path,
) -> Result<Option<String>, String> {
    // Locate End of Central Directory (EOCD: 0x06054b50) from the tail.
    let min_eocd = 22usize;
    if zip_bytes.len() < min_eocd {
        return Err("Invalid ZIP archive (too short)".to_string());
    }
    let search_start = zip_bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for idx in (search_start..=zip_bytes.len() - min_eocd).rev() {
        if zip_bytes[idx..idx + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_pos = Some(idx);
            break;
        }
    }
    let eocd = eocd_pos.ok_or_else(|| "Invalid ZIP archive (missing EOCD header)".to_string())?;
    let cd_size = u32::from_le_bytes([
        zip_bytes[eocd + 12],
        zip_bytes[eocd + 13],
        zip_bytes[eocd + 14],
        zip_bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd + 16],
        zip_bytes[eocd + 17],
        zip_bytes[eocd + 18],
        zip_bytes[eocd + 19],
    ]) as usize;
    if cd_offset.saturating_add(cd_size) > zip_bytes.len() {
        return Err("Corrupted ZIP central directory bounds".to_string());
    }

    fs::create_dir_all(dest_dir).map_err(|e| format!("Failed to create mihomo directory: {e}"))?;

    let mut pos = cd_offset;
    let cd_end = cd_offset + cd_size;
    let mut total_unpacked = 0usize;
    let mut extracted_config_yaml: Option<String> = None;

    while pos + 46 <= cd_end {
        if zip_bytes[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let method = u16::from_le_bytes([zip_bytes[pos + 10], zip_bytes[pos + 11]]);
        let comp_size = u32::from_le_bytes([
            zip_bytes[pos + 20],
            zip_bytes[pos + 21],
            zip_bytes[pos + 22],
            zip_bytes[pos + 23],
        ]) as usize;
        let uncomp_size = u32::from_le_bytes([
            zip_bytes[pos + 24],
            zip_bytes[pos + 25],
            zip_bytes[pos + 26],
            zip_bytes[pos + 27],
        ]) as usize;
        let name_len = u16::from_le_bytes([zip_bytes[pos + 28], zip_bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([zip_bytes[pos + 30], zip_bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([zip_bytes[pos + 32], zip_bytes[pos + 33]]) as usize;
        let lfh_offset = u32::from_le_bytes([
            zip_bytes[pos + 42],
            zip_bytes[pos + 43],
            zip_bytes[pos + 44],
            zip_bytes[pos + 45],
        ]) as usize;

        let name_end = pos + 46 + name_len;
        if name_end > cd_end {
            break;
        }
        let raw_name = std::str::from_utf8(&zip_bytes[pos + 46..name_end]).unwrap_or("");
        pos = name_end + extra_len + comment_len;

        let Some(clean_rel) = sanitize_zip_rel_path(raw_name) else {
            continue;
        };
        if uncomp_size > MAX_ZIP_UNPACKED_BYTES
            || total_unpacked.saturating_add(uncomp_size) > MAX_ZIP_UNPACKED_BYTES
        {
            return Err("ZIP archive unpacked size exceeds 32 MiB limit".to_string());
        }
        if lfh_offset + 30 > zip_bytes.len()
            || zip_bytes[lfh_offset..lfh_offset + 4] != [0x50, 0x4b, 0x03, 0x04]
        {
            return Err(format!("Corrupted local file header for '{clean_rel}'"));
        }
        let lfh_name_len =
            u16::from_le_bytes([zip_bytes[lfh_offset + 26], zip_bytes[lfh_offset + 27]]) as usize;
        let lfh_extra_len =
            u16::from_le_bytes([zip_bytes[lfh_offset + 28], zip_bytes[lfh_offset + 29]]) as usize;
        let data_start = lfh_offset + 30 + lfh_name_len + lfh_extra_len;
        let data_end = data_start.saturating_add(comp_size);
        if data_end > zip_bytes.len() {
            return Err(format!("Truncated compressed data for '{clean_rel}'"));
        }

        let content = match method {
            0 => zip_bytes[data_start..data_end].to_vec(),
            8 => {
                let mut dec = DeflateDecoder::new(&zip_bytes[data_start..data_end]);
                let mut buf = Vec::with_capacity(uncomp_size.min(1024 * 1024));
                dec.read_to_end(&mut buf)
                    .map_err(|e| format!("Deflate error in '{clean_rel}': {e}"))?;
                buf
            }
            other => {
                return Err(format!(
                    "Unsupported ZIP compression method {other} on '{clean_rel}'"
                ))
            }
        };
        total_unpacked += content.len();

        let target_path = dest_dir.join(&clean_rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating '{}': {e}", parent.display()))?;
        }
        if clean_rel == "config.yaml" || clean_rel == "config.yml" {
            let text = String::from_utf8(content)
                .map_err(|_| "config.yaml in ZIP is not valid UTF-8".to_string())?;
            extracted_config_yaml = Some(text);
        } else {
            fs::write(&target_path, &content)
                .map_err(|e| format!("Failed writing '{}': {e}", target_path.display()))?;
        }
    }

    Ok(extracted_config_yaml)
}
