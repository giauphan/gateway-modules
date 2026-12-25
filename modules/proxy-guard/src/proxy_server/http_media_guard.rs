//! Layer-2 HTTP Response Media Guard, Block Status Detection, and Mock Responses.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`proxy_server`).
//! Inspects upstream HTTP status codes (`407`, `429`, `403`), media MIME headers, and binary
//! magic bytes (MP4, WebM/MKV, FLV, HLS, Ogg, ID3, MPEG-TS, including gzip-compressed payloads)
//! before piping pay-per-GB Residential bytes to the client.

use super::utils::{find_header_end, is_chunked_transfer_encoding};
use crate::domain::FilterDecision;
use crate::mock_factory::MockFactory;
use std::io::{Read, Write};
use std::net::TcpStream;

pub(super) fn send_blocked_response(client: &mut TcpStream, decision: &FilterDecision) {
    if let Some(ref mock) = decision.mock {
        if mock.content_type.starts_with("image/gif") {
            let gif_bytes = MockFactory::TRANSPARENT_GIF_BYTES;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                gif_bytes.len()
            );
            if let Err(e) = client
                .write_all(resp.as_bytes())
                .and_then(|()| client.write_all(gif_bytes))
            {
                eprintln!("[proxy-guard] Warning: Failed to write blocked GIF response: {e}");
            }
        } else {
            let extra_headers = if mock.body == MockFactory::SERVICE_WORKER_NOOP_STUB_JS {
                "Service-Worker-Allowed: /\r\nCache-Control: no-store\r\n"
            } else {
                ""
            };
            let resp = format!(
                "HTTP/1.1 {} OK\r\nContent-Type: {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                mock.status,
                mock.content_type,
                extra_headers,
                mock.body.len(),
                mock.body
            );
            if let Err(e) = client.write_all(resp.as_bytes()) {
                eprintln!("[proxy-guard] Warning: Failed to write blocked mock response: {e}");
            }
        }
    } else if let Err(e) = client.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    {
        eprintln!("[proxy-guard] Warning: Failed to write blocked 204 response: {e}");
    }
}

pub(super) fn send_heavy_media_aborted_response(client: &mut TcpStream, reason: &str) {
    let resp = format!(
        "HTTP/1.1 204 No Content\r\nX-Proxy-Guard-Blocked: {reason}\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = client
        .write_all(resp.as_bytes())
        .and_then(|()| client.flush())
    {
        eprintln!("[proxy-guard] Warning: Failed to write media-guard 204 response: {e}");
    }
}

fn parse_status_token(chunk: &[u8]) -> Option<&str> {
    let line_end = chunk
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or_else(|| chunk.len().min(128));
    let mut parts = chunk[..line_end]
        .split(|&b| b == b' ' || b == b'\t')
        .filter(|s| !s.is_empty());
    let proto = parts.next()?;
    if !proto.starts_with(b"HTTP/") {
        return None;
    }
    let code = parts.next()?;
    if code.len() == 3 && code.iter().all(u8::is_ascii_digit) {
        std::str::from_utf8(code).ok()
    } else {
        None
    }
}

pub(super) fn is_http_407_prefix(chunk: &[u8]) -> bool {
    parse_status_token(chunk) == Some("407")
}

/// Distinguishes IP rate limits (`429`) from anti-bot/fingerprint blocks (`403`) so HTTP retry
/// logic rotates on `429` but fails fast after 2 consecutive `403`s (`LEAK-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UpstreamBlockStatus {
    RateLimited429,
    Forbidden403,
}

impl UpstreamBlockStatus {
    pub(super) fn code(self) -> u16 {
        match self {
            Self::RateLimited429 => 429,
            Self::Forbidden403 => 403,
        }
    }
}

/// Detects HTTP 429 (IP rate-limit) vs 403 (Forbidden/WAF block) from an upstream HTTP status line.
pub(super) fn detect_http_block_status(chunk: &[u8]) -> Option<UpstreamBlockStatus> {
    match parse_status_token(chunk)? {
        "429" => Some(UpstreamBlockStatus::RateLimited429),
        "403" => Some(UpstreamBlockStatus::Forbidden403),
        _ => None,
    }
}

fn detect_media_magic_bytes(body: &[u8]) -> Option<&'static str> {
    if body.len() >= 8 && matches!(&body[4..8], b"ftyp" | b"moof" | b"styp") {
        return Some("blocked-mp4-magic-bytes");
    }
    if body.starts_with(b"\x1A\x45\xDF\xA3") {
        return Some("blocked-webm-mkv-magic-bytes");
    }
    if body.starts_with(b"FLV\x01") || body.starts_with(b"#EXTM3U") {
        return Some("blocked-stream-magic-bytes");
    }
    if body.starts_with(b"OggS") || body.starts_with(b"ID3") {
        return Some("blocked-audio-magic-bytes");
    }
    if body.len() >= 189 && body[0] == 0x47 && body[188] == 0x47 {
        return Some("blocked-mpegts-magic-bytes");
    }
    None
}

fn sniff_gzip_prefix(body: &[u8]) -> Vec<u8> {
    let mut decoder = flate2::read::GzDecoder::new(body);
    let mut out = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    while out.len() < 256 {
        let remaining = 256 - out.len();
        match decoder.read(&mut tmp[..remaining]) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
        }
    }
    out
}

/// Decodes up to `max_out` bytes of HTTP/1.1 chunked payload across chunk boundaries
/// without mutating wire bytes, so magic-byte / gzip sniffing detects split signatures.
fn decode_chunked_prefix(mut raw: &[u8], max_out: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_out.min(512));
    while !raw.is_empty() && out.len() < max_out {
        let Some(nl_pos) = raw.iter().position(|&b| b == b'\n') else {
            break;
        };
        let Ok(line_str) = std::str::from_utf8(&raw[..nl_pos]) else {
            break;
        };
        let size_hex = line_str
            .trim_end_matches('\r')
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        raw = &raw[nl_pos + 1..];
        if chunk_size == 0 {
            break;
        }
        let avail = raw.len().min(chunk_size);
        let take = avail.min(max_out - out.len());
        out.extend_from_slice(&raw[..take]);
        if raw.len() < chunk_size {
            break;
        }
        raw = &raw[chunk_size..];
        if raw.starts_with(b"\r\n") {
            raw = &raw[2..];
        } else if raw.starts_with(b"\n") {
            raw = &raw[1..];
        } else {
            break;
        }
    }
    out
}

/// Checks whether a lowercase `Content-Range` header value (`bytes start-end/total`,
/// `bytes start-end/*`, or `bytes */total`) declares either a total size or an individual
/// byte-range span exceeding `cap` (`R4-5`).
pub(super) fn content_range_exceeds_cap(val_lower: &str, cap: u64) -> bool {
    let rest = val_lower
        .strip_prefix("bytes")
        .map(str::trim)
        .unwrap_or(val_lower);
    let Some((range_part, total_part)) = rest.rsplit_once('/') else {
        return false;
    };
    if let Ok(total_len) = total_part.trim().parse::<u64>() {
        if total_len > cap {
            return true;
        }
    }
    if let Some((start_str, end_str)) = range_part.trim().split_once('-') {
        if let (Ok(start), Ok(end)) = (
            start_str.trim().parse::<u64>(),
            end_str.trim().parse::<u64>(),
        ) {
            if start <= end && end.saturating_sub(start).saturating_add(1) > cap {
                return true;
            }
        }
    }
    false
}

/// Layer-2 Response Media & Heavy-Payload Guard:
/// Inspects upstream HTTP response headers (`Content-Type`, `Content-Length`, `Content-Range`,
/// `Content-Encoding`) and initial body magic bytes (`ftyp`/`moof`/`styp` ISO-BMFF MP4, WebM/MKV
/// EBML, FLV, `#EXTM3U` HLS, `OggS`, `ID3`, MPEG-TS `0x47`, including gzip-compressed payloads)
/// before piping expensive pay-per-GB Residential bytes to the client.
pub(super) fn detect_heavy_media_http_response(
    initial_chunk: &[u8],
    max_body_bytes: Option<u64>,
) -> Option<&'static str> {
    let hdr_end = find_header_end(initial_chunk).unwrap_or(initial_chunk.len());
    let mut is_gzip = false;
    for raw_line in initial_chunk[..hdr_end].split(|&b| b == b'\n').skip(1) {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(&line[..colon]) else {
            continue;
        };
        let n_low = name.trim().to_ascii_lowercase();
        if !matches!(
            n_low.as_str(),
            "content-type" | "content-encoding" | "content-length" | "content-range"
        ) {
            continue;
        }
        let Ok(val) = std::str::from_utf8(&line[colon + 1..]) else {
            continue;
        };
        let v_low = val.trim().to_ascii_lowercase();
        if n_low == "content-type" {
            let mime = v_low.split(';').next().unwrap_or("").trim();
            if mime.starts_with("video/")
                || mime.starts_with("audio/")
                || matches!(
                    mime,
                    "application/mp4"
                        | "application/vnd.apple.mpegurl"
                        | "application/x-mpegurl"
                        | "audio/mpegurl"
                        | "application/dash+xml"
                )
            {
                return Some("blocked-video-audio-mime");
            }
        } else if n_low == "content-encoding" {
            if v_low
                .split(',')
                .any(|tok| matches!(tok.trim(), "gzip" | "x-gzip"))
            {
                is_gzip = true;
            }
        } else if let Some(cap) = max_body_bytes {
            if n_low == "content-length" {
                if let Ok(len) = v_low.parse::<u64>() {
                    if len > cap {
                        return Some("resi-content-length-exceeded");
                    }
                }
            } else if n_low == "content-range" && content_range_exceeds_cap(&v_low, cap) {
                return Some("resi-content-range-exceeded");
            }
        }
    }

    // Inspect initial body magic bytes if headers already finished in the first chunk.
    // For Transfer-Encoding: chunked responses, decode chunk payloads across chunk boundaries.
    if hdr_end < initial_chunk.len() {
        let raw_body = &initial_chunk[hdr_end..];
        let decoded_chunked;
        let body: &[u8] = if is_chunked_transfer_encoding(&initial_chunk[..hdr_end]) {
            decoded_chunked = decode_chunked_prefix(raw_body, 512);
            &decoded_chunked
        } else {
            raw_body
        };
        if is_gzip && body.starts_with(b"\x1f\x8b") {
            let decompressed = sniff_gzip_prefix(body);
            if let Some(reason) = detect_media_magic_bytes(&decompressed) {
                return Some(reason);
            }
        } else if let Some(reason) = detect_media_magic_bytes(body) {
            return Some(reason);
        }
    }

    None
}

/// True when `chunk` has not yet buffered enough body bytes for media magic-byte inspection
/// (fewer than 16 decoded payload bytes, and fewer than declared `Content-Length` if present),
/// so media sniffing needs one more bounded upstream read.
pub(super) fn needs_first_body_probe(chunk: &[u8], method: &str) -> bool {
    const MIN_MEDIA_SNIFF_BYTES: usize = 16;
    if method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let Some(hdr_end) = find_header_end(chunk) else {
        return false;
    };
    if !matches!(parse_status_token(chunk), Some("200" | "206")) {
        return false;
    }
    let mut declared_cl: Option<usize> = None;
    for raw_line in chunk[..hdr_end].split(|&b| b == b'\n').skip(1) {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            if let Ok(name) = std::str::from_utf8(&line[..colon]) {
                if name.trim().eq_ignore_ascii_case("content-length") {
                    if let Ok(val) = std::str::from_utf8(&line[colon + 1..]) {
                        if let Ok(n) = val.trim().parse::<usize>() {
                            declared_cl = Some(n);
                            if n == 0 {
                                return false;
                            }
                        }
                    }
                }
            }
        }
    }
    let raw_body = &chunk[hdr_end..];
    let effective_len = if is_chunked_transfer_encoding(&chunk[..hdr_end]) {
        decode_chunked_prefix(raw_body, MIN_MEDIA_SNIFF_BYTES).len()
    } else {
        raw_body.len()
    };
    let needed = declared_cl.map_or(MIN_MEDIA_SNIFF_BYTES, |cl| cl.min(MIN_MEDIA_SNIFF_BYTES));
    effective_len < needed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_server::http_stream::{
        read_initial_response_headers, DEFAULT_RESI_MAX_PAYLOAD_BYTES,
    };

    #[test]
    fn test_chunked_mp4_and_hls_magic_bytes_and_empty_reason_probe() {
        let chunked_mp4 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n20\r\n\x00\x00\x00\x18ftypisom";
        assert_eq!(
            detect_heavy_media_http_response(chunked_mp4, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-mp4-magic-bytes")
        );

        let chunked_hls = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n10\r\n#EXTM3U\n#EXT-X";
        assert_eq!(
            detect_heavy_media_http_response(chunked_hls, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-stream-magic-bytes")
        );

        let empty_reason_200 = b"HTTP/1.1 200\r\nContent-Type: application/octet-stream\r\n\r\n";
        assert!(needs_first_body_probe(empty_reason_200, "GET"));
        assert!(!needs_first_body_probe(empty_reason_200, "HEAD"));
    }

    #[test]
    fn test_app_mp4_audio_mpegts_gzip_magic_and_large_header_loop() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Cursor;

        // 1. application/mp4 MIME blocked
        let app_mp4 = b"HTTP/1.1 200 OK\r\nContent-Type: application/mp4\r\n\r\n";
        assert_eq!(
            detect_heavy_media_http_response(app_mp4, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-video-audio-mime")
        );

        // 2. Uncompressed OggS, ID3, MPEG-TS
        let ogg = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nOggS\x00\x02";
        assert_eq!(
            detect_heavy_media_http_response(ogg, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-audio-magic-bytes")
        );
        let id3 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nID3\x03\x00";
        assert_eq!(
            detect_heavy_media_http_response(id3, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-audio-magic-bytes")
        );
        let mut mpegts =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
        let mut ts_body = vec![0u8; 200];
        ts_body[0] = 0x47;
        ts_body[188] = 0x47;
        mpegts.extend_from_slice(&ts_body);
        assert_eq!(
            detect_heavy_media_http_response(&mpegts, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-mpegts-magic-bytes")
        );

        // 3. Gzip-compressed #EXTM3U detected via bounded 256-byte GzDecoder sniff
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:6.0,\nseg0.ts\n")
            .expect("write gzip");
        let gz_hls = enc.finish().expect("finish gzip");
        let mut gz_resp =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: GZip\r\n\r\n"
                .to_vec();
        gz_resp.extend_from_slice(&gz_hls);
        assert_eq!(
            detect_heavy_media_http_response(&gz_resp, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-stream-magic-bytes")
        );

        // 4. Large >4 KiB headers read in full loop up to 16 KiB so Content-Type is not bypassed
        let padding = "x".repeat(5000);
        let large_hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Security-Policy: {padding}\r\nContent-Type: video/mp4\r\n\r\nbody"
        );
        let mut cursor = Cursor::new(large_hdr.as_bytes());
        let initial = read_initial_response_headers(&mut cursor);
        assert!(initial.len() > 5000);
        assert_eq!(
            detect_heavy_media_http_response(&initial, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-video-audio-mime")
        );
    }

    #[test]
    fn test_non_utf8_reason_obs_text_short_prefix_and_split_chunked_mp4() {
        // 1. Non-UTF-8 bytes in 429 reason phrase must still be classified as RateLimited429
        let bad_reason_429 =
            b"HTTP/1.1 429 Too Many \xff\xfe Requests\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            detect_http_block_status(bad_reason_429),
            Some(UpstreamBlockStatus::RateLimited429)
        );

        // 2. Non-UTF-8 obs-text in an unrelated header must NOT hide Content-Type: video/mp4
        let obs_hdr =
            b"HTTP/1.1 200 OK\r\nX-Custom: \xff\xfe\r\nContent-Type: video/mp4\r\n\r\nbody";
        assert_eq!(
            detect_heavy_media_http_response(obs_hdr, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-video-audio-mime")
        );

        // 3. Short 5-byte MP4 prefix must still request a follow-up body probe
        let short_mp4 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1024\r\n\r\n\x00\x00\x00\x18f";
        assert!(needs_first_body_probe(short_mp4, "GET"));

        // 4. MP4 magic bytes split across two small chunked transfer payloads must be detected
        let split_chunked_mp4 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n4\r\n\x00\x00\x00\x18\r\n8\r\nftypisom\r\n0\r\n\r\n";
        assert_eq!(
            detect_heavy_media_http_response(
                split_chunked_mp4,
                Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)
            ),
            Some("blocked-mp4-magic-bytes")
        );
    }
}
