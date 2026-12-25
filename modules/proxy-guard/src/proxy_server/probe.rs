//! Live Upstream Proxy Probe Adapter.
//!
//! Clean Architecture: Infrastructure Adapter Layer (`proxy_server`).
//! Executes bounded, SSRF-safe connectivity & authentication probes through an upstream proxy
//! (`http://`, `https://`, or `socks5://`) and reports HTTP status, latency, exit IP, and exit region.

use super::probe_socks5::probe_via_socks5_proxy;
use super::upstream_stream::UpstreamStream;
use super::utils::{
    base64_encode, extract_host_port, find_header_end, is_chunked_transfer_encoding,
    is_private_or_restricted, parse_content_length, resolve_cached_addrs, split_host_port,
};
use crate::domain::{extract_exit_country_and_region_from_body, ProxyProtocol, UpstreamProxy};
use serde::Serialize;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

pub const DEFAULT_PROBE_TARGET_URL: &str = "http://api.ipify.org?format=json";
pub const AUTO_REGION_GEOIP_TARGET_URL: &str = "https://proxy.enzonic.com/api/app/v1/ip";
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 8;
pub const MAX_PROBE_TIMEOUT_SECS: u64 = 20;
pub(super) const MIN_PROBE_TIMEOUT_MS: u64 = 250;
const MAX_PROBE_RESPONSE_BYTES: usize = 8192;

#[derive(Debug, Clone, Serialize)]
pub struct ProxyProbeResult {
    pub ok: bool,
    pub proxy_id: String,
    pub proxy_url_masked: String,
    pub protocol: String,
    pub target_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub auth_error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_region: Option<String>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn validate_probe_target_url(target_url: &str) -> Result<(bool, String, u16, String), String> {
    let trimmed = target_url.trim();
    if trimmed.is_empty() {
        return Err("Target URL cannot be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Target URL contains invalid whitespace or control characters".to_string());
    }

    let rest_no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (is_https, rest) = if let Some(r) = rest_no_frag.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = rest_no_frag.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("Target URL must start with http:// or https://".to_string());
    };

    let default_port = if is_https { 443 } else { 80 };
    let host_port = extract_host_port(rest_no_frag, default_port);
    let (host, port) = split_host_port(&host_port, default_port);
    let host_clean = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if host_clean.is_empty() {
        return Err("Target URL is missing a valid host".to_string());
    }

    let host_lower = host_clean.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "metadata.google.internal"
    {
        return Err(format!(
            "Target host '{host_clean}' is blocked by SSRF protection"
        ));
    }

    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_private_or_restricted(&ip) {
            return Err(format!(
                "Target IP '{ip}' is blocked by SSRF protection (private/loopback/link-local)"
            ));
        }
    } else if let Some(addrs) = resolve_cached_addrs(&host_port) {
        if addrs.iter().any(|a| is_private_or_restricted(&a.ip())) {
            return Err(format!(
                "Target host '{host_clean}' resolves to a private/restricted IP (SSRF blocked)"
            ));
        }
    }

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let tail = &rest[authority_end..];
    let path_and_query = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };

    Ok((is_https, host.to_string(), port, path_and_query))
}

pub(super) fn connect_proxy_with_timeout(
    proxy: &UpstreamProxy,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let host_clean = proxy.host.trim().trim_matches(['[', ']']);
    let addr_str = if host_clean.contains(':') {
        format!("[{host_clean}]:{}", proxy.port)
    } else {
        format!("{host_clean}:{}", proxy.port)
    };
    let addrs = resolve_cached_addrs(&addr_str)
        .ok_or_else(|| format!("Failed to resolve proxy host '{}'", proxy.host))?;

    let mut last_err = String::from("No socket addresses available");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!("Failed to connect to proxy {addr_str}: {last_err}"))
}

fn parse_http_status_code(raw: &[u8]) -> Option<u16> {
    let line_end = raw
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or_else(|| raw.len().min(128));
    let first_line = std::str::from_utf8(&raw[..line_end]).ok()?;
    let mut parts = first_line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn extract_exit_ip_from_body(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        for key in ["ip", "origin", "query", "address"] {
            if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
                let candidate = s.split(',').next().unwrap_or(s).trim();
                if candidate.parse::<IpAddr>().is_ok() {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

fn populate_exit_metadata_from_body(res: &mut ProxyProbeResult, body_str: &str) {
    res.exit_ip = extract_exit_ip_from_body(body_str);
    let (cc, reg) = extract_exit_country_and_region_from_body(body_str);
    res.exit_country = cc;
    res.exit_region = reg;
    res.body_preview = Some(body_str.chars().take(240).collect());
}

fn read_bounded_bytes_detailed<R: Read>(stream: &mut R) -> (Vec<u8>, Option<io::Error>) {
    let mut out = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let mut terminal_err = None;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_PROBE_RESPONSE_BYTES.saturating_sub(out.len());
                if remaining == 0 {
                    break;
                }
                let take = n.min(remaining);
                out.extend_from_slice(&buf[..take]);
                if out.len() >= MAX_PROBE_RESPONSE_BYTES {
                    break;
                }
                if let Some(hdr_end) = find_header_end(&out) {
                    let headers = &out[..hdr_end];
                    let body = &out[hdr_end..];
                    if let Some(cl) = parse_content_length(headers) {
                        if body.len() >= cl {
                            break;
                        }
                    } else if is_chunked_transfer_encoding(headers) && body.ends_with(b"0\r\n\r\n")
                    {
                        break;
                    }
                }
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                terminal_err = Some(e);
                break;
            }
        }
    }
    (out, terminal_err)
}

fn read_bounded_bytes<R: Read>(stream: &mut R) -> Vec<u8> {
    read_bounded_bytes_detailed(stream).0
}

fn read_http_response_head<R: Read>(stream: &mut R) -> Vec<u8> {
    let mut buf = [0u8; 2048];
    let mut collected = Vec::with_capacity(512);
    while collected.len() < 4096 {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                collected.extend_from_slice(&buf[..n]);
                if find_header_end(&collected).is_some() {
                    break;
                }
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    collected
}

fn build_proxy_auth_header(proxy: &UpstreamProxy) -> String {
    match proxy.auth.as_ref() {
        Some(auth) => {
            let encoded = base64_encode(format!("{}:{}", auth.username, auth.password).as_bytes());
            format!("Proxy-Authorization: Basic {encoded}\r\n")
        }
        None => String::new(),
    }
}

fn format_407_error(proxy: &UpstreamProxy) -> String {
    if proxy.has_likely_unintended_cc_suffix() {
        let user = proxy
            .auth
            .as_ref()
            .map(|a| a.username.as_str())
            .unwrap_or("");
        let suffix = user.get(user.len().saturating_sub(6)..).unwrap_or("-cc-XX");
        format!(
            "HTTP 407 Proxy Authentication Required (username ends with '{suffix}' on a non-residential host; remove and re-add proxy without '-cc-<country>' suffix)"
        )
    } else {
        "HTTP 407 Proxy Authentication Required".to_string()
    }
}

pub(super) fn make_result_base(
    proxy: &UpstreamProxy,
    target_url: &str,
    started: Instant,
) -> ProxyProbeResult {
    ProxyProbeResult {
        ok: false,
        proxy_id: proxy.id.clone(),
        proxy_url_masked: proxy.masked_url(),
        protocol: proxy.protocol.scheme().to_string(),
        target_url: target_url.to_string(),
        http_status: None,
        auth_error: false,
        exit_ip: None,
        exit_country: None,
        exit_region: None,
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        body_preview: None,
        error: None,
    }
}

pub(super) struct ProbeTarget<'a> {
    pub url: &'a str,
    pub is_https: bool,
    pub host: &'a str,
    pub port: u16,
    pub path_and_query: &'a str,
}

fn connect_upstream_proxy_stream(
    proxy: &UpstreamProxy,
    timeout: Duration,
    use_tls: bool,
) -> Result<UpstreamStream, String> {
    let tcp = connect_proxy_with_timeout(proxy, timeout)?;
    if use_tls {
        UpstreamStream::connect_tls_with_sni(tcp, &proxy.host, proxy.tls_server_name())
    } else {
        Ok(UpstreamStream::Plain(tcp))
    }
}

pub(super) fn send_tunneled_http_get<S: Read + Write>(
    stream: &mut S,
    proxy: &UpstreamProxy,
    target: &ProbeTarget<'_>,
    started: Instant,
    tunnel_label: &str,
) -> ProxyProbeResult {
    let mut res = make_result_base(proxy, target.url, started);
    let host_hdr = format_host_header(
        target.host,
        target.port,
        if target.is_https { 443 } else { 80 },
    );
    let inner_req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: proxy-guard/{}\r\nAccept: application/json, text/plain, */*\r\nConnection: close\r\n\r\n",
        target.path_and_query,
        env!("CARGO_PKG_VERSION")
    );
    if let Err(e) = stream
        .write_all(inner_req.as_bytes())
        .and_then(|()| stream.flush())
    {
        res.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        res.error = Some(format!(
            "Failed to write HTTP request over {tunnel_label}: {e}"
        ));
        return res;
    }

    let (raw, read_err) = read_bounded_bytes_detailed(stream);
    res.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let status = parse_http_status_code(&raw);
    res.http_status = status;
    if let Some(body_str) = extract_probe_body(&raw) {
        populate_exit_metadata_from_body(&mut res, &body_str);
    }
    if let Some(code) = status {
        if (200..400).contains(&code) {
            res.ok = true;
        } else {
            res.error = Some(format!("Target returned HTTP {code} via {tunnel_label}"));
        }
    } else if raw.is_empty() {
        let detail = match read_err {
            Some(ref e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                "timed out waiting for upstream response"
            }
            Some(ref e) if e.kind() == ErrorKind::ConnectionReset => "upstream connection reset",
            Some(_) => "upstream read error after handshake",
            None => "0 bytes / upstream closed tunnel",
        };
        res.error = Some(format!(
            "Empty or malformed HTTP response over {tunnel_label} ({detail})"
        ));
    } else {
        res.error = Some(format!(
            "Empty or malformed HTTP response over {tunnel_label}"
        ));
    }
    res
}

fn probe_via_http_or_https_proxy(
    proxy: &UpstreamProxy,
    target: &ProbeTarget<'_>,
    timeout: Duration,
    started: Instant,
    use_tls: bool,
) -> ProxyProbeResult {
    let mut res = make_result_base(proxy, target.url, started);
    let mut stream = match connect_upstream_proxy_stream(proxy, timeout, use_tls) {
        Ok(s) => s,
        Err(e) => {
            res.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            res.error = Some(e);
            return res;
        }
    };

    let auth_hdr = build_proxy_auth_header(proxy);
    let host_hdr = format_host_header(
        target.host,
        target.port,
        if target.is_https { 443 } else { 80 },
    );

    if target.is_https {
        let connect_target = format_host_header(target.host, target.port, 0);
        let connect_req = format!(
            "CONNECT {connect_target} HTTP/1.1\r\nHost: {connect_target}\r\n{auth_hdr}\r\n"
        );
        if let Err(e) = stream
            .write_all(connect_req.as_bytes())
            .and_then(|()| stream.flush())
        {
            res.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            res.error = Some(format!("Failed to write CONNECT request to proxy: {e}"));
            return res;
        }

        let raw = read_http_response_head(&mut stream);
        res.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if raw.is_empty() {
            res.error = Some(
                "Empty response from upstream proxy (connection closed or timed out)".to_string(),
            );
            return res;
        }

        let status = parse_http_status_code(&raw);
        res.http_status = status;
        res.auth_error = status == Some(407);
        match status {
            Some(code) if (200..300).contains(&code) => {
                let rem = timeout
                    .saturating_sub(started.elapsed())
                    .max(Duration::from_millis(MIN_PROBE_TIMEOUT_MS));
                stream.set_read_timeout(Some(rem));
                stream.set_write_timeout(Some(rem));
                match UpstreamStream::connect_tls_stream(stream, target.host) {
                    Ok(mut tls_tunnel) => {
                        return send_tunneled_http_get(
                            &mut tls_tunnel,
                            proxy,
                            target,
                            started,
                            "CONNECT tunnel",
                        );
                    }
                    Err(e) => {
                        res.latency_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        res.error = Some(format!("TLS handshake over CONNECT tunnel failed: {e}"));
                    }
                }
            }
            Some(407) => {
                res.error = Some(format_407_error(proxy));
            }
            Some(code) => {
                res.error = Some(format!("Upstream proxy returned HTTP {code}"));
            }
            None => {
                res.error = Some("Malformed HTTP response from upstream proxy".to_string());
            }
        }
        return res;
    }

    let abs_target = format!("http://{host_hdr}{}", target.path_and_query);
    let request = format!(
        "GET {abs_target} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: proxy-guard/{}\r\nAccept: application/json, text/plain, */*\r\n{auth_hdr}Connection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );

    if let Err(e) = stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
    {
        res.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        res.error = Some(format!("Failed to write request to proxy: {e}"));
        return res;
    }

    let raw = read_bounded_bytes(&mut stream);
    res.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if raw.is_empty() {
        if let Some(tunnel_res) =
            probe_via_http_connect_tunnel(proxy, target, timeout, started, use_tls)
        {
            return tunnel_res;
        }
        res.error =
            Some("Empty response from upstream proxy (connection closed or timed out)".to_string());
        return res;
    }

    let status = parse_http_status_code(&raw);
    res.http_status = status;
    res.auth_error = status == Some(407);

    if let Some(body_str) = extract_probe_body(&raw) {
        populate_exit_metadata_from_body(&mut res, &body_str);
    }

    match status {
        Some(code) if (200..300).contains(&code) && target.is_https && !use_tls => {
            if let UpstreamStream::Plain(tunneled_tcp) = stream {
                if let Ok(mut target_tls) = UpstreamStream::connect_tls(tunneled_tcp, target.host) {
                    let inner_req = format!(
                        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: proxy-guard/{}\r\nAccept: application/json, text/plain, */*\r\nConnection: close\r\n\r\n",
                        target.path_and_query,
                        env!("CARGO_PKG_VERSION")
                    );
                    if target_tls
                        .write_all(inner_req.as_bytes())
                        .and_then(|()| target_tls.flush())
                        .is_ok()
                    {
                        let inner_raw = read_bounded_bytes(&mut target_tls);
                        res.latency_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        if let Some(inner_code) = parse_http_status_code(&inner_raw) {
                            res.http_status = Some(inner_code);
                            res.ok = (200..400).contains(&inner_code);
                            if !res.ok {
                                res.error =
                                    Some(format!("HTTPS target returned HTTP {inner_code}"));
                            }
                        } else {
                            res.ok = true;
                        }
                        if let Some(body_str) = extract_probe_body(&inner_raw) {
                            populate_exit_metadata_from_body(&mut res, &body_str);
                        }
                        return res;
                    }
                }
            }
            res.ok = true;
        }
        Some(code) if (200..400).contains(&code) => {
            res.ok = true;
        }
        Some(407) => {
            if let Some(tunnel_res) =
                probe_via_http_connect_tunnel(proxy, target, timeout, started, use_tls)
            {
                if tunnel_res.ok || tunnel_res.http_status.is_some() {
                    return tunnel_res;
                }
            }
            res.error = Some(format_407_error(proxy));
        }
        Some(code) => {
            if let Some(tunnel_res) =
                probe_via_http_connect_tunnel(proxy, target, timeout, started, use_tls)
            {
                if tunnel_res.ok || tunnel_res.auth_error {
                    return tunnel_res;
                }
            }
            res.error = Some(format!("Upstream proxy returned HTTP {code}"));
        }
        None => {
            res.error = Some("Malformed HTTP response from upstream proxy".to_string());
        }
    }
    res
}

fn probe_via_http_connect_tunnel(
    proxy: &UpstreamProxy,
    target: &ProbeTarget<'_>,
    timeout: Duration,
    started: Instant,
    use_tls: bool,
) -> Option<ProxyProbeResult> {
    if started.elapsed() >= timeout {
        return None;
    }
    let rem = timeout
        .saturating_sub(started.elapsed())
        .max(Duration::from_millis(MIN_PROBE_TIMEOUT_MS));
    let mut stream = connect_upstream_proxy_stream(proxy, rem, use_tls).ok()?;
    let auth_hdr = build_proxy_auth_header(proxy);
    let connect_target = format_host_header(target.host, target.port, 0);
    let connect_req =
        format!("CONNECT {connect_target} HTTP/1.1\r\nHost: {connect_target}\r\n{auth_hdr}\r\n");
    stream
        .write_all(connect_req.as_bytes())
        .and_then(|()| stream.flush())
        .ok()?;
    let connect_raw = read_http_response_head(&mut stream);
    let connect_status = parse_http_status_code(&connect_raw)?;
    if connect_status == 407 {
        let mut res = make_result_base(proxy, target.url, started);
        res.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        res.http_status = Some(407);
        res.auth_error = true;
        res.error = Some(format_407_error(proxy));
        return Some(res);
    }
    if !(200..300).contains(&connect_status) {
        return None;
    }
    Some(send_tunneled_http_get(
        &mut stream,
        proxy,
        target,
        started,
        "HTTP CONNECT tunnel",
    ))
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if default_port > 0 && port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

fn decode_chunked_bytes(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&rest[..crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if chunk_len == 0 {
            break;
        }
        let start = crlf + 2;
        if rest.len() < start + chunk_len {
            out.extend_from_slice(&rest[start..]);
            break;
        }
        out.extend_from_slice(&rest[start..start + chunk_len]);
        rest = &rest[start + chunk_len..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

fn extract_probe_body(raw: &[u8]) -> Option<String> {
    let hdr_end = find_header_end(raw)?;
    let headers = &raw[..hdr_end];
    let body_raw = &raw[hdr_end..];
    let body_str = if is_chunked_transfer_encoding(headers) {
        let decoded = decode_chunked_bytes(body_raw);
        if decoded.is_empty() {
            String::from_utf8_lossy(body_raw).trim().to_string()
        } else {
            String::from_utf8_lossy(&decoded).trim().to_string()
        }
    } else {
        String::from_utf8_lossy(body_raw).trim().to_string()
    };
    (!body_str.is_empty()).then_some(body_str)
}

pub fn probe_upstream_proxy_ms(
    proxy: &UpstreamProxy,
    target_url: &str,
    timeout_ms: u64,
) -> Result<ProxyProbeResult, String> {
    let (is_https, target_host, target_port, path_and_query) =
        validate_probe_target_url(target_url)?;
    let max_ms = MAX_PROBE_TIMEOUT_SECS.saturating_mul(1_000);
    let clamped_ms = timeout_ms.clamp(MIN_PROBE_TIMEOUT_MS, max_ms);
    let timeout = Duration::from_millis(clamped_ms);
    let started = Instant::now();

    let target = ProbeTarget {
        url: target_url.trim(),
        is_https,
        host: &target_host,
        port: target_port,
        path_and_query: &path_and_query,
    };

    let result = match proxy.protocol {
        ProxyProtocol::Http => {
            probe_via_http_or_https_proxy(proxy, &target, timeout, started, false)
        }
        ProxyProtocol::Https => {
            probe_via_http_or_https_proxy(proxy, &target, timeout, started, true)
        }
        ProxyProtocol::Socks5 => probe_via_socks5_proxy(proxy, &target, timeout, started),
    };

    Ok(result)
}

pub fn probe_upstream_proxy(
    proxy: &UpstreamProxy,
    target_url: &str,
    timeout_secs: u64,
) -> Result<ProxyProbeResult, String> {
    let clamped_secs = timeout_secs.clamp(1, MAX_PROBE_TIMEOUT_SECS);
    probe_upstream_proxy_ms(proxy, target_url, clamped_secs.saturating_mul(1_000))
}

/// Best-effort live GeoIP region resolver when a proxy is added with `region: "auto"` / `auto_region: true`
/// and its hostname does not encode a regional subdomain (e.g. raw IP or custom domain).
/// Never assigns `proxy.country`; only populates `proxy.region` while keeping `proxy.region_only = true`.
pub fn maybe_auto_probe_proxy_region(proxy: &mut UpstreamProxy, requested_auto_region: bool) {
    if !requested_auto_region || proxy.region.is_some() {
        return;
    }
    proxy.country = None;
    proxy.region_only = true;
    if let Ok(probe) = probe_upstream_proxy(proxy, AUTO_REGION_GEOIP_TARGET_URL, 5) {
        if probe.ok {
            if let Some(reg) = probe.exit_region {
                proxy.region = Some(reg);
            }
        }
    }
}

pub fn detect_public_ipv4() -> Option<String> {
    let addrs = resolve_cached_addrs("api.ipify.org:80")?;
    let addr = addrs
        .into_iter()
        .find(|a| !is_private_or_restricted(&a.ip()))?;
    let timeout = Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
        .ok()?;
    let _ = stream.flush();

    let mut buf = [0u8; 1024];
    let mut total = 0usize;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let hend = find_header_end(&buf[..total])?;
    let body = std::str::from_utf8(&buf[hend..total]).ok()?.trim();
    let ipv4: std::net::Ipv4Addr = body.parse().ok()?;
    if is_private_or_restricted(&IpAddr::V4(ipv4)) {
        return None;
    }
    Some(ipv4.to_string())
}
