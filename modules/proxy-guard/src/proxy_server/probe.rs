//! Live Upstream Proxy Probe Adapter.
//!
//! Clean Architecture: Infrastructure Adapter Layer (`proxy_server`).
//! Executes bounded, SSRF-safe connectivity & authentication probes through an upstream proxy
//! (`http://`, `https://`, or `socks5://`) and reports HTTP status, latency, and exit IP.

use super::utils::{
    base64_encode, extract_host_port, find_header_end, is_private_or_restricted,
    perform_socks5_connect, resolve_cached_addrs, split_host_port,
};
use crate::domain::{ProxyProtocol, UpstreamProxy};
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

pub const DEFAULT_PROBE_TARGET_URL: &str = "http://api.ipify.org?format=json";
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 8;
pub const MAX_PROBE_TIMEOUT_SECS: u64 = 20;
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
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Validates that `target_url` is a safe public `http://` or `https://` URL (SSRF-protected).
pub fn validate_probe_target_url(target_url: &str) -> Result<(bool, String, u16, String), String> {
    let trimmed = target_url.trim();
    if trimmed.is_empty() {
        return Err("Target URL cannot be empty".to_string());
    }
    if trimmed.contains('\r') || trimmed.contains('\n') {
        return Err("Target URL contains invalid control characters".to_string());
    }

    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("Target URL must start with http:// or https://".to_string());
    };

    let default_port = if is_https { 443 } else { 80 };
    let host_port = extract_host_port(trimmed, default_port);
    let (host, port) = split_host_port(&host_port, default_port);
    let host_clean = host.trim().trim_matches(['[', ']']);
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

    let path_and_query = match rest.find('/') {
        Some(idx) => rest[idx..].to_string(),
        None => match rest.find('?') {
            Some(q_idx) => format!("/{}", &rest[q_idx..]),
            None => "/".to_string(),
        },
    };

    Ok((is_https, host.to_string(), port, path_and_query))
}

fn connect_proxy_with_timeout(
    proxy: &UpstreamProxy,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let addr_str = format!("{}:{}", proxy.host, proxy.port);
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
    let first_line = std::str::from_utf8(raw).ok()?.lines().next()?;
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

fn read_bounded_bytes(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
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
            }
            Err(_) => break,
        }
    }
    out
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

fn make_result_base(proxy: &UpstreamProxy, target_url: &str, started: Instant) -> ProxyProbeResult {
    ProxyProbeResult {
        ok: false,
        proxy_id: proxy.id.clone(),
        proxy_url_masked: proxy.masked_url(),
        protocol: proxy.protocol.scheme().to_string(),
        target_url: target_url.to_string(),
        http_status: None,
        auth_error: false,
        exit_ip: None,
        latency_ms: started.elapsed().as_millis() as u64,
        body_preview: None,
        error: None,
    }
}

struct ProbeTarget<'a> {
    url: &'a str,
    is_https: bool,
    host: &'a str,
    port: u16,
    path_and_query: &'a str,
}

fn probe_via_http_proxy(
    proxy: &UpstreamProxy,
    target: &ProbeTarget<'_>,
    timeout: Duration,
    started: Instant,
) -> ProxyProbeResult {
    let mut res = make_result_base(proxy, target.url, started);
    let mut stream = match connect_proxy_with_timeout(proxy, timeout) {
        Ok(s) => s,
        Err(e) => {
            res.latency_ms = started.elapsed().as_millis() as u64;
            res.error = Some(e);
            return res;
        }
    };

    let auth_hdr = build_proxy_auth_header(proxy);
    let host_hdr = if (target.is_https && target.port == 443)
        || (!target.is_https && target.port == 80)
    {
        target.host.to_string()
    } else {
        format!("{}:{}", target.host, target.port)
    };

    let request = if target.is_https {
        format!(
            "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n{auth_hdr}Proxy-Connection: close\r\n\r\n",
            target.host, target.port, target.host, target.port
        )
    } else {
        format!(
            "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: proxy-guard/{}\r\nAccept: application/json, text/plain, */*\r\n{auth_hdr}Connection: close\r\nProxy-Connection: close\r\n\r\n",
            target.url,
            env!("CARGO_PKG_VERSION")
        )
    };

    if let Err(e) = stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
    {
        res.latency_ms = started.elapsed().as_millis() as u64;
        res.error = Some(format!("Failed to write request to proxy: {e}"));
        return res;
    }

    let raw = if target.is_https {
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
                Err(_) => break,
            }
        }
        collected
    } else {
        read_bounded_bytes(&mut stream)
    };

    res.latency_ms = started.elapsed().as_millis() as u64;
    if raw.is_empty() {
        res.error =
            Some("Empty response from upstream proxy (connection closed or timed out)".to_string());
        return res;
    }

    let status = parse_http_status_code(&raw);
    res.http_status = status;
    res.auth_error = status == Some(407);

    if let Some(hdr_end) = find_header_end(&raw) {
        let body_str = String::from_utf8_lossy(&raw[hdr_end..]).trim().to_string();
        if !body_str.is_empty() {
            res.exit_ip = extract_exit_ip_from_body(&body_str);
            let preview: String = body_str.chars().take(240).collect();
            res.body_preview = Some(preview);
        }
    }

    match status {
        Some(code) if (200..400).contains(&code) => {
            res.ok = true;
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
    res
}

fn probe_via_socks5_proxy(
    proxy: &UpstreamProxy,
    target: &ProbeTarget<'_>,
    timeout: Duration,
    started: Instant,
) -> ProxyProbeResult {
    let mut res = make_result_base(proxy, target.url, started);
    let stream = match connect_proxy_with_timeout(proxy, timeout) {
        Ok(s) => s,
        Err(e) => {
            res.latency_ms = started.elapsed().as_millis() as u64;
            res.error = Some(e);
            return res;
        }
    };

    let Some(mut tunneled) =
        perform_socks5_connect(stream, target.host, target.port, proxy.auth.as_ref())
    else {
        res.latency_ms = started.elapsed().as_millis() as u64;
        res.error = Some("SOCKS5 handshake or authentication failed".to_string());
        return res;
    };

    if target.is_https {
        res.ok = true;
        res.http_status = Some(200);
        res.latency_ms = started.elapsed().as_millis() as u64;
        res.body_preview = Some("SOCKS5 tunnel established to HTTPS target".to_string());
        return res;
    }

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: proxy-guard/{}\r\nAccept: application/json, text/plain, */*\r\nConnection: close\r\n\r\n",
        target.path_and_query,
        target.host,
        env!("CARGO_PKG_VERSION")
    );
    if let Err(e) = tunneled
        .write_all(req.as_bytes())
        .and_then(|()| tunneled.flush())
    {
        res.latency_ms = started.elapsed().as_millis() as u64;
        res.error = Some(format!(
            "Failed to write HTTP request over SOCKS5 tunnel: {e}"
        ));
        return res;
    }

    let raw = read_bounded_bytes(&mut tunneled);
    res.latency_ms = started.elapsed().as_millis() as u64;
    let status = parse_http_status_code(&raw);
    res.http_status = status;
    if let Some(hdr_end) = find_header_end(&raw) {
        let body_str = String::from_utf8_lossy(&raw[hdr_end..]).trim().to_string();
        if !body_str.is_empty() {
            res.exit_ip = extract_exit_ip_from_body(&body_str);
            res.body_preview = Some(body_str.chars().take(240).collect());
        }
    }
    if let Some(code) = status {
        if (200..400).contains(&code) {
            res.ok = true;
        } else {
            res.error = Some(format!("Target returned HTTP {code} via SOCKS5 proxy"));
        }
    } else {
        res.error = Some("Empty or malformed HTTP response over SOCKS5 tunnel".to_string());
    }
    res
}

fn probe_via_https_proxy(
    proxy: &UpstreamProxy,
    target_url: &str,
    timeout_secs: u64,
    started: Instant,
) -> ProxyProbeResult {
    let mut res = make_result_base(proxy, target_url, started);
    let output = Command::new("curl")
        .arg("-sS")
        .arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("-x")
        .arg(&proxy.url)
        .arg("-w")
        .arg("\n__PG_HTTP_CODE__:%{http_code}")
        .arg(target_url)
        .output();

    res.latency_ms = started.elapsed().as_millis() as u64;
    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let (body_part, code_opt) =
                if let Some((b, c)) = stdout.rsplit_once("__PG_HTTP_CODE__:") {
                    (b.trim(), c.trim().parse::<u16>().ok().filter(|&n| n > 0))
                } else {
                    (stdout.trim(), None)
                };
            res.http_status = code_opt;
            if stderr.contains("407") || code_opt == Some(407) {
                res.auth_error = true;
                res.http_status = Some(407);
                res.error = Some(format_407_error(proxy));
                return res;
            }
            if !body_part.is_empty() {
                res.exit_ip = extract_exit_ip_from_body(body_part);
                res.body_preview = Some(body_part.chars().take(240).collect());
            }
            if out.status.success() && code_opt.is_some_and(|c| (200..400).contains(&c)) {
                res.ok = true;
            } else {
                res.error = Some(if !stderr.is_empty() {
                    stderr
                } else if let Some(code) = code_opt {
                    format!("HTTPS proxy returned HTTP {code}")
                } else {
                    "HTTPS proxy probe failed".to_string()
                });
            }
        }
        Err(e) => {
            res.error = Some(format!("HTTPS proxy probe requires 'curl' on host: {e}"));
        }
    }
    res
}

/// Probes an upstream proxy against `target_url` with SSRF validation and bounded timeout.
pub fn probe_upstream_proxy(
    proxy: &UpstreamProxy,
    target_url: &str,
    timeout_secs: u64,
) -> Result<ProxyProbeResult, String> {
    let (is_https, target_host, target_port, path_and_query) =
        validate_probe_target_url(target_url)?;
    let clamped_secs = timeout_secs.clamp(1, MAX_PROBE_TIMEOUT_SECS);
    let timeout = Duration::from_secs(clamped_secs);
    let started = Instant::now();

    let target = ProbeTarget {
        url: target_url.trim(),
        is_https,
        host: &target_host,
        port: target_port,
        path_and_query: &path_and_query,
    };

    let result = match proxy.protocol {
        ProxyProtocol::Http => probe_via_http_proxy(proxy, &target, timeout, started),
        ProxyProtocol::Socks5 => probe_via_socks5_proxy(proxy, &target, timeout, started),
        ProxyProtocol::Https => probe_via_https_proxy(proxy, target.url, clamped_secs, started),
    };

    Ok(result)
}
