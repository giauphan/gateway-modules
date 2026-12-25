//! Minimal bounded synchronous HTTP/1.1 + `rustls` TLS client with SSRF IP enforcement.

use crate::domain::{is_forbidden_ip, DomainError, ParsedHttpUrl};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

enum TransportStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn shared_tls_config() -> Result<Arc<ClientConfig>, DomainError> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CONFIG.get() {
        return Ok(Arc::clone(cfg));
    }
    let root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| DomainError::FetchFailed(format!("TLS protocol init failed: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
    let arc = Arc::new(cfg);
    let _ = CONFIG.set(Arc::clone(&arc));
    Ok(arc)
}

/// Resolves host, enforces SSRF IP blocking when `block_ssrf` is true, and performs one HTTP/1.1 call.
///
/// # Errors
/// Returns `DomainError` on SSRF block, DNS/TLS/IO failure, timeout, or oversized response.
pub fn send_http_request(
    target: &ParsedHttpUrl,
    method: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout_ms: u64,
    max_body_bytes: usize,
    block_ssrf: bool,
) -> Result<HttpResponse, DomainError> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(500));
    let addr = resolve_and_validate_addr(target, block_ssrf)?;

    let remaining = remaining_timeout(deadline, timeout_ms)?;
    let tcp = TcpStream::connect_timeout(&addr, remaining)
        .map_err(|e| DomainError::FetchFailed(format!("connect failed: {e}")))?;
    tcp.set_read_timeout(Some(remaining))
        .map_err(|e| DomainError::FetchFailed(format!("set_read_timeout failed: {e}")))?;
    tcp.set_write_timeout(Some(remaining))
        .map_err(|e| DomainError::FetchFailed(format!("set_write_timeout failed: {e}")))?;

    let mut stream = if target.https {
        let cfg = shared_tls_config()?;
        let server_name = ServerName::try_from(target.host.clone())
            .map_err(|e| DomainError::FetchFailed(format!("invalid TLS server name: {e}")))?;
        let conn = ClientConnection::new(cfg, server_name)
            .map_err(|e| DomainError::FetchFailed(format!("TLS init failed: {e}")))?;
        TransportStream::Tls(Box::new(StreamOwned::new(conn, tcp)))
    } else {
        TransportStream::Plain(tcp)
    };

    let mut head = String::with_capacity(256 + headers.len() * 48);
    head.push_str(method);
    head.push(' ');
    head.push_str(&target.path_and_query);
    head.push_str(" HTTP/1.1\r\nHost: ");
    head.push_str(&target.host_header());
    head.push_str("\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: ocr-reader/");
    head.push_str(env!("CARGO_PKG_VERSION"));
    head.push_str("\r\n");

    for (k, v) in headers {
        if !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
    }
    if let Some(b) = body {
        let _ = write!(head, "Content-Length: {}\r\n", b.len());
    }
    head.push_str("\r\n");

    stream
        .write_all(head.as_bytes())
        .map_err(|e| DomainError::FetchFailed(format!("write headers failed: {e}")))?;
    if let Some(b) = body {
        stream
            .write_all(b)
            .map_err(|e| DomainError::FetchFailed(format!("write body failed: {e}")))?;
    }
    stream
        .flush()
        .map_err(|e| DomainError::FetchFailed(format!("flush failed: {e}")))?;

    read_http_response(&mut stream, deadline, timeout_ms, max_body_bytes)
}

fn resolve_and_validate_addr(
    target: &ParsedHttpUrl,
    block_ssrf: bool,
) -> Result<SocketAddr, DomainError> {
    let lookup = (target.host.as_str(), target.port);
    let addrs: Vec<SocketAddr> = lookup
        .to_socket_addrs()
        .map_err(|e| {
            DomainError::FetchFailed(format!("DNS resolve failed for '{}': {e}", target.host))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(DomainError::FetchFailed(format!(
            "no IP addresses resolved for '{}'",
            target.host
        )));
    }
    if block_ssrf {
        for addr in &addrs {
            if is_forbidden_ip(addr.ip()) {
                return Err(DomainError::SsrfBlocked(format!(
                    "resolved IP '{}' for '{}' is blocked",
                    addr.ip(),
                    target.host
                )));
            }
        }
    }
    Ok(addrs[0])
}

fn remaining_timeout(deadline: Instant, timeout_ms: u64) -> Result<Duration, DomainError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(DomainError::Timeout(timeout_ms));
    }
    Ok(deadline.duration_since(now))
}

fn read_http_response(
    stream: &mut TransportStream,
    deadline: Instant,
    timeout_ms: u64,
    max_body_bytes: usize,
) -> Result<HttpResponse, DomainError> {
    let (status, headers, mut body_raw) = read_response_headers(stream, deadline, timeout_ms)?;
    let mut buf = [0u8; 8192];
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok());

    if let Some(cl) = content_length {
        if cl > max_body_bytes {
            return Err(DomainError::PayloadTooLarge(format!(
                "remote response {cl} bytes exceeds limit of {max_body_bytes} bytes"
            )));
        }
    }

    if body_raw.len() > max_body_bytes.saturating_add(65_536) {
        return Err(DomainError::PayloadTooLarge(
            "remote body exceeded limit".into(),
        ));
    }

    while content_length.is_none_or(|cl| body_raw.len() < cl) {
        if Instant::now() >= deadline {
            return Err(DomainError::Timeout(timeout_ms));
        }
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock =>
            {
                return Err(DomainError::Timeout(timeout_ms));
            }
            Err(e) => return Err(DomainError::FetchFailed(format!("body read failed: {e}"))),
        };
        if n == 0 {
            break;
        }
        body_raw.extend_from_slice(&buf[..n]);
        let limit = if is_chunked {
            max_body_bytes.saturating_add(128 * 1024)
        } else {
            max_body_bytes
        };
        if body_raw.len() > limit {
            return Err(DomainError::PayloadTooLarge(format!(
                "remote image exceeds limit of {max_body_bytes} bytes"
            )));
        }
    }

    let body = if is_chunked {
        decode_chunked(&body_raw, max_body_bytes)?
    } else if let Some(cl) = content_length {
        body_raw.truncate(cl);
        body_raw
    } else {
        if body_raw.len() > max_body_bytes {
            return Err(DomainError::PayloadTooLarge(format!(
                "remote image exceeds limit of {max_body_bytes} bytes"
            )));
        }
        body_raw
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

type RawHeaderHead = (u16, HashMap<String, String>, Vec<u8>);

fn read_response_headers(
    stream: &mut TransportStream,
    deadline: Instant,
    timeout_ms: u64,
) -> Result<RawHeaderHead, DomainError> {
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 8192];
    let max_header_bytes = 64 * 1024;
    let header_end = loop {
        if Instant::now() >= deadline {
            return Err(DomainError::Timeout(timeout_ms));
        }
        let n = stream.read(&mut buf).map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
                DomainError::Timeout(timeout_ms)
            } else {
                DomainError::FetchFailed(format!("read failed: {e}"))
            }
        })?;
        if n == 0 {
            return Err(DomainError::FetchFailed(
                "unexpected EOF before HTTP headers".into(),
            ));
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = find_double_crlf(&raw) {
            break pos;
        }
        if raw.len() > max_header_bytes {
            return Err(DomainError::FetchFailed(
                "HTTP response headers too large".into(),
            ));
        }
    };

    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| DomainError::FetchFailed("missing HTTP status line".into()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| DomainError::FetchFailed(format!("invalid status line: {status_line}")))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let already_read = raw[(header_end + 4)..].to_vec();
    Ok((status, headers, already_read))
}

fn find_double_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(rel_end) = raw[cursor..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[cursor..(cursor + rel_end)]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| DomainError::FetchFailed("invalid chunked transfer encoding".into()))?;
        cursor += rel_end + 2;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err(DomainError::PayloadTooLarge(format!(
                "chunked response exceeds limit of {max_bytes} bytes"
            )));
        }
        let end = cursor
            .checked_add(size)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| DomainError::FetchFailed("truncated chunked response".into()))?;
        out.extend_from_slice(&raw[cursor..end]);
        cursor = end.saturating_add(2);
    }
    Ok(out)
}
