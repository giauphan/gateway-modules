//! Lightweight Native HTTP/1.1 Listener for Direct Multi-Colab Worker Polling & Webhooks.
//!
//! Binds to `127.0.0.1` by default, enforces a bounded active connection counter (`MAX_ACTIVE_CONNECTIONS`),
//! validates HTTP/1.1 framing strictly, and routes requests through `handle_request_with_origin`
//! with `TransportOrigin::DirectHttp` so worker and admin endpoints fail closed without credentials.

use crate::handlers::{handle_request_with_origin, TransportOrigin};
use crate::service::ColabCronService;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_ACTIVE_CONNECTIONS: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const MAX_HEADER_COUNT: usize = 128;
const MAX_LINE_BYTES: usize = 8192;

struct ConnectionSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl ConnectionSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < MAX_ACTIVE_CONNECTIONS).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self {
                counter: Arc::clone(counter),
            })
    }
}

impl Drop for ConnectionSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Starts a multithreaded HTTP/1.1 listener on `127.0.0.1:<port>` for direct Colab polling and webhooks.
///
/// # Errors
/// Returns `std::io::Error` if binding the TCP port or spawning the listener thread fails.
pub fn start_http_listener(
    port: u16,
    service: Arc<ColabCronService>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    start_http_listener_on("127.0.0.1", port, service)
}

/// Starts a multithreaded HTTP/1.1 listener on `<host>:<port>` (defaulting to `127.0.0.1` if `host` is empty).
///
/// # Errors
/// Returns `std::io::Error` if binding the TCP address or spawning the listener thread fails.
pub fn start_http_listener_on(
    host: &str,
    port: u16,
    service: Arc<ColabCronService>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let bind_host = {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            "127.0.0.1"
        } else {
            trimmed
        }
    };
    let listener = TcpListener::bind((bind_host, port))?;
    let active_connections = Arc::new(AtomicUsize::new(0));
    let handle = std::thread::Builder::new()
        .name("colab-cron-http".to_string())
        .spawn(move || {
            for incoming in listener.incoming() {
                match incoming {
                    Ok(mut stream) => {
                        let Some(slot_guard) = ConnectionSlotGuard::try_acquire(&active_connections)
                        else {
                            if let Err(e) =
                                stream.set_write_timeout(Some(Duration::from_secs(2)))
                            {
                                eprintln!("[colab-cron] set_write_timeout on 503 error: {e}");
                            }
                            write_http_response(
                                &mut stream,
                                503,
                                "application/json",
                                &json!({"error": "Service Unavailable: max active connections reached"}).to_string(),
                            );
                            continue;
                        };
                        let svc = Arc::clone(&service);
                        if let Err(e) = std::thread::Builder::new()
                            .name("colab-cron-conn".to_string())
                            .spawn(move || {
                                let _conn_slot = slot_guard;
                                handle_http_connection(stream, &svc);
                            })
                        {
                            eprintln!("[colab-cron] HTTP worker thread spawn error: {e}");
                        }
                    }
                    Err(e) => {
                        eprintln!("[colab-cron] HTTP accept error: {e}");
                    }
                }
            }
        })?;
    Ok(handle)
}

fn handle_http_connection(mut stream: TcpStream, service: &ColabCronService) {
    if let Err(e) = stream.set_read_timeout(Some(Duration::from_secs(15))) {
        eprintln!("[colab-cron] set_read_timeout error: {e}");
        return;
    }
    if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(15))) {
        eprintln!("[colab-cron] set_write_timeout error: {e}");
        return;
    }

    let req_val = match parse_http_request(&mut stream) {
        Ok(v) => v,
        Err(msg) => {
            write_http_response(
                &mut stream,
                400,
                "application/json",
                &json!({"error": msg}).to_string(),
            );
            return;
        }
    };

    let resp = handle_request_with_origin(&req_val, service, TransportOrigin::DirectHttp);
    let status =
        u16::try_from(resp.get("status").and_then(Value::as_u64).unwrap_or(200)).unwrap_or(200);
    let content_type = resp
        .get("headers")
        .and_then(|h| h.get("content-type"))
        .and_then(Value::as_str)
        .unwrap_or("application/json");
    let body_str = resp.get("body").and_then(Value::as_str).unwrap_or("");

    write_http_response(&mut stream, status, content_type, body_str);
}

fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut String) -> Result<usize, String> {
    buf.clear();
    let n = reader
        .take((MAX_LINE_BYTES + 1) as u64)
        .read_line(buf)
        .map_err(|e| format!("read line failed: {e}"))?;
    if buf.len() > MAX_LINE_BYTES {
        return Err("HTTP header/request line exceeds 8 KiB limit".to_string());
    }
    Ok(n)
}

fn parse_content_length_value(raw: &str) -> Result<usize, String> {
    let mut resolved: Option<usize> = None;
    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid Content-Length".to_string());
        }
        let parsed = token
            .parse::<usize>()
            .map_err(|_| "invalid Content-Length".to_string())?;
        if let Some(prev) = resolved {
            if prev != parsed {
                return Err("conflicting Content-Length values".to_string());
            }
        } else {
            resolved = Some(parsed);
        }
    }
    resolved.ok_or_else(|| "invalid Content-Length".to_string())
}

fn parse_http_request<R: Read>(stream: &mut R) -> Result<Value, String> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = read_bounded_line(&mut reader, &mut request_line)?;
    if n == 0 {
        return Err("empty request".to_string());
    }
    if !request_line.ends_with('\n') {
        return Err("premature EOF in HTTP request line".to_string());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or("missing HTTP method")?
        .to_ascii_uppercase();
    let path = parts.next().ok_or("missing HTTP path")?.to_string();
    let version = parts.next().ok_or("missing HTTP version")?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err("malformed HTTP request line".to_string());
    }

    let mut headers = serde_json::Map::new();
    let mut seen_content_length: Option<usize> = None;
    let mut saw_header_end = false;
    let mut line = String::new();

    for _ in 0..=MAX_HEADER_COUNT {
        let read_n = read_bounded_line(&mut reader, &mut line)?;
        if read_n == 0 {
            return Err("premature EOF before end of HTTP headers".to_string());
        }
        if !line.ends_with('\n') {
            return Err("premature EOF in HTTP header line".to_string());
        }
        if line == "\r\n" || line == "\n" {
            saw_header_end = true;
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err("too many HTTP headers".to_string());
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed HTTP header line".to_string());
        };
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty()
            || key
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("invalid HTTP header name".to_string());
        }
        let val = v.trim().to_string();
        if key == "transfer-encoding" {
            return Err("unsupported Transfer-Encoding header".to_string());
        }
        if key == "content-length" {
            let parsed_len = parse_content_length_value(&val)?;
            if let Some(prev) = seen_content_length {
                if prev != parsed_len {
                    return Err("conflicting duplicate Content-Length headers".to_string());
                }
            }
            seen_content_length = Some(parsed_len);
        }
        headers.insert(key, Value::String(val));
    }

    if !saw_header_end {
        return Err("too many HTTP headers".to_string());
    }

    let content_length = seen_content_length.unwrap_or(0);
    if content_length > MAX_HTTP_BODY_BYTES {
        return Err("request body exceeds 4 MiB limit".to_string());
    }

    let mut body_bytes = vec![0_u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body_bytes)
            .map_err(|e| format!("truncated or failed request body read: {e}"))?;
    }
    let body_str =
        String::from_utf8(body_bytes).map_err(|_| "request body is not valid UTF-8".to_string())?;

    Ok(json!({
        "method": method,
        "path": path,
        "headers": headers,
        "body": body_str
    }))
}

#[must_use]
pub fn sanitize_header_value(raw: &str) -> Cow<'_, str> {
    if raw
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_control())
    {
        let filtered: String = raw.chars().filter(|c| !c.is_control()).collect();
        if filtered.trim().is_empty() {
            Cow::Borrowed("application/octet-stream")
        } else {
            Cow::Owned(filtered)
        }
    } else if raw.trim().is_empty() {
        Cow::Borrowed("application/octet-stream")
    } else {
        Cow::Borrowed(raw)
    }
}

fn write_http_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let safe_ct = sanitize_header_value(content_type);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {safe_ct}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if let Err(e) = stream.write_all(head.as_bytes()) {
        eprintln!("[colab-cron] HTTP write header error: {e}");
        return;
    }
    if let Err(e) = stream.write_all(body.as_bytes()) {
        eprintln!("[colab-cron] HTTP write body error: {e}");
    }
}
