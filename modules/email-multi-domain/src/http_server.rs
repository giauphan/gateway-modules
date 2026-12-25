//! Standalone Multithreaded HTTP/1.1 Listener for Low-Latency OTP Polling & Inbound Webhooks.

use crate::handlers::{handle_request_with_origin, TransportOrigin};
use crate::service::EmailMultiDomainService;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_ACTIVE_HTTP_CONNECTIONS: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const MAX_HEADER_LINE_BYTES: usize = 8192;

pub struct HttpListenerHandle {
    local_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

impl HttpListenerHandle {
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Err(e) = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(250)) {
            if e.kind() != io::ErrorKind::ConnectionRefused {
                // Wakeup connect finished.
            }
        }
        if let Some(h) = self.join_handle.take() {
            if let Err(e) = h.join() {
                eprintln!("[email-multi-domain] Warning: HTTP listener join failed: {e:?}");
            }
        }
    }
}

impl Drop for HttpListenerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a direct HTTP/1.1 listener on `<host>:<port>` (defaulting to `127.0.0.1` when empty).
///
/// # Errors
/// Returns `io::Error` if binding or thread creation fails.
pub fn start_http_listener_on(
    host: &str,
    port: u16,
    service: Arc<EmailMultiDomainService>,
) -> io::Result<HttpListenerHandle> {
    let bind_host = if host.trim().is_empty() {
        "127.0.0.1"
    } else {
        host.trim()
    };
    let listener = TcpListener::bind((bind_host, port))?;
    let local_addr = listener.local_addr()?;
    service.set_runtime_http_port(local_addr.port());

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop_flag);
    let active_conns = Arc::new(AtomicUsize::new(0));

    let join_handle = std::thread::Builder::new()
        .name("emd-http-accept".to_string())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_loop.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(mut stream) = incoming {
                    if !try_reserve_slot(&active_conns) {
                        send_cors_http_reply(
                            &mut stream,
                            503,
                            "application/json",
                            r#"{"ok":false,"error":"Service Unavailable"}"#,
                        );
                        continue;
                    }
                    let svc = Arc::clone(&service);
                    let slots = Arc::clone(&active_conns);
                    if let Err(e) = std::thread::Builder::new()
                        .name("emd-http-worker".to_string())
                        .spawn(move || {
                            serve_single_http_socket(stream, &svc);
                            slots.fetch_sub(1, Ordering::AcqRel);
                        })
                    {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        eprintln!("[email-multi-domain] HTTP thread spawn error: {e}");
                    }
                }
            }
        })?;

    Ok(HttpListenerHandle {
        local_addr,
        stop_flag,
        join_handle: Some(join_handle),
    })
}

fn try_reserve_slot(counter: &AtomicUsize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    while cur < MAX_ACTIVE_HTTP_CONNECTIONS {
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

fn serve_single_http_socket(mut stream: TcpStream, service: &EmailMultiDomainService) {
    if stream
        .set_read_timeout(Some(Duration::from_secs(65)))
        .is_err()
        || stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .is_err()
    {
        return;
    }

    let req_val = match decode_http1_stream(&mut stream) {
        Ok(v) => v,
        Err(msg) => {
            let err_json = json!({ "ok": false, "error": msg }).to_string();
            send_cors_http_reply(&mut stream, 400, "application/json", &err_json);
            return;
        }
    };

    let resp = handle_request_with_origin(&req_val, service, TransportOrigin::DirectHttp);
    let status =
        u16::try_from(resp.get("status").and_then(Value::as_u64).unwrap_or(200)).unwrap_or(200);
    let ct = resp
        .get("headers")
        .and_then(|h| h.get("content-type"))
        .and_then(Value::as_str)
        .unwrap_or("application/json");
    let body = resp.get("body").and_then(Value::as_str).unwrap_or("");
    send_cors_http_reply(&mut stream, status, ct, body);
}

fn read_header_line<R: BufRead>(reader: &mut R, out: &mut String) -> Result<(), String> {
    out.clear();
    let count = reader
        .take((MAX_HEADER_LINE_BYTES + 1) as u64)
        .read_line(out)
        .map_err(|e| format!("socket read failed: {e}"))?;
    if count == 0 || !out.ends_with('\n') {
        return Err("unexpected EOF in HTTP headers".to_string());
    }
    if out.len() > MAX_HEADER_LINE_BYTES {
        return Err("header line exceeds 8 KiB".to_string());
    }
    Ok(())
}

fn parse_start_line(line: &str) -> Result<(String, String), String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() != 3 || !tokens[2].starts_with("HTTP/1.") {
        return Err("invalid HTTP/1.x start line".to_string());
    }
    Ok((tokens[0].to_ascii_uppercase(), tokens[1].to_string()))
}

fn parse_header_section<R: BufRead>(
    reader: &mut R,
) -> Result<(serde_json::Map<String, Value>, usize), String> {
    let mut headers = serde_json::Map::new();
    let mut declared_len: Option<usize> = None;
    let mut buf = String::new();

    for _ in 0..MAX_HEADER_COUNT {
        read_header_line(reader, &mut buf)?;
        if buf == "\r\n" || buf == "\n" {
            let len = declared_len.unwrap_or(0);
            if len > MAX_HTTP_BODY_BYTES {
                return Err("payload exceeds 8 MiB maximum".to_string());
            }
            return Ok((headers, len));
        }
        let (name_raw, val_raw) = buf.split_once(':').ok_or("malformed header line")?;
        let name = name_raw.trim().to_ascii_lowercase();
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("illegal header name".to_string());
        }
        if name == "transfer-encoding" {
            return Err("chunked Transfer-Encoding is not supported".to_string());
        }
        let val = val_raw.trim().to_string();
        if name == "content-length" {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length value".to_string())?;
            if declared_len.is_some_and(|prev| prev != parsed) {
                return Err("mismatched duplicate Content-Length".to_string());
            }
            declared_len = Some(parsed);
        }
        headers.insert(name, Value::String(val));
    }
    Err("exceeded maximum HTTP header count".to_string())
}

fn decode_http1_stream<R: Read>(stream: &mut R) -> Result<Value, String> {
    let mut reader = BufReader::new(stream);
    let mut start = String::new();
    read_header_line(&mut reader, &mut start)?;
    let (method, path) = parse_start_line(&start)?;
    let (headers, body_len) = parse_header_section(&mut reader)?;

    let mut payload = vec![0_u8; body_len];
    if body_len > 0 {
        reader
            .read_exact(&mut payload)
            .map_err(|e| format!("incomplete HTTP body: {e}"))?;
    }

    Ok(match String::from_utf8(payload) {
        Ok(text) => json!({
            "method": method,
            "path": path,
            "headers": headers,
            "body": text,
        }),
        Err(non_utf8) => json!({
            "method": method,
            "path": path,
            "headers": headers,
            "body": STANDARD.encode(non_utf8.as_bytes()),
            "is_base64": true,
        }),
    })
}

const fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn send_cors_http_reply(stream: &mut TcpStream, code: u16, content_type: &str, body: &str) {
    let clean_ct: String = content_type.chars().filter(|c| !c.is_control()).collect();
    let effective_ct = if clean_ct.trim().is_empty() {
        "application/json"
    } else {
        clean_ct.trim()
    };
    let wire_head = format!(
        "HTTP/1.1 {code} {}\r\n\
         Content-Type: {effective_ct}\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Authorization, X-API-Key, X-Admin-Token, X-Inbound-Key, Content-Type\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        status_reason(code),
        body.len()
    );
    if stream.write_all(wire_head.as_bytes()).is_ok() && !body.is_empty() {
        if let Err(e) = stream.write_all(body.as_bytes()) {
            eprintln!("[email-multi-domain] HTTP response body write error: {e}");
        }
    }
}
