//! Optional Standalone Multithreaded HTTP/1.1 Listener for Direct OCR Requests.

use crate::handlers::handle_request;
use crate::service::OcrService;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_ACTIVE_CONNS: usize = 64;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADERS: usize = 128;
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
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(200));
        if let Some(h) = self.join_handle.take() {
            if let Err(e) = h.join() {
                eprintln!("[ocr-reader] Warning: HTTP listener join error: {e:?}");
            }
        }
    }
}

impl Drop for HttpListenerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a direct HTTP/1.1 listener on `<host>:<port>` (supporting JSON, raw `image/*`, and multipart).
///
/// # Errors
/// Returns `io::Error` if binding or thread spawning fails.
pub fn start_http_listener(
    host: &str,
    port: u16,
    service: Arc<OcrService>,
) -> io::Result<HttpListenerHandle> {
    let bind_host = if host.trim().is_empty() {
        "127.0.0.1"
    } else {
        host.trim()
    };
    let listener = TcpListener::bind((bind_host, port))?;
    let local_addr = listener.local_addr()?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop_flag);
    let active = Arc::new(AtomicUsize::new(0));

    let join_handle = std::thread::Builder::new()
        .name("ocr-http-accept".to_string())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_loop.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(mut stream) = incoming {
                    if !try_acquire(&active) {
                        write_raw_response(
                            &mut stream,
                            503,
                            "application/json",
                            r#"{"ok":false,"code":"rate_limited","error":"server busy"}"#,
                        );
                        continue;
                    }
                    let svc = Arc::clone(&service);
                    let slots = Arc::clone(&active);
                    if let Err(e) = std::thread::Builder::new()
                        .name("ocr-http-worker".to_string())
                        .spawn(move || {
                            serve_connection(stream, &svc);
                            slots.fetch_sub(1, Ordering::AcqRel);
                        })
                    {
                        active.fetch_sub(1, Ordering::AcqRel);
                        eprintln!("[ocr-reader] HTTP worker spawn error: {e}");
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

fn try_acquire(counter: &AtomicUsize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= MAX_ACTIVE_CONNS {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
}

fn serve_connection(stream: TcpStream, service: &OcrService) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);

    let Ok(request_line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES) else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return;
    };
    let Some(path) = parts.next() else {
        return;
    };

    let mut headers = serde_json::Map::new();
    let mut content_length = 0usize;
    let mut content_type = String::new();
    for _ in 0..MAX_HEADERS {
        let Ok(line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES) else {
            return;
        };
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            } else if key == "content-type" {
                content_type.clone_from(&val);
            }
            headers.insert(key, Value::String(val));
        }
    }

    if content_length > MAX_HTTP_BODY_BYTES {
        write_raw_response(
            &mut writer,
            413,
            "application/json",
            r#"{"ok":false,"code":"payload_too_large","error":"HTTP body exceeds limit"}"#,
        );
        return;
    }

    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body_bytes).is_err() {
        write_raw_response(
            &mut writer,
            400,
            "application/json",
            r#"{"ok":false,"code":"invalid_request","error":"truncated HTTP request body"}"#,
        );
        return;
    }

    let is_binary = {
        let low = content_type.to_ascii_lowercase();
        low.starts_with("image/")
            || low.starts_with("application/octet-stream")
            || low.contains("multipart/form-data")
    };

    let req_envelope = if is_binary {
        json!({
            "method": method,
            "path": path,
            "headers": Value::Object(headers),
            "body": STANDARD.encode(&body_bytes),
            "is_base64": true,
        })
    } else {
        json!({
            "method": method,
            "path": path,
            "headers": Value::Object(headers),
            "body": String::from_utf8_lossy(&body_bytes).into_owned(),
            "is_base64": false,
        })
    };

    let resp = handle_request(&req_envelope, service);
    let status = resp
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|s| u16::try_from(s).ok())
        .unwrap_or(500);
    let resp_ct = resp
        .get("headers")
        .and_then(|h| h.get("content-type"))
        .and_then(Value::as_str)
        .unwrap_or("application/json; charset=utf-8");
    let resp_body = resp.get("body").and_then(Value::as_str).unwrap_or("");
    write_raw_response(&mut writer, status, resp_ct, resp_body);
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<String> {
    let mut buf = Vec::with_capacity(128);
    let mut total = 0usize;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            total = total.saturating_add(pos);
            if total > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header line too large",
                ));
            }
            buf.extend_from_slice(&chunk[..pos]);
            reader.consume(pos + 1);
            break;
        }
        let len = chunk.len();
        total = total.saturating_add(len);
        if total > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header line too large",
            ));
        }
        buf.extend_from_slice(chunk);
        reader.consume(len);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    }
}

fn write_raw_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-cache, no-store, must-revalidate\r\nX-Content-Type-Options: nosniff\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nConnection: close\r\n\r\n",
        reason_phrase(status),
        body.len()
    );
    if let Err(e) = stream.write_all(head.as_bytes()) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("[ocr-reader] Warning: HTTP header write error: {e}");
        }
        return;
    }
    if !body.is_empty() {
        if let Err(e) = stream.write_all(body.as_bytes()) {
            if e.kind() != io::ErrorKind::BrokenPipe {
                eprintln!("[ocr-reader] Warning: HTTP body write error: {e}");
            }
        }
    }
    if let Err(e) = stream.flush() {
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("[ocr-reader] Warning: HTTP flush error: {e}");
        }
    }
}
