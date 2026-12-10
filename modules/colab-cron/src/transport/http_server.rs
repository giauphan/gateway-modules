//! Lightweight Native HTTP/1.1 Listener for Direct Multi-Colab Worker Polling & Webhooks.
//!
//! Binds to `127.0.0.1` by default and routes requests through `handle_request_with_origin`
//! with `TransportOrigin::DirectHttp` so worker and admin endpoints fail closed without credentials.

use crate::handlers::{handle_request_with_origin, TransportOrigin};
use crate::service::ColabCronService;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const MAX_HEADER_COUNT: usize = 128;
const MAX_LINE_BYTES: usize = 8192;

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
    let handle = std::thread::Builder::new()
        .name("colab-cron-http".to_string())
        .spawn(move || {
            for incoming in listener.incoming() {
                match incoming {
                    Ok(stream) => {
                        let svc = Arc::clone(&service);
                        if let Err(e) = std::thread::Builder::new()
                            .name("colab-cron-conn".to_string())
                            .spawn(move || handle_http_connection(stream, &svc))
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

fn parse_http_request(stream: &mut TcpStream) -> Result<Value, String> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = read_bounded_line(&mut reader, &mut request_line)?;
    if n == 0 {
        return Err("empty request".to_string());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or("missing HTTP method")?
        .to_ascii_uppercase();
    let path = parts.next().ok_or("missing HTTP path")?.to_string();

    let mut headers = serde_json::Map::new();
    let mut content_length: usize = 0;
    let mut line = String::new();

    for _ in 0..=MAX_HEADER_COUNT {
        let read_n = read_bounded_line(&mut reader, &mut line)?;
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err("too many HTTP headers".to_string());
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length".to_string())?;
            }
            headers.insert(key, Value::String(val));
        }
    }

    if content_length > MAX_HTTP_BODY_BYTES {
        return Err("request body exceeds 4 MiB limit".to_string());
    }

    let mut body_bytes = vec![0_u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body_bytes)
            .map_err(|e| format!("read body failed: {e}"))?;
    }
    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

    Ok(json!({
        "method": method,
        "path": path,
        "headers": headers,
        "body": body_str
    }))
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
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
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
