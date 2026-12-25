//! Minimal HTTP/1.1 request & response primitives for standalone `muse-ai`.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;

const MAX_REQUEST_BYTES: usize = 96 * 1024 * 1024;
const MAX_HEAD_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn http_status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    }
}

pub fn io_error_to_http_status(kind: ErrorKind) -> (u16, &'static str) {
    match kind {
        ErrorKind::InvalidInput | ErrorKind::InvalidData => (400, "Bad Request"),
        ErrorKind::PermissionDenied => (401, "Unauthorized"),
        ErrorKind::NotFound => (404, "Not Found"),
        ErrorKind::WouldBlock | ErrorKind::AlreadyExists => (409, "Conflict"),
        ErrorKind::Unsupported => (501, "Not Implemented"),
        ErrorKind::TimedOut => (504, "Gateway Timeout"),
        _ => (502, "Bad Gateway"),
    }
}

pub fn write_json_ok(client: &mut TcpStream, body: &str) -> io::Result<()> {
    write!(
        client,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

pub fn write_error(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
    message: &str,
) -> io::Result<()> {
    let payload = serde_json::json!({
        "error": {
            "message": message,
            "code": status,
            "reason": reason
        }
    })
    .to_string();
    write!(
        client,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    )?;
    client.flush()
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub fn read_request(stream: &mut TcpStream) -> io::Result<Request> {
    let mut data = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
        if data.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if data.len() > MAX_HEAD_BYTES {
            return Err(io::Error::new(ErrorKind::InvalidInput, "head too large"));
        }
    }
    let split = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "incomplete request head"))?;
    let head = std::str::from_utf8(&data[..split])
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "non-utf8 request head"))?;
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or("GET /").split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let path = parts.next().unwrap_or("/").to_owned();
    if !is_token(&method) {
        return Err(io::Error::new(ErrorKind::InvalidData, "invalid method"));
    }
    let mut headers = Vec::new();
    for line in lines.take_while(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(ErrorKind::InvalidData, "malformed header"));
        };
        if !is_token(name) || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(io::Error::new(ErrorKind::InvalidData, "malformed header"));
        }
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    let length = header_value(&headers, "content-length")
        .map(|v| {
            v.trim()
                .parse::<usize>()
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid content-length"))
        })
        .transpose()?
        .unwrap_or(0);
    if length > MAX_REQUEST_BYTES {
        return Err(io::Error::new(ErrorKind::InvalidInput, "request too large"));
    }
    let mut body = data[split..].to_vec();
    if body.len() < length {
        let mut tail = vec![0u8; length - body.len()];
        stream.read_exact(&mut tail)?;
        body.extend_from_slice(&tail);
    }
    body.truncate(length);
    Ok(Request {
        method,
        path,
        headers,
        body,
    })
}
