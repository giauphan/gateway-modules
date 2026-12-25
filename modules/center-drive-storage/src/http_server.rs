//! Standalone bounded HTTP/1.1 transport plane for `center-drive-storage` uploads & OAuth callbacks.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::handlers::handle_request;
use crate::service::CenterDriveService;

const WORKER_CONCURRENCY_CAP: usize = 64;
const UPLOAD_WIRE_CAP_BYTES: usize = 68 * 1024 * 1024;
const HEADER_COUNT_CAP: usize = 128;
const HEADER_LINE_CAP_BYTES: usize = 8192;

pub struct HttpListenerHandle {
    bound_addr: SocketAddr,
    halt: Arc<AtomicBool>,
    acceptor: Option<std::thread::JoinHandle<()>>,
}

impl HttpListenerHandle {
    pub const fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub const fn port(&self) -> u16 {
        self.bound_addr.port()
    }

    pub fn shutdown(&mut self) {
        self.halt.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.bound_addr, Duration::from_millis(120));
        if let Some(worker) = self.acceptor.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for HttpListenerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ParsedWireHead {
    verb: String,
    uri: String,
    headers: Map<String, Value>,
    body_len: usize,
    mime: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireHeadError {
    ClosedEof,
    BadRequest,
    TooManyHeaders,
}

pub fn start_http_listener(
    host: &str,
    port: u16,
    service: Arc<CenterDriveService>,
) -> io::Result<HttpListenerHandle> {
    let addr_host = if host.trim().is_empty() {
        "127.0.0.1"
    } else {
        host.trim()
    };
    let sock = TcpListener::bind((addr_host, port))?;
    let bound_addr = sock.local_addr()?;
    let halt = Arc::new(AtomicBool::new(false));
    let halt_rx = Arc::clone(&halt);
    let inflight = Arc::new(AtomicUsize::new(0));

    let acceptor = std::thread::Builder::new()
        .name("center-drive-http".to_owned())
        .spawn(move || accept_drive_connections(&sock, &halt_rx, &inflight, &service))?;

    Ok(HttpListenerHandle {
        bound_addr,
        halt,
        acceptor: Some(acceptor),
    })
}

fn accept_drive_connections(
    sock: &TcpListener,
    halt: &AtomicBool,
    inflight: &Arc<AtomicUsize>,
    service: &Arc<CenterDriveService>,
) {
    for next_conn in sock.incoming() {
        if halt.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut tcp) = next_conn else {
            continue;
        };
        if !claim_worker_slot(inflight) {
            send_http_frame(
                &mut tcp,
                503,
                "application/json",
                None,
                br#"{"ok":false,"code":"rate_limited","error":"drive hub busy"}"#,
            );
            continue;
        }
        let hub = Arc::clone(service);
        let counter = Arc::clone(inflight);
        if std::thread::Builder::new()
            .spawn(move || {
                handle_drive_socket(tcp, &hub);
                counter.fetch_sub(1, Ordering::AcqRel);
            })
            .is_err()
        {
            inflight.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn claim_worker_slot(inflight: &AtomicUsize) -> bool {
    inflight
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < WORKER_CONCURRENCY_CAP).then_some(n + 1)
        })
        .is_ok()
}

fn handle_drive_socket(stream: TcpStream, service: &CenterDriveService) {
    let io_timeout = Some(Duration::from_secs(30));
    let _ = stream.set_read_timeout(io_timeout);
    let _ = stream.set_write_timeout(io_timeout);
    let Ok(mut out_sock) = stream.try_clone() else {
        return;
    };
    let mut buf_in = BufReader::new(stream);

    let head = match read_wire_head(&mut buf_in) {
        Ok(h) => h,
        Err(WireHeadError::ClosedEof) => return,
        Err(WireHeadError::BadRequest) => {
            send_http_frame(
                &mut out_sock,
                400,
                "application/json",
                None,
                br#"{"ok":false,"code":"invalid_request","error":"malformed HTTP request header"}"#,
            );
            return;
        }
        Err(WireHeadError::TooManyHeaders) => {
            send_http_frame(
                &mut out_sock,
                431,
                "application/json",
                None,
                br#"{"ok":false,"code":"headers_too_large","error":"HTTP header count exceeds limit"}"#,
            );
            return;
        }
    };
    if head.body_len > UPLOAD_WIRE_CAP_BYTES {
        send_http_frame(
            &mut out_sock,
            413,
            "application/json",
            None,
            br#"{"ok":false,"code":"payload_too_large","error":"upload exceeds wire cap"}"#,
        );
        return;
    }

    let mut payload = vec![0u8; head.body_len];
    if head.body_len > 0 && buf_in.read_exact(&mut payload).is_err() {
        send_http_frame(
            &mut out_sock,
            400,
            "application/json",
            None,
            br#"{"ok":false,"code":"invalid_request","error":"incomplete HTTP upload body"}"#,
        );
        return;
    }

    let rpc_req = build_ipc_envelope(head, &payload);
    let rpc_resp = handle_request(&rpc_req, service);
    forward_ipc_response(&mut out_sock, &rpc_resp);
}

fn read_wire_head<R: BufRead>(reader: &mut R) -> Result<ParsedWireHead, WireHeadError> {
    let start =
        next_crlf_line(reader, HEADER_LINE_CAP_BYTES).map_err(|_| WireHeadError::BadRequest)?;
    if start.is_empty() {
        return Err(WireHeadError::ClosedEof);
    }
    let (verb, uri) = parse_request_start_line(&start)?;

    let mut headers = Map::new();
    let mut seen_cl: Option<usize> = None;
    let mut mime = String::new();

    for idx in 0..=HEADER_COUNT_CAP {
        let raw_hdr =
            next_crlf_line(reader, HEADER_LINE_CAP_BYTES).map_err(|_| WireHeadError::BadRequest)?;
        if raw_hdr.is_empty() {
            return Ok(ParsedWireHead {
                verb,
                uri,
                headers,
                body_len: seen_cl.unwrap_or(0),
                mime,
            });
        }
        if idx == HEADER_COUNT_CAP {
            return Err(WireHeadError::TooManyHeaders);
        }
        apply_header_line(&raw_hdr, &mut headers, &mut seen_cl, &mut mime)?;
    }
    Err(WireHeadError::TooManyHeaders)
}

fn parse_request_start_line(line: &str) -> Result<(String, String), WireHeadError> {
    let mut tokens = line.split_whitespace();
    let verb = tokens.next().ok_or(WireHeadError::BadRequest)?.to_owned();
    let uri = tokens.next().ok_or(WireHeadError::BadRequest)?.to_owned();
    Ok((verb, uri))
}

fn apply_header_line(
    raw_hdr: &str,
    headers: &mut Map<String, Value>,
    seen_cl: &mut Option<usize>,
    mime: &mut String,
) -> Result<(), WireHeadError> {
    let (name, val) = raw_hdr.split_once(':').ok_or(WireHeadError::BadRequest)?;
    let norm_key = name.trim().to_ascii_lowercase();
    let clean_val = val.trim().to_owned();
    if norm_key == "content-length" {
        let parsed = clean_val
            .parse::<usize>()
            .map_err(|_| WireHeadError::BadRequest)?;
        if let Some(prev) = *seen_cl {
            if prev != parsed {
                return Err(WireHeadError::BadRequest);
            }
        }
        *seen_cl = Some(parsed);
    } else if norm_key == "content-type" {
        mime.clone_from(&clean_val);
    }
    headers.insert(norm_key, Value::String(clean_val));
    Ok(())
}

fn build_ipc_envelope(head: ParsedWireHead, payload: &[u8]) -> Value {
    let mime_lc = head.mime.to_ascii_lowercase();
    let textual =
        mime_lc.is_empty() || mime_lc.contains("application/json") || mime_lc.starts_with("text/");
    let (encoded_body, is_b64) = if textual {
        (String::from_utf8_lossy(payload).into_owned(), false)
    } else {
        (STANDARD.encode(payload), true)
    };
    json!({
        "method": head.verb,
        "path": head.uri,
        "headers": Value::Object(head.headers),
        "body": encoded_body,
        "is_base64": is_b64,
    })
}

fn forward_ipc_response(out_sock: &mut TcpStream, resp: &Value) {
    let code = resp
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(500);
    let hdr_obj = resp.get("headers");
    let ctype = hdr_obj
        .and_then(|h| h.get("content-type"))
        .and_then(Value::as_str)
        .unwrap_or("application/json; charset=utf-8");
    let cdisp = hdr_obj
        .and_then(|h| h.get("content-disposition"))
        .and_then(Value::as_str);
    let body_str = resp.get("body").and_then(Value::as_str).unwrap_or("");

    if let Some(b64) = resp
        .get("body_b64")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let raw = STANDARD.decode(b64).unwrap_or_default();
        send_http_frame(out_sock, code, ctype, cdisp, &raw);
    } else if resp
        .get("is_base64")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let raw = STANDARD.decode(body_str).unwrap_or_default();
        send_http_frame(out_sock, code, ctype, cdisp, &raw);
    } else {
        send_http_frame(out_sock, code, ctype, cdisp, body_str.as_bytes());
    }
}

fn next_crlf_line<R: BufRead>(reader: &mut R, cap: usize) -> io::Result<String> {
    let mut raw = Vec::with_capacity(96);
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(nl_idx) = available.iter().position(|&b| b == b'\n') {
            if raw.len().saturating_add(nl_idx) > cap {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP header line overflow",
                ));
            }
            raw.extend_from_slice(&available[..nl_idx]);
            reader.consume(nl_idx + 1);
            break;
        }
        let chunk_len = available.len();
        if raw.len().saturating_add(chunk_len) > cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header line overflow",
            ));
        }
        raw.extend_from_slice(available);
        reader.consume(chunk_len);
    }
    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

const fn http_status_label(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Internal Server Error",
    }
}

fn send_http_frame(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    disposition: Option<&str>,
    body: &[u8],
) {
    let disp_line = match disposition {
        Some(d) => format!("Content-Disposition: {d}\r\n"),
        None => String::new(),
    };
    let preface = format!(
        "HTTP/1.1 {status} {}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         {disp_line}\
         Cache-Control: no-cache, no-store, must-revalidate\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        http_status_label(status),
        body.len()
    );
    if stream.write_all(preface.as_bytes()).is_ok() && !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}
