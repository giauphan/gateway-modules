//! Optional native TCP HTTP server (`--serve 127.0.0.1:<port>`) for `local-http` mode,
//! enabling >30s blocking `?wait=true` generation and direct binary MP4/PNG Range/HEAD streaming.

use super::handlers::handle_request;
use super::service::MuseStandaloneService;
use crate::providers::museai::queue::MuseJobQueue;
use base64::Engine as _;
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const MIN_HTTP_SERVER_WORKERS: usize = 32;
const MAX_HTTP_SERVER_WORKERS: usize = 128;
const HTTP_SERVER_QUEUE_DEPTH: usize = 512;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(120);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(300);

fn desired_http_workers(service: &MuseStandaloneService) -> usize {
    let cfg = service.config();
    cfg.museai_queue_workers
        .saturating_mul(4)
        .clamp(MIN_HTTP_SERVER_WORKERS, MAX_HTTP_SERVER_WORKERS)
}

pub fn serve_http(bind_addr: &str, service: Arc<MuseStandaloneService>) -> io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    let worker_pool =
        MuseJobQueue::new_recoverable(desired_http_workers(&service), HTTP_SERVER_QUEUE_DEPTH);
    eprintln!(
        "[muse-ai] local-http server listening on http://{bind_addr} (v{})",
        env!("CARGO_PKG_VERSION")
    );
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(HTTP_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HTTP_WRITE_TIMEOUT));
        let target_workers = desired_http_workers(&service);
        if worker_pool.worker_count() != target_workers {
            worker_pool.update_limits(target_workers, HTTP_SERVER_QUEUE_DEPTH);
        }
        let svc = Arc::clone(&service);
        let slot = Arc::new(std::sync::Mutex::new(Some(stream)));
        let worker_slot = Arc::clone(&slot);
        if let Err(err) = worker_pool.enqueue(move || {
            let taken = worker_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(mut conn) = taken {
                let _ = handle_tcp_connection(&mut conn, &svc);
            }
        }) {
            let taken = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(mut conn) = taken {
                let _ = crate::http::write_error(
                    &mut conn,
                    503,
                    "Service Unavailable",
                    &format!("local-http worker queue saturated: {err}"),
                );
            }
        }
    }
    Ok(())
}

pub fn handle_tcp_connection(
    stream: &mut TcpStream,
    service: &MuseStandaloneService,
) -> io::Result<()> {
    let req = match crate::http::read_request(stream) {
        Ok(r) => r,
        Err(e) => {
            return crate::http::write_error(stream, 400, "Bad Request", &e.to_string());
        }
    };
    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let mut forwarded_headers: Vec<(String, String)> = req
        .headers
        .into_iter()
        .filter(|(k, _)| !k.to_ascii_lowercase().starts_with("x-gateway-sendfile"))
        .collect();
    forwarded_headers.push(("X-Gateway-Sendfile-Capable".to_string(), "1".to_string()));
    let b64 = base64::engine::general_purpose::STANDARD.encode(&req.body);
    let rpc_req = json!({
        "method": req.method,
        "path": req.path,
        "headers": forwarded_headers,
        "body": String::from_utf8_lossy(&req.body),
        "body_b64": b64,
    });
    let resp = handle_request(&rpc_req, service);
    write_rpc_response_to_tcp(stream, &resp, is_head)
}

fn parse_sendfile_range(raw: &str) -> Option<(u64, u64)> {
    let (s, e) = raw.trim().split_once('-')?;
    let start: u64 = s.trim().parse().ok()?;
    let end: u64 = e.trim().parse().ok()?;
    (start <= end).then_some((start, end))
}

fn stream_file_slice_to_tcp(
    stream: &mut TcpStream,
    path: &Path,
    start: u64,
    mut remaining: u64,
) -> io::Result<()> {
    let mut file = File::open(path)?;
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let mut buf = [0u8; 65536];
    while remaining > 0 {
        let to_read = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let n = match file.read(&mut buf[..to_read]) {
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during sendfile streaming",
            ));
        }
        stream.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn write_rpc_response_to_tcp(
    stream: &mut TcpStream,
    resp: &Value,
    is_head: bool,
) -> io::Result<()> {
    let status = resp
        .get("status")
        .and_then(Value::as_u64)
        .filter(|s| (100..=599).contains(s))
        .unwrap_or(200) as u16;
    let reason = crate::http::http_status_text(status);

    let mut header_block = format!("HTTP/1.1 {status} {reason}\r\n");
    let mut has_ct = false;
    let mut explicit_cl: Option<u64> = None;
    let mut sendfile_path: Option<String> = None;
    let mut sendfile_range: Option<(u64, u64)> = None;

    if let Some(map) = resp.get("headers").and_then(Value::as_object) {
        for (k, v) in map {
            let Some(vs) = v.as_str() else {
                continue;
            };
            if vs.contains(['\r', '\n', '\0']) {
                continue;
            }
            if k.eq_ignore_ascii_case("x-gateway-sendfile") {
                sendfile_path = Some(vs.to_string());
                continue;
            }
            if k.eq_ignore_ascii_case("x-gateway-sendfile-range") {
                sendfile_range = parse_sendfile_range(vs);
                continue;
            }
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                explicit_cl = vs.trim().parse::<u64>().ok();
                continue;
            }
            header_block.push_str(&format!("{k}: {vs}\r\n"));
        }
    }
    if !has_ct {
        header_block.push_str("Content-Type: application/json\r\n");
    }

    if let Some(ref sf_path) = sendfile_path.filter(|_| !is_head && matches!(status, 200 | 206)) {
        let p = Path::new(sf_path);
        let file_len = std::fs::metadata(p)?.len();
        let (start, len) = match sendfile_range {
            Some((s, e)) if e < file_len => (s, e - s + 1),
            _ => (0, explicit_cl.unwrap_or(file_len).min(file_len)),
        };
        header_block.push_str(&format!(
            "Content-Length: {len}\r\nConnection: close\r\n\r\n"
        ));
        stream.write_all(header_block.as_bytes())?;
        stream_file_slice_to_tcp(stream, p, start, len)?;
        return stream.flush();
    }

    let raw_bytes: Vec<u8> = if let Some(b64) = resp.get("body_b64").and_then(Value::as_str) {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap_or_default()
    } else if let Some(s) = resp.get("body").and_then(Value::as_str) {
        s.as_bytes().to_vec()
    } else {
        Vec::new()
    };

    let content_len = if is_head {
        explicit_cl.unwrap_or(raw_bytes.len() as u64)
    } else {
        raw_bytes.len() as u64
    };
    header_block.push_str(&format!(
        "Content-Length: {content_len}\r\nConnection: close\r\n\r\n"
    ));
    stream.write_all(header_block.as_bytes())?;
    if !is_head && !raw_bytes.is_empty() {
        stream.write_all(&raw_bytes)?;
    }
    stream.flush()
}
