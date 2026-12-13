//! Optional native TCP HTTP server (`--serve 127.0.0.1:<port>`) for `local-http` mode,
//! enabling >30s blocking `?wait=true` generation and direct binary MP4/PNG streaming.

use super::handlers::handle_request;
use super::service::MuseStandaloneService;
use crate::providers::museai::queue::MuseJobQueue;
use base64::Engine as _;
use serde_json::{json, Value};
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const HTTP_SERVER_WORKERS: usize = 32;
const HTTP_SERVER_QUEUE_DEPTH: usize = 512;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(120);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(300);

pub fn serve_http(bind_addr: &str, service: Arc<MuseStandaloneService>) -> io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    let worker_pool = MuseJobQueue::new_recoverable(HTTP_SERVER_WORKERS, HTTP_SERVER_QUEUE_DEPTH);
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
    let b64 = base64::engine::general_purpose::STANDARD.encode(&req.body);
    let rpc_req = json!({
        "method": req.method,
        "path": req.path,
        "headers": req.headers,
        "body": String::from_utf8_lossy(&req.body),
        "body_b64": b64,
    });
    let resp = handle_request(&rpc_req, service);
    write_rpc_response_to_tcp(stream, &resp)
}

fn write_rpc_response_to_tcp(stream: &mut TcpStream, resp: &Value) -> io::Result<()> {
    let status = resp
        .get("status")
        .and_then(Value::as_u64)
        .filter(|s| (100..=599).contains(s))
        .unwrap_or(200) as u16;
    let reason = crate::http::http_status_text(status);

    let raw_bytes: Vec<u8> = if let Some(b64) = resp.get("body_b64").and_then(Value::as_str) {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap_or_default()
    } else if let Some(s) = resp.get("body").and_then(Value::as_str) {
        s.as_bytes().to_vec()
    } else {
        Vec::new()
    };

    let mut header_block = format!("HTTP/1.1 {status} {reason}\r\n");
    let mut has_ct = false;
    if let Some(map) = resp.get("headers").and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(vs) = v.as_str() {
                if !vs.contains(['\r', '\n', '\0']) {
                    if k.eq_ignore_ascii_case("content-type") {
                        has_ct = true;
                    }
                    header_block.push_str(&format!("{k}: {vs}\r\n"));
                }
            }
        }
    }
    if !has_ct {
        header_block.push_str("Content-Type: application/json\r\n");
    }
    header_block.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        raw_bytes.len()
    ));
    stream.write_all(header_block.as_bytes())?;
    stream.write_all(&raw_bytes)?;
    stream.flush()
}
