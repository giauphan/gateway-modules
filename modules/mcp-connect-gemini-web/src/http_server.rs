//! Interface Adapter: Standalone multi-threaded HTTP/1.1 MCP Streamable HTTP server
//! (`127.0.0.1:8788`), drop-in compatible with `agy_mcp_server.py`.

use crate::domain::{redact_mcp_path, MAX_HTTP_BODY_BYTES, SERVICE_NAME};
use crate::ports::CommandRunner;
use crate::service::{jsonrpc_error, BridgeService};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const MAX_HEADER_LINE_BYTES: usize = 8192;
const MAX_HEADER_COUNT: usize = 64;

/// Runs the standalone Streamable HTTP server on `bind_addr` (e.g. `127.0.0.1:8788`).
///
/// # Errors
/// Returns an `io::Error` if binding the TCP listener fails.
pub fn run_http_server<R: CommandRunner + 'static>(
    bind_addr: &str,
    service: &Arc<BridgeService<R>>,
) -> io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    let _ = service.mark_http_listener_started();
    let local_addr = listener.local_addr()?;
    let cfg = service.config_snapshot();
    let secret = service.secret_snapshot();

    eprintln!(
        "[agy-mcp-bridge] Starting {SERVICE_NAME} v{} on http://{local_addr}",
        env!("CARGO_PKG_VERSION")
    );
    eprintln!(
        "[agy-mcp-bridge] Allowed workspace root : {}",
        cfg.allowed_root.display()
    );
    eprintln!(
        "[agy-mcp-bridge] Default workdir        : {}",
        cfg.default_workdir.display()
    );
    eprintln!("[agy-mcp-bridge] agy binary path        : {}", cfg.agy_bin);
    eprintln!("[agy-mcp-bridge] MCP Endpoint path      : /mcp/{secret}");
    eprintln!("[agy-mcp-bridge] Paste into Gemini Web  : https://<YOUR-HTTPS-DOMAIN>/mcp/{secret}");

    serve_listener(&listener, service)
}

/// Ensures the local Streamable HTTP server is listening in a background thread
/// so a local Cloudflare Tunnel can forward to `http://<host>:<port>` even when
/// running in Toolcase Gateway `stdio-stream` mode.
///
/// # Errors
/// Returns an error if binding fails for a reason other than `AddrInUse`.
pub fn ensure_background_http_server<R: CommandRunner + 'static>(
    service: &Arc<BridgeService<R>>,
) -> Result<(), String> {
    if !service.mark_http_listener_started() {
        return Ok(());
    }
    let cfg = service.config_snapshot();
    let bind_addr = format!("{}:{}", cfg.host, cfg.port);
    match TcpListener::bind(&bind_addr) {
        Ok(listener) => {
            let svc = Arc::clone(service);
            thread::spawn(move || {
                if let Err(e) = serve_listener(&listener, &svc) {
                    eprintln!("[agy-mcp-bridge] background HTTP server error: {e}");
                }
            });
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => Ok(()),
        Err(e) => Err(format!(
            "Failed to bind local HTTP server on {bind_addr}: {e}"
        )),
    }
}

/// Accepts connections on a pre-bound [`TcpListener`] (also used by integration tests).
///
/// # Errors
/// Returns an `io::Error` if the listener encounters a fatal accept error.
pub fn serve_listener<R: CommandRunner + 'static>(
    listener: &TcpListener,
    service: &Arc<BridgeService<R>>,
) -> io::Result<()> {
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let svc = Arc::clone(service);
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, &svc) {
                        eprintln!("[agy-mcp-bridge] connection error: {e}");
                    }
                });
            }
            Err(e) => {
                eprintln!("[agy-mcp-bridge] accept error: {e}");
            }
        }
    }
    Ok(())
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// Evaluates an HTTP request against the MCP Streamable HTTP contract and returns
/// `(status_code, optional_json_body, extra_headers)`.
#[must_use]
pub fn evaluate_mcp_http_request<R: CommandRunner>(
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    raw_body: &[u8],
    service: &BridgeService<R>,
) -> (u16, Option<Value>, Vec<(&'static str, &'static str)>) {
    let path_only = path.split_once('?').map_or(path, |(p, _)| p);

    if method.eq_ignore_ascii_case("OPTIONS") {
        return (
            204,
            None,
            vec![
                ("Allow", "POST, OPTIONS, DELETE"),
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Methods", "POST, OPTIONS, DELETE"),
                (
                    "Access-Control-Allow-Headers",
                    "Content-Type, Accept, Authorization, Mcp-Session-Id",
                ),
            ],
        );
    }

    if method.eq_ignore_ascii_case("GET") && (path_only == "/healthz" || path_only == "/health") {
        return (
            200,
            Some(json!({
                "ok": true,
                "service": SERVICE_NAME,
                "version": env!("CARGO_PKG_VERSION")
            })),
            Vec::new(),
        );
    }

    if !service.is_authorized(path_only, auth_header) {
        return (404, Some(json!({ "error": "Not found" })), Vec::new());
    }

    if method.eq_ignore_ascii_case("GET") {
        return (
            405,
            Some(json!({
                "error": "Stateless Streamable HTTP server; send JSON-RPC requests via POST."
            })),
            vec![("Allow", "POST, OPTIONS, DELETE")],
        );
    }

    if method.eq_ignore_ascii_case("DELETE") {
        return (204, None, Vec::new());
    }

    if !method.eq_ignore_ascii_case("POST") {
        return (
            405,
            Some(json!({ "error": "Method not allowed" })),
            vec![("Allow", "POST, OPTIONS, DELETE")],
        );
    }

    if raw_body.is_empty() || raw_body.len() > MAX_HTTP_BODY_BYTES {
        return (
            400,
            Some(jsonrpc_error(
                &Value::Null,
                -32600,
                "Invalid Content-Length",
            )),
            Vec::new(),
        );
    }

    let Ok(payload) = serde_json::from_slice::<Value>(raw_body) else {
        return (
            400,
            Some(jsonrpc_error(&Value::Null, -32700, "Parse error")),
            Vec::new(),
        );
    };

    match payload {
        Value::Array(items) => {
            if items.is_empty() {
                return (
                    400,
                    Some(jsonrpc_error(&Value::Null, -32600, "Empty batch")),
                    Vec::new(),
                );
            }
            let mut responses = Vec::with_capacity(items.len());
            for item in &items {
                if item.is_object() {
                    if let Some(resp) = service.dispatch_jsonrpc(item) {
                        responses.push(resp);
                    }
                }
            }
            if responses.is_empty() {
                (202, None, Vec::new())
            } else {
                (200, Some(Value::Array(responses)), Vec::new())
            }
        }
        Value::Object(_) => match service.dispatch_jsonrpc(&payload) {
            None => (202, None, Vec::new()),
            Some(resp) => (200, Some(resp), Vec::new()),
        },
        _ => (
            400,
            Some(jsonrpc_error(&Value::Null, -32600, "Invalid Request")),
            Vec::new(),
        ),
    }
}

fn handle_connection<R: CommandRunner>(
    mut stream: TcpStream,
    service: &BridgeService<R>,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let peer = stream
        .peer_addr()
        .map_or_else(|_| "unknown".to_string(), |a| a.to_string());

    let parsed = match read_http_request(&stream) {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(ReadHttpError::BodyTooLarge) => {
            let body = jsonrpc_error(&Value::Null, -32600, "Invalid Content-Length");
            return write_http_response(&mut stream, 400, Some(&body), &[]);
        }
        Err(ReadHttpError::Malformed) => {
            let body = json!({ "error": "Bad Request" });
            return write_http_response(&mut stream, 400, Some(&body), &[]);
        }
        Err(ReadHttpError::Io(e)) => return Err(e),
    };

    let auth_header = parsed.headers.get("authorization").map(String::as_str);
    let (status, payload, extra_headers) = evaluate_mcp_http_request(
        &parsed.method,
        &parsed.path,
        auth_header,
        &parsed.body,
        service,
    );

    eprintln!(
        "[agy-mcp-bridge] {peer} - \"{} {}\" {status}",
        parsed.method,
        redact_mcp_path(&parsed.path)
    );

    write_http_response(&mut stream, status, payload.as_ref(), &extra_headers)
}

enum ReadHttpError {
    BodyTooLarge,
    Malformed,
    Io(io::Error),
}

fn read_http_request(stream: &TcpStream) -> Result<Option<ParsedHttpRequest>, ReadHttpError> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = read_bounded_header_line(&mut reader, &mut request_line)?;
    if n == 0 {
        return Ok(None);
    }

    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Err(ReadHttpError::Malformed);
    };
    let Some(path) = parts.next() else {
        return Err(ReadHttpError::Malformed);
    };
    let method = method.to_string();
    let path = path.to_string();

    let mut headers = HashMap::with_capacity(16);
    for _ in 0..MAX_HEADER_COUNT {
        let mut line = String::new();
        let bytes = read_bounded_header_line(&mut reader, &mut line)?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let body = if is_chunked {
        read_chunked_body(&mut reader)?
    } else {
        let content_len = headers
            .get("content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);

        if content_len > MAX_HTTP_BODY_BYTES {
            return Err(ReadHttpError::BodyTooLarge);
        }

        let mut buf = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut buf).map_err(ReadHttpError::Io)?;
        }
        buf
    };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, ReadHttpError> {
    let mut out = Vec::new();
    let mut size_line = String::new();

    loop {
        let n = read_bounded_header_line(reader, &mut size_line)?;
        if n == 0 {
            return Err(ReadHttpError::Malformed);
        }
        let hex_part = size_line.split(';').next().map_or("", str::trim);
        let chunk_size =
            usize::from_str_radix(hex_part, 16).map_err(|_| ReadHttpError::Malformed)?;
        if chunk_size == 0 {
            // Consume trailing headers until empty line
            let mut trailer = String::new();
            for _ in 0..MAX_HEADER_COUNT {
                let tn = read_bounded_header_line(reader, &mut trailer)?;
                if tn == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return Err(ReadHttpError::BodyTooLarge);
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(ReadHttpError::Io)?;

        // Consume chunk trailing CRLF / LF
        let mut crlf = String::new();
        let _ = read_bounded_header_line(reader, &mut crlf)?;
    }

    Ok(out)
}

fn read_bounded_header_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
) -> Result<usize, ReadHttpError> {
    out.clear();
    let mut limited = reader.take((MAX_HEADER_LINE_BYTES + 1) as u64);
    let bytes = limited.read_line(out).map_err(ReadHttpError::Io)?;
    if bytes > MAX_HEADER_LINE_BYTES {
        return Err(ReadHttpError::Malformed);
    }
    Ok(bytes)
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    payload: Option<&Value>,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let body_bytes = match payload {
        Some(val) => serde_json::to_vec(val).unwrap_or_default(),
        None => Vec::new(),
    };

    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    };

    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body_bytes.len()
    );
    if payload.is_some() {
        resp.push_str("Content-Type: application/json; charset=utf-8\r\n");
    }
    for (k, v) in extra_headers {
        resp.push_str(k);
        resp.push_str(": ");
        resp.push_str(v);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");

    stream.write_all(resp.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes)?;
    }
    stream.flush()
}
