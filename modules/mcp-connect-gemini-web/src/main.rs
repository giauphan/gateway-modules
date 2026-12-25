//! Native Rust entrypoint for `mcp-connect-gemini-web`.
//!
//! Supports two runtime modes:
//! - Default (no args): Toolcase Gateway `stdio-stream` JSON-RPC framing loop.
//! - `--serve` / `serve`: Standalone multi-threaded HTTP/1.1 MCP Streamable HTTP server
//!   (drop-in replacement for `agy_mcp_server.py` on `127.0.0.1:8788`).

use mcp_connect_gemini_web::domain::MODULE_ID;
use mcp_connect_gemini_web::handlers::{handle_request, make_json_resp};
use mcp_connect_gemini_web::http_server::run_http_server;
use mcp_connect_gemini_web::runner::SystemCommandRunner;
use mcp_connect_gemini_web::secret::{load_bridge_config, load_or_create_secret};
use mcp_connect_gemini_web::service::BridgeService;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;

const MAX_STDIN_LINE_BYTES: usize = 4 * 1024 * 1024;

enum BoundedLine {
    Eof,
    Line,
    TooLong,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLine> {
    buf.clear();
    let mut over_limit = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if over_limit {
                return Ok(BoundedLine::TooLong);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line);
        }

        if let Some(nl_idx) = available.iter().position(|&b| b == b'\n') {
            if !over_limit {
                if buf.len().saturating_add(nl_idx) <= max_bytes {
                    buf.extend_from_slice(&available[..nl_idx]);
                } else {
                    over_limit = true;
                    buf.clear();
                }
            }
            reader.consume(nl_idx + 1);
            return Ok(if over_limit {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line
            });
        }

        let chunk_len = available.len();
        if !over_limit {
            if buf.len().saturating_add(chunk_len) <= max_bytes {
                buf.extend_from_slice(available);
            } else {
                over_limit = true;
                buf.clear();
            }
        }
        reader.consume(chunk_len);
    }
}

fn resolve_base_dir() -> PathBuf {
    std::env::var("MCP_CONNECT_GEMINI_WEB_BASE_DIR").map_or_else(
        |_| {
            let cur = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if cur.join("modules").join(MODULE_ID).is_dir() {
                cur.join("modules").join(MODULE_ID)
            } else {
                cur
            }
        },
        PathBuf::from,
    )
}

fn print_help() {
    println!("MCP Connect Gemini Web v{}", env!("CARGO_PKG_VERSION"));
    println!("Usage: {MODULE_ID} [options]");
    println!("  (no args)            Run Toolcase Gateway stdio-stream JSON-RPC loop");
    println!("  --serve, serve       Run standalone MCP Streamable HTTP server");
    println!("  --cloudflare         Auto-start local cloudflared HTTPS tunnel (Quick or Named)");
    println!(
        "  --host <ADDR>        Override standalone bind host (default: AGY_MCP_HOST / 127.0.0.1)"
    );
    println!("  --port <PORT>        Override standalone bind port (default: AGY_MCP_PORT / 8788)");
    println!("  -V, --version        Print version information");
    println!("  -h, --help           Print help information");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("{MODULE_ID} {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return;
    }

    let serve_mode = args.iter().any(|a| a == "--serve" || a == "serve");
    let cli_cloudflare = args.iter().any(|a| a == "--cloudflare");
    let mut host_override: Option<String> = None;
    let mut port_override: Option<u16> = None;
    let mut idx = 1;
    while idx < args.len() {
        if args[idx] == "--host" {
            if let Some(val) = args.get(idx + 1) {
                host_override = Some(val.clone());
                idx += 2;
                continue;
            }
        } else if args[idx] == "--port" {
            if let Some(val) = args.get(idx + 1).and_then(|v| v.parse::<u16>().ok()) {
                port_override = Some(val);
                idx += 2;
                continue;
            }
        }
        idx += 1;
    }

    let base_dir = resolve_base_dir();
    let mut config = load_bridge_config(&base_dir);
    if let Some(h) = host_override {
        config.host = h;
    }
    if let Some(p) = port_override {
        config.port = p;
    }

    let secret = match load_or_create_secret(config.mcp_secret.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[{MODULE_ID}] FATAL: secret key initialization failed: {e}");
            std::process::exit(1);
        }
    };

    let bind_addr = format!("{}:{}", config.host, config.port);
    let enable_cloudflare = cli_cloudflare || config.cloudflare_auto_start;
    let runner = Arc::new(SystemCommandRunner::new());
    let service = Arc::new(BridgeService::with_base_dir(
        config,
        secret,
        runner,
        base_dir.clone(),
    ));

    if serve_mode {
        if enable_cloudflare {
            let svc_cf = Arc::clone(&service);
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(300));
                match svc_cf.start_cloudflare_tunnel(None, None) {
                    Ok(status) => {
                        if let Some(url) = status.gemini_mcp_url {
                            eprintln!(
                                "[agy-mcp-bridge] Cloudflare Tunnel READY — Paste into Gemini Web:\n  {url}"
                            );
                        } else if let Some(pub_url) = status.public_url {
                            eprintln!("[agy-mcp-bridge] Cloudflare Tunnel active: {pub_url}");
                        } else {
                            eprintln!(
                                "[agy-mcp-bridge] Cloudflare Tunnel started (pid {:?})",
                                status.pid
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("[agy-mcp-bridge] Cloudflare Tunnel start failed: {e}");
                    }
                }
            });
        }
        if let Err(e) = run_http_server(&bind_addr, &service) {
            eprintln!("[{MODULE_ID}] FATAL: HTTP server failed on {bind_addr}: {e}");
            std::process::exit(1);
        }
        return;
    }

    run_stdio_loop(&service, &base_dir);
}

fn run_stdio_loop(service: &Arc<BridgeService<SystemCommandRunner>>, base_dir: &std::path::Path) {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut line_buf = Vec::with_capacity(8192);

    loop {
        let resp = match read_bounded_line(&mut reader, &mut line_buf, MAX_STDIN_LINE_BYTES) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLong) => make_json_resp(
                413,
                &json!({ "error": "JSON-RPC frame exceeds 4 MiB maximum line size" }),
            ),
            Ok(BoundedLine::Line) => match std::str::from_utf8(&line_buf) {
                Ok(raw_str) => {
                    let trimmed = raw_str.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Value>(trimmed) {
                        Ok(req) => handle_request(&req, service, base_dir),
                        Err(e) => make_json_resp(
                            400,
                            &json!({ "error": format!("Invalid JSON-RPC frame: {e}") }),
                        ),
                    }
                }
                Err(e) => make_json_resp(
                    400,
                    &json!({ "error": format!("Invalid UTF-8 in JSON-RPC frame: {e}") }),
                ),
            },
            Err(e) => {
                eprintln!("[{MODULE_ID}] stdin read error: {e}");
                break;
            }
        };

        if let Err(e) = serde_json::to_writer(&mut out, &resp) {
            eprintln!("[{MODULE_ID}] stdout write error: {e}");
            break;
        }
        if let Err(e) = writeln!(out) {
            eprintln!("[{MODULE_ID}] stdout newline error: {e}");
            break;
        }
        if let Err(e) = out.flush() {
            eprintln!("[{MODULE_ID}] stdout flush error: {e}");
            break;
        }
    }
}
