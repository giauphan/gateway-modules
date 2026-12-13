//! Native Rust `stdio-stream` (and optional `--serve` `local-http`) entrypoint for `muse-ai`.
#![forbid(unsafe_code)]

use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::http_server::serve_http;
use muse_ai::standalone::rpc::make_json_resp;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;

const MAX_STDIN_LINE_BYTES: usize = 32 * 1024 * 1024; // 32 MiB max per JSON-RPC frame line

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
    if let Ok(explicit) = std::env::var("MUSE_AI_BASE_DIR") {
        if !explicit.trim().is_empty() {
            return PathBuf::from(explicit);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("module.json").is_file() {
                return dir.to_path_buf();
            }
        }
    }
    let cur = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cur.join("modules").join("muse-ai").is_dir() {
        cur.join("modules").join("muse-ai")
    } else {
        cur
    }
}

fn parse_serve_arg(args: &[String]) -> Option<String> {
    let mut idx = 1;
    while idx < args.len() {
        if args[idx] == "--serve" {
            return args.get(idx + 1).cloned();
        }
        if let Some(addr) = args[idx].strip_prefix("--serve=") {
            return Some(addr.to_string());
        }
        idx += 1;
    }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("muse-ai {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Muse AI Standalone Module v{}", env!("CARGO_PKG_VERSION"));
        println!("Usage: muse-ai [options]");
        println!("  -V, --version         Print version information");
        println!("  -h, --help            Print help information");
        println!("      --serve <ADDR>    Run in local-http server mode (e.g. 127.0.0.1:18991)");
        return;
    }

    let base_dir = resolve_base_dir();
    let service = match MuseStandaloneService::new(base_dir) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("[muse-ai] FATAL initialization error: {e}");
            std::process::exit(1);
        }
    };

    if let Some(bind_addr) = parse_serve_arg(&args) {
        if let Err(e) = serve_http(&bind_addr, service) {
            eprintln!("[muse-ai] HTTP server failed on {bind_addr}: {e}");
            std::process::exit(1);
        }
        return;
    }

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
                json!({ "error": "JSON-RPC frame exceeds 32 MiB maximum line size" }),
            ),
            Ok(BoundedLine::Line) => match std::str::from_utf8(&line_buf) {
                Ok(raw_str) => {
                    let trimmed = raw_str.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Value>(trimmed) {
                        Ok(req) => handle_request(&req, &service),
                        Err(e) => make_json_resp(
                            400,
                            json!({ "error": format!("Invalid JSON-RPC frame: {e}") }),
                        ),
                    }
                }
                Err(e) => make_json_resp(
                    400,
                    json!({ "error": format!("Invalid UTF-8 in JSON-RPC frame: {e}") }),
                ),
            },
            Err(e) => {
                eprintln!("[muse-ai] stdin read error: {e}");
                break;
            }
        };

        if serde_json::to_writer(&mut out, &resp).is_err()
            || writeln!(out).is_err()
            || out.flush().is_err()
        {
            break;
        }
    }
}
