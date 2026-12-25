//! Native Rust `stdio-stream` (singleton daemon relay + `--no-daemon` inline) and
//! `--serve` `local-http` entrypoint for standalone `muse-ai`.
#![forbid(unsafe_code)]

use muse_ai::standalone::daemon::{relay_rpc_request, run_daemon_worker, DaemonInfo};
use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::http_server::serve_http;
use muse_ai::standalone::rpc::make_json_resp;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_STDIN_LINE_BYTES: usize = 96 * 1024 * 1024; // 96 MiB max per JSON-RPC frame line

enum BoundedLine {
    Eof,
    Line,
    TooLong,
}

fn append_bounded_chunk(buf: &mut Vec<u8>, chunk: &[u8], max_bytes: usize, over_limit: &mut bool) {
    if *over_limit {
        return;
    }
    if buf.len().saturating_add(chunk.len()) <= max_bytes {
        buf.extend_from_slice(chunk);
    } else {
        *over_limit = true;
        buf.clear();
    }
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
            return Ok(if buf.is_empty() {
                BoundedLine::Eof
            } else {
                BoundedLine::Line
            });
        }

        if let Some(nl_idx) = available.iter().position(|&b| b == b'\n') {
            append_bounded_chunk(buf, &available[..nl_idx], max_bytes, &mut over_limit);
            reader.consume(nl_idx + 1);
            return Ok(if over_limit {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line
            });
        }

        let chunk_len = available.len();
        append_bounded_chunk(buf, available, max_bytes, &mut over_limit);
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

fn is_no_daemon_mode(args: &[String]) -> bool {
    args.iter().any(|a| a == "--no-daemon")
        || std::env::var("MUSE_AI_NO_DAEMON")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
}

fn write_raw_line<W: Write>(out: &mut W, raw_json: &[u8]) -> bool {
    out.write_all(raw_json).is_ok() && writeln!(out).is_ok() && out.flush().is_ok()
}

fn write_value_line<W: Write>(out: &mut W, resp: &Value) -> bool {
    serde_json::to_writer(&mut *out, resp).is_ok() && writeln!(out).is_ok() && out.flush().is_ok()
}

fn decode_trimmed_rpc_line(line_buf: &[u8]) -> Result<Option<(&str, Value)>, Value> {
    let raw_str = std::str::from_utf8(line_buf).map_err(|e| {
        make_json_resp(
            400,
            json!({ "error": format!("Invalid UTF-8 in JSON-RPC frame: {e}") }),
        )
    })?;
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = serde_json::from_str::<Value>(trimmed).map_err(|e| {
        make_json_resp(
            400,
            json!({ "error": format!("Invalid JSON-RPC frame: {e}") }),
        )
    })?;
    Ok(Some((trimmed, parsed)))
}

fn run_stdio_loop<F>(mut dispatch_rpc: F)
where
    F: FnMut(&str, &Value, &mut io::BufWriter<io::StdoutLock<'_>>) -> bool,
{
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut line_buf = Vec::with_capacity(8192);

    loop {
        match read_bounded_line(&mut reader, &mut line_buf, MAX_STDIN_LINE_BYTES) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLong) => {
                let err = make_json_resp(
                    413,
                    json!({ "error": "JSON-RPC frame exceeds 96 MiB maximum line size" }),
                );
                if !write_value_line(&mut out, &err) {
                    break;
                }
            }
            Ok(BoundedLine::Line) => match decode_trimmed_rpc_line(&line_buf) {
                Ok(None) => {}
                Ok(Some((trimmed, parsed))) => {
                    if !dispatch_rpc(trimmed, &parsed, &mut out) {
                        break;
                    }
                }
                Err(err_resp) => {
                    if !write_value_line(&mut out, &err_resp) {
                        break;
                    }
                }
            },
            Err(e) => {
                eprintln!("[muse-ai] stdin read error: {e}");
                break;
            }
        }
    }
}

fn run_stdio_daemon_relay(base_dir: &Path) {
    let mut cached_daemon: Option<DaemonInfo> = None;
    run_stdio_loop(|trimmed, _parsed, out| {
        match relay_rpc_request(base_dir, &mut cached_daemon, trimmed.as_bytes()) {
            Ok(raw_resp) => write_raw_line(out, &raw_resp),
            Err(e) => {
                let err = make_json_resp(
                    502,
                    json!({ "error": format!("Muse daemon relay error: {e}") }),
                );
                write_value_line(out, &err)
            }
        }
    });
}

fn init_service_or_exit(base_dir: PathBuf) -> Arc<MuseStandaloneService> {
    match MuseStandaloneService::new(base_dir) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("[muse-ai] FATAL initialization error: {e}");
            std::process::exit(1);
        }
    }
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
        println!("      --no-daemon       Disable shared singleton daemon in stdio-stream mode");
        return;
    }

    let base_dir = resolve_base_dir();
    if std::env::var("GW_STATE_DIR").is_err() {
        let default_state = base_dir.join("data").join("state");
        let _ = std::fs::create_dir_all(&default_state);
        std::env::set_var("GW_STATE_DIR", &default_state);
    }

    if args.iter().any(|a| a == "--daemon-worker") {
        let service = init_service_or_exit(base_dir.clone());
        if let Err(e) = run_daemon_worker(base_dir, service) {
            eprintln!("[muse-ai] singleton daemon failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Some(bind_addr) = parse_serve_arg(&args) {
        let service = init_service_or_exit(base_dir);
        if let Err(e) = serve_http(&bind_addr, service) {
            eprintln!("[muse-ai] HTTP server failed on {bind_addr}: {e}");
            std::process::exit(1);
        }
        return;
    }

    if is_no_daemon_mode(&args) {
        let service = init_service_or_exit(base_dir);
        run_stdio_loop(|_trimmed, parsed, out| {
            let resp = handle_request(parsed, &service);
            write_value_line(out, &resp)
        });
    } else {
        run_stdio_daemon_relay(&base_dir);
    }
}
