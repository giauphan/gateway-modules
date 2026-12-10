//! Native Rust stdio-stream entrypoint for `gemini-web-module`.

use gemini_web_module::client::LiveGeminiClient;
use gemini_web_module::handlers::handle_request;
use gemini_web_module::rpc::make_json_resp;
use gemini_web_module::service::GeminiWebService;
use gemini_web_module::storage::SqliteTaskRepository;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("gemini-web-module {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Gemini Web Module v{}", env!("CARGO_PKG_VERSION"));
        println!("Usage: gemini-web-module [options]");
        println!("  -V, --version    Print version information");
        println!("  -h, --help       Print help information");
        return;
    }

    let base_dir = std::env::var("GEMINI_WEB_BASE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let cur = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if cur.join("modules").join("gemini-web-module").is_dir() {
                cur.join("modules").join("gemini-web-module")
            } else {
                cur
            }
        });

    let repo = match SqliteTaskRepository::new(&base_dir) {
        Ok(r) => Arc::new(r),
        Err(e) => {
            eprintln!("[gemini-web-module] FATAL: SQLite initialization failed: {e}");
            std::process::exit(1);
        }
    };
    let client = Arc::new(LiveGeminiClient::new());
    let service = GeminiWebService::new(repo, client);

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[gemini-web-module] stdin read error: {e}");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_request(&req, &service),
            Err(e) => make_json_resp(
                400,
                json!({ "error": format!("Invalid JSON-RPC frame: {e}") }),
            ),
        };
        if let Err(e) = serde_json::to_writer(&mut out, &resp) {
            eprintln!("[gemini-web-module] stdout write error: {e}");
            break;
        }
        if let Err(e) = writeln!(out) {
            eprintln!("[gemini-web-module] stdout newline error: {e}");
            break;
        }
        if let Err(e) = out.flush() {
            eprintln!("[gemini-web-module] stdout flush error: {e}");
            break;
        }
    }
}
