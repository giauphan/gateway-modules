//! Native Rust `stdio-stream` & Optional Standalone HTTP Entrypoint for `ocr-reader`.

use anyhow::Result;
use ocr_reader::adapters::{DefaultAdapterFactory, DefaultImageCodec};
use ocr_reader::domain::OcrConfig;
use ocr_reader::handlers::handle_request;
use ocr_reader::http_server::{start_http_listener, HttpListenerHandle};
use ocr_reader::preprocess::PureRustPreprocessor;
use ocr_reader::rpc::{
    make_error_resp, read_bounded_stdio_line, BoundedLineOutcome, MAX_STDIO_LINE_BYTES,
};
use ocr_reader::service::OcrService;
use serde_json::Value;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const HELP_TEXT: &str = "\
Usage: ocr-reader [options]
  -V, --version          Show crate version
  -h, --help             Show CLI options
  --serve                Run persistent standalone HTTP/1.1 OCR server
  --http-host <HOST>     Direct HTTP bind address (default: 127.0.0.1)
  --http-port <PORT>     Direct HTTP TCP port (default: 8790 in --serve, 0 disables in stdio)
  --config <PATH>        Path to JSON config file";

#[derive(Default)]
struct LaunchArgs {
    serve: bool,
    http_host: Option<String>,
    http_port: Option<u16>,
    config_path: Option<PathBuf>,
}

fn parse_args(args: &[String]) -> Option<LaunchArgs> {
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("ocr-reader {}", env!("CARGO_PKG_VERSION"));
        return None;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("ocr-reader v{}\n{HELP_TEXT}", env!("CARGO_PKG_VERSION"));
        return None;
    }
    let mut out = LaunchArgs::default();
    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = args.get(i + 1).map(|s| s.trim());
        match (flag, next) {
            ("--serve", _) => {
                out.serve = true;
                i += 1;
            }
            ("--http-host", Some(v)) => {
                out.http_host = Some(v.to_string());
                i += 2;
            }
            ("--http-port", Some(v)) => {
                out.http_port = v.parse::<u16>().ok();
                i += 2;
            }
            ("--config", Some(v)) => {
                out.config_path = Some(PathBuf::from(v));
                i += 2;
            }
            _ => i += 1,
        }
    }
    Some(out)
}

fn load_config(explicit: Option<&Path>) -> OcrConfig {
    let candidate = explicit
        .map(PathBuf::from)
        .or_else(|| std::env::var("OCR_READER_CONFIG").ok().map(PathBuf::from))
        .unwrap_or_else(|| {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let nested = cwd.join("modules").join("ocr-reader").join("config.json");
            if nested.is_file() {
                nested
            } else {
                cwd.join("config.json")
            }
        });

    if let Ok(text) = std::fs::read_to_string(&candidate) {
        if let Ok(mut cfg) = serde_json::from_str::<OcrConfig>(&text) {
            cfg.normalize_defaults();
            return cfg;
        }
        eprintln!(
            "[ocr-reader] Warning: failed to parse {}; using defaults",
            candidate.display()
        );
    }
    OcrConfig::default()
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let Some(launch) = parse_args(&args) else {
        return Ok(());
    };

    let mut cfg = load_config(launch.config_path.as_deref());
    if let Some(h) = launch.http_host {
        cfg.http_host = h;
    }
    if let Some(p) = launch.http_port {
        cfg.http_port = p;
    } else if launch.serve && cfg.http_port == 0 {
        cfg.http_port = 8790;
    }

    let http_host = cfg.http_host.clone();
    let http_port = cfg.http_port;
    let service = Arc::new(OcrService::new(
        cfg,
        Arc::new(PureRustPreprocessor),
        Arc::new(DefaultImageCodec),
        Arc::new(DefaultAdapterFactory),
    ));

    let mut http_handle: Option<HttpListenerHandle> = if http_port > 0 {
        match start_http_listener(&http_host, http_port, Arc::clone(&service)) {
            Ok(h) => {
                eprintln!(
                    "[ocr-reader] HTTP server listening on http://{}",
                    h.local_addr()
                );
                Some(h)
            }
            Err(e) => {
                eprintln!("[ocr-reader] Warning: HTTP listener failed to bind {http_host}:{http_port}: {e}");
                if launch.serve {
                    return Err(e.into());
                }
                None
            }
        }
    } else {
        None
    };

    if launch.serve {
        let stop = Arc::new(AtomicBool::new(false));
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(250));
        }
        if let Some(mut h) = http_handle.take() {
            h.shutdown();
        }
        return Ok(());
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut scratch = Vec::with_capacity(64 * 1024);

    loop {
        match read_bounded_stdio_line(&mut reader, &mut scratch, MAX_STDIO_LINE_BYTES)? {
            BoundedLineOutcome::Eof => break,
            BoundedLineOutcome::TooLarge { drained_bytes } => {
                let err = make_error_resp(
                    413,
                    "payload_too_large",
                    &format!("stdio frame ({drained_bytes} bytes) exceeds limit"),
                );
                write_frame(&mut writer, &err)?;
            }
            BoundedLineOutcome::InvalidUtf8 => {
                let err = make_error_resp(400, "invalid_request", "stdio frame is not valid UTF-8");
                write_frame(&mut writer, &err)?;
            }
            BoundedLineOutcome::Line(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<Value>(trimmed) {
                    Ok(req) => handle_request(&req, &service),
                    Err(e) => {
                        make_error_resp(400, "invalid_request", &format!("invalid JSON frame: {e}"))
                    }
                };
                write_frame(&mut writer, &resp)?;
            }
        }
    }

    if let Some(mut h) = http_handle.take() {
        h.shutdown();
    }
    Ok(())
}

fn write_frame<W: Write>(writer: &mut W, payload: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, payload)?;
    writer.write_all(b"\n")?;
    writer.flush()
}
