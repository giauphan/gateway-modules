//! Native Rust `stdio-stream` & Standalone Catch-All ESMTP/HTTP Entrypoint for `email-multi-domain`.

use anyhow::Result;
use email_multi_domain::handlers::handle_request;
use email_multi_domain::http_server::{start_http_listener_on, HttpListenerHandle};
use email_multi_domain::ports::MailStoragePort;
use email_multi_domain::rpc::{
    make_json_resp, read_bounded_stdio_line, BoundedLineOutcome, MAX_STDIO_LINE_BYTES,
};
use email_multi_domain::service::EmailMultiDomainService;
use email_multi_domain::smtp::tls::build_starttls_server_config;
use email_multi_domain::smtp::{start_smtp_listener, SmtpListenerHandle};
use email_multi_domain::storage::{
    resolve_gateway_db_path, InMemoryMailStorage, SqliteMailStorage,
};
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const HELP_TEXT: &str = "\
Usage: email-multi-domain [options]
  -V, --version          Show crate version
  -h, --help             Show CLI options
  --serve                Run persistent standalone ESMTP + HTTP daemon
  --smtp-host <HOST>     ESMTP bind address (default: 0.0.0.0)
  --smtp-port <PORT>     ESMTP TCP port (25 in --serve, 0 disables)
  --http-host <HOST>     Direct HTTP bind address (default: 127.0.0.1)
  --http-port <PORT>     Direct HTTP TCP port (8085 in --serve, 0 disables)
  --no-tls               Disable Opportunistic STARTTLS";

#[derive(Default)]
struct LaunchArgs {
    serve_daemon: bool,
    smtp_host: Option<String>,
    smtp_port: Option<u16>,
    http_host: Option<String>,
    http_port: Option<u16>,
    no_tls: bool,
}

fn parse_launch_args(args: &[String]) -> Option<LaunchArgs> {
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("email-multi-domain {}", env!("CARGO_PKG_VERSION"));
        return None;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "email-multi-domain v{}\n{HELP_TEXT}",
            env!("CARGO_PKG_VERSION")
        );
        return None;
    }

    let mut out = LaunchArgs::default();
    let mut cursor = 1;
    while cursor < args.len() {
        let flag = args[cursor].as_str();
        let next_val = args.get(cursor + 1).map(|s| s.trim());
        match (flag, next_val) {
            ("--serve", _) => {
                out.serve_daemon = true;
                cursor += 1;
            }
            ("--no-tls", _) => {
                out.no_tls = true;
                cursor += 1;
            }
            ("--smtp-host", Some(v)) => {
                out.smtp_host = Some(v.to_string());
                cursor += 2;
            }
            ("--smtp-port", Some(v)) => {
                out.smtp_port = v.parse::<u16>().ok();
                cursor += 2;
            }
            ("--http-host", Some(v)) => {
                out.http_host = Some(v.to_string());
                cursor += 2;
            }
            ("--http-port", Some(v)) => {
                out.http_port = v.parse::<u16>().ok();
                cursor += 2;
            }
            _ => cursor += 1,
        }
    }
    Some(out)
}

fn locate_module_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("EMAIL_MULTI_DOMAIN_BASE_DIR") {
        return PathBuf::from(explicit);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let nested = cwd.join("modules").join("email-multi-domain");
    if nested.is_dir() {
        nested
    } else {
        cwd
    }
}

fn open_mail_store(base_dir: &Path) -> Arc<dyn MailStoragePort> {
    let db_path = resolve_gateway_db_path(base_dir);
    match SqliteMailStorage::open(&db_path) {
        Ok(sqlite) => Arc::new(sqlite),
        Err(e) => {
            eprintln!(
                "[email-multi-domain] Warning: SQLite open ({}) failed ({e}); using in-memory store",
                db_path.display()
            );
            Arc::new(InMemoryMailStorage::new())
        }
    }
}

fn sync_local_config_json(base_dir: &Path, service: &EmailMultiDomainService) {
    let path = base_dir.join("config.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
            if let Err(e) = service.update_config(&parsed) {
                eprintln!("[email-multi-domain] Warning: config.json rejected: {e}");
            }
        }
    }
}

fn boot_optional_listeners(
    cli: &LaunchArgs,
    base_dir: &Path,
    service: &Arc<EmailMultiDomainService>,
) -> Result<(Option<SmtpListenerHandle>, Option<HttpListenerHandle>), String> {
    let cfg = service.get_config().map_err(|e| e.to_string())?;
    let smtp = bind_esmtp_if_enabled(cli, base_dir, &cfg, service)?;
    let http = bind_direct_http_if_enabled(cli, &cfg, service)?;
    Ok((smtp, http))
}

fn bind_esmtp_if_enabled(
    cli: &LaunchArgs,
    base_dir: &Path,
    cfg: &email_multi_domain::domain::MailHubConfig,
    service: &Arc<EmailMultiDomainService>,
) -> Result<Option<SmtpListenerHandle>, String> {
    let host = cli
        .smtp_host
        .clone()
        .unwrap_or_else(|| cfg.smtp_host.clone());
    let port = cli
        .smtp_port
        .unwrap_or(if cli.serve_daemon && cfg.smtp_port == 0 {
            25
        } else {
            cfg.smtp_port
        });
    if port == 0 {
        return Ok(None);
    }
    let fail_fast = cli.smtp_port.is_some() || cli.serve_daemon;
    let tls_cfg = build_starttls_server_config(
        base_dir,
        cfg.tls_enabled && !cli.no_tls,
        &cfg.tls_cert_path,
        &cfg.tls_key_path,
        &cfg.smtp_hostname,
    );
    match start_smtp_listener(
        &host,
        port,
        cfg.smtp_hostname.clone(),
        tls_cfg,
        Arc::clone(service),
    ) {
        Ok(h) => {
            eprintln!(
                "[email-multi-domain] ESMTP active on {}:{} (STARTTLS={})",
                host,
                h.port(),
                if h.has_starttls() { "ON" } else { "OFF" }
            );
            Ok(Some(h))
        }
        Err(e) if fail_fast => Err(format!(
            "ESMTP bind {host}:{port} failed: {e} (hint: sudo setcap 'cap_net_bind_service=+ep' ./email-multi-domain)"
        )),
        Err(e) => {
            eprintln!("[email-multi-domain] Warning: background ESMTP {host}:{port} skipped: {e}");
            Ok(None)
        }
    }
}

fn bind_direct_http_if_enabled(
    cli: &LaunchArgs,
    cfg: &email_multi_domain::domain::MailHubConfig,
    service: &Arc<EmailMultiDomainService>,
) -> Result<Option<HttpListenerHandle>, String> {
    let host = cli
        .http_host
        .clone()
        .unwrap_or_else(|| cfg.http_host.clone());
    let port = cli
        .http_port
        .unwrap_or(if cli.serve_daemon && cfg.http_port == 0 {
            8085
        } else {
            cfg.http_port
        });
    if port == 0 {
        return Ok(None);
    }
    let fail_fast = cli.http_port.is_some() || cli.serve_daemon;
    match start_http_listener_on(&host, port, Arc::clone(service)) {
        Ok(h) => {
            eprintln!(
                "[email-multi-domain] Direct HTTP active on {}:{}",
                host,
                h.port()
            );
            Ok(Some(h))
        }
        Err(e) if fail_fast => Err(format!("HTTP bind {host}:{port} failed: {e}")),
        Err(e) => {
            eprintln!("[email-multi-domain] Warning: background HTTP {host}:{port} skipped: {e}");
            Ok(None)
        }
    }
}

fn emit_stdio_value(val: &Value) {
    println!("{}", serde_json::to_string(val).unwrap_or_default());
}

fn run_gateway_stdio_stream(service: &EmailMultiDomainService) {
    let stdin = io::stdin();
    let mut locked = stdin.lock();
    let mut scratch = Vec::with_capacity(8192);

    loop {
        match read_bounded_stdio_line(&mut locked, &mut scratch, MAX_STDIO_LINE_BYTES) {
            Ok(BoundedLineOutcome::Eof) | Err(_) => break,
            Ok(BoundedLineOutcome::TooLarge { drained_bytes }) => {
                emit_stdio_value(&make_json_resp(
                    413,
                    &json!({
                        "ok": false,
                        "error": format!("Frame ({drained_bytes} B) exceeds {MAX_STDIO_LINE_BYTES} B cap")
                    }),
                ));
            }
            Ok(BoundedLineOutcome::InvalidUtf8) => emit_stdio_value(&make_json_resp(
                400,
                &json!({ "ok": false, "error": "Malformed UTF-8 in stdio frame" }),
            )),
            Ok(BoundedLineOutcome::Line(line)) => {
                let text = line.trim();
                if !text.is_empty() {
                    let reply = match serde_json::from_str::<Value>(text) {
                        Ok(req) => handle_request(&req, service),
                        Err(e) => make_json_resp(
                            400,
                            &json!({ "ok": false, "error": format!("Invalid JSON frame: {e}") }),
                        ),
                    };
                    emit_stdio_value(&reply);
                }
            }
        }
    }
}

fn main() -> Result<()> {
    let argv: Vec<String> = std::env::args().collect();
    let Some(cli) = parse_launch_args(&argv) else {
        return Ok(());
    };

    let base_dir = locate_module_dir();
    let storage = open_mail_store(&base_dir);
    let service = Arc::new(
        EmailMultiDomainService::new(storage)
            .map_err(|e| anyhow::anyhow!("service startup failed: {e}"))?,
    );
    sync_local_config_json(&base_dir, &service);

    let (_smtp_guard, _http_guard) = match boot_optional_listeners(&cli, &base_dir, &service) {
        Ok(pair) => pair,
        Err(fatal) => {
            eprintln!("[email-multi-domain] Fatal: {fatal}");
            std::process::exit(1);
        }
    };

    let stop_reaper = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_reaper);
    let svc_bg = Arc::clone(&service);
    let reaper = std::thread::Builder::new()
        .name("emd-reaper".to_string())
        .spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                for _ in 0..900 {
                    if stop_bg.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                if let Err(e) = svc_bg.run_retention_cleanup() {
                    eprintln!("[email-multi-domain] Retention reaper warning: {e}");
                }
            }
        });

    if cli.serve_daemon {
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
    run_gateway_stdio_stream(&service);

    stop_reaper.store(true, Ordering::Relaxed);
    if let Ok(handle) = reaper {
        if let Err(e) = handle.join() {
            eprintln!("[email-multi-domain] Reaper thread join warning: {e:?}");
        }
    }
    Ok(())
}
