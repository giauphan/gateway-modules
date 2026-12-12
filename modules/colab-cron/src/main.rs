//! Standalone Native Rust stdio-stream & Daemon Entrypoint for `colab-cron`.

use anyhow::{Context, Result};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{ClusterStoragePort, SystemClock};
use colab_cron::rpc::{
    make_json_resp, read_bounded_stdio_line, BoundedLineOutcome, MAX_STDIO_LINE_BYTES,
};
use colab_cron::service::ColabCronService;
use colab_cron::storage::{resolve_gateway_db_path, FileStorageAdapter, SqliteClusterStorage};
use colab_cron::transport::colab_api_client::LiveColabApiAdapter;
use colab_cron::transport::github_actions::LiveGitHubActionsAdapter;
use colab_cron::transport::http_client::UreqWorkerDispatcher;
use colab_cron::transport::http_server::start_http_listener_on;
use colab_cron::transport::oauth::LiveOAuthAdapter;
use serde_json::{json, Value};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct CliOptions {
    http_host: Option<String>,
    http_port: Option<u16>,
    tick_interval_secs: Option<u64>,
}

fn parse_cli(args: &[String]) -> Option<CliOptions> {
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("colab-cron {}", env!("CARGO_PKG_VERSION"));
        return None;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Colab CI/CD & Cron Orchestrator v{}",
            env!("CARGO_PKG_VERSION")
        );
        println!("Usage: colab-cron [options]");
        println!("  -V, --version              Print version information");
        println!("  -h, --help                 Print help information");
        println!("  --http-host <HOST>         Bind direct HTTP/1.1 host (default: 127.0.0.1)");
        println!("  --http-port <PORT>         Bind direct HTTP/1.1 listener (0 disables)");
        println!("  --tick-interval <SECS>     Background cron/DAG tick interval (default: 5)");
        return None;
    }

    let mut http_host = std::env::var("COLAB_CRON_HTTP_HOST")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let mut http_port = std::env::var("COLAB_CRON_HTTP_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok());
    let mut tick_interval_secs = std::env::var("COLAB_CRON_TICK_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok());

    let mut idx = 1;
    while idx < args.len() {
        if args[idx] == "--http-host" && idx + 1 < args.len() {
            let candidate = args[idx + 1].trim();
            if !candidate.is_empty() {
                http_host = Some(candidate.to_string());
            }
            idx += 2;
        } else if args[idx] == "--http-port" && idx + 1 < args.len() {
            http_port = args[idx + 1].parse::<u16>().ok();
            idx += 2;
        } else if args[idx] == "--tick-interval" && idx + 1 < args.len() {
            tick_interval_secs = args[idx + 1].parse::<u64>().ok();
            idx += 2;
        } else {
            idx += 1;
        }
    }

    Some(CliOptions {
        http_host,
        http_port,
        tick_interval_secs,
    })
}

fn resolve_base_dir() -> PathBuf {
    std::env::var("COLAB_CRON_BASE_DIR").map_or_else(
        |_| {
            let cur = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if cur.join("modules").join("colab-cron").is_dir() {
                cur.join("modules").join("colab-cron")
            } else {
                cur
            }
        },
        PathBuf::from,
    )
}

fn build_storage(base_dir: &std::path::Path) -> Result<Arc<dyn ClusterStoragePort>> {
    if let Some(db_path) = resolve_gateway_db_path(base_dir) {
        match SqliteClusterStorage::open(&db_path, base_dir) {
            Ok(sqlite) => return Ok(Arc::new(sqlite)),
            Err(e) => {
                eprintln!(
                    "[colab-cron] Warning: SQLite open failed ({e}); falling back to file storage"
                );
            }
        }
    }
    let file = FileStorageAdapter::try_new(base_dir)
        .context("failed to initialize file storage adapter")?;
    Ok(Arc::new(file))
}

fn load_optional_config_json(base_dir: &std::path::Path, service: &ColabCronService) {
    let path = base_dir.join("config.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Err(e) = service.update_config(&val) {
                eprintln!("[colab-cron] Warning: failed to apply config.json: {e}");
            }
        }
    }
}

fn process_stdin_loop(service: &ColabCronService) {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut scratch = Vec::with_capacity(8192);

    loop {
        match read_bounded_stdio_line(&mut reader, &mut scratch, MAX_STDIO_LINE_BYTES) {
            Ok(BoundedLineOutcome::Eof) | Err(_) => break,
            Ok(BoundedLineOutcome::TooLarge { drained_bytes }) => {
                let err = make_json_resp(
                    413,
                    &json!({
                        "error": format!(
                            "Payload Too Large: stdin request line ({drained_bytes} bytes) exceeds {MAX_STDIO_LINE_BYTES} byte limit"
                        )
                    }),
                );
                println!("{}", serde_json::to_string(&err).unwrap_or_default());
            }
            Ok(BoundedLineOutcome::InvalidUtf8) => {
                let err = make_json_resp(400, &json!({ "error": "Invalid UTF-8 in request line" }));
                println!("{}", serde_json::to_string(&err).unwrap_or_default());
            }
            Ok(BoundedLineOutcome::Line(raw_line)) => {
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let req: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(e) => {
                        let err =
                            make_json_resp(400, &json!({ "error": format!("Invalid JSON: {e}") }));
                        println!("{}", serde_json::to_string(&err).unwrap_or_default());
                        continue;
                    }
                };
                let resp = handle_request(&req, service);
                println!("{}", serde_json::to_string(&resp).unwrap_or_default());
            }
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let Some(cli) = parse_cli(&args) else {
        return Ok(());
    };

    let base_dir = resolve_base_dir();
    let storage = build_storage(&base_dir)?;

    let allow_priv = std::env::var("COLAB_CRON_ALLOW_PRIVATE")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let proxy_url = std::env::var("COLAB_CRON_PROXY_URL").ok();

    let dispatcher = Arc::new(UreqWorkerDispatcher::new(allow_priv, proxy_url.clone()));
    let colab_api = Arc::new(LiveColabApiAdapter::new(
        std::env::var("COLAB_API_BASE_URL").ok(),
        proxy_url.clone(),
    ));
    let oauth_adapter = Arc::new(LiveOAuthAdapter::new(
        std::env::var("COLAB_OAUTH_TOKEN_URL").ok(),
        std::env::var("COLAB_OAUTH_USERINFO_URL").ok(),
        None,
        proxy_url.clone(),
    ));
    let gh_actions_adapter = Arc::new(LiveGitHubActionsAdapter::new(
        std::env::var("COLAB_GITHUB_API_BASE_URL").ok(),
        proxy_url,
    ));
    let clock = Arc::new(SystemClock);
    let service = Arc::new(
        ColabCronService::new(storage, Arc::clone(&dispatcher) as _, dispatcher, clock)
            .context("failed to initialize ColabCronService")?
            .with_colab_api(colab_api)
            .with_oauth(oauth_adapter)
            .with_github_actions(gh_actions_adapter),
    );

    load_optional_config_json(&base_dir, &service);
    let cfg = service.get_config().unwrap_or_default();

    let effective_host = cli.http_host.unwrap_or(cfg.http_bind_host);
    let effective_port = cli.http_port.unwrap_or(cfg.http_port);
    if effective_port > 0 {
        match start_http_listener_on(&effective_host, effective_port, Arc::clone(&service)) {
            Ok(_handle) => {
                eprintln!(
                    "[colab-cron] Direct HTTP/1.1 listener active on {effective_host}:{effective_port}"
                );
            }
            Err(e) => {
                eprintln!(
                    "[colab-cron] Warning: could not bind HTTP {effective_host}:{effective_port}: {e}"
                );
            }
        }
    }

    let tick_secs = cli
        .tick_interval_secs
        .unwrap_or(cfg.tick_interval_secs)
        .clamp(1, 3600);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_flag);
    let svc_bg = Arc::clone(&service);
    let scheduler_handle = std::thread::Builder::new()
        .name("colab-cron-scheduler".to_string())
        .spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if let Err(e) = svc_bg.tick() {
                    eprintln!("[colab-cron] Scheduler tick warning: {e}");
                }
                for _ in 0..tick_secs {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        })
        .context("failed to spawn background scheduler thread")?;

    process_stdin_loop(&service);

    stop_flag.store(true, Ordering::Relaxed);
    if let Err(e) = scheduler_handle.join() {
        eprintln!("[colab-cron] Warning: scheduler thread join error: {e:?}");
    }
    Ok(())
}
