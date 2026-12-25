//! Native Rust `stdio-stream` & Standalone HTTP Console Entrypoint for `center-drive-storage`.

#![forbid(unsafe_code)]

use anyhow::Result;
use center_drive_storage::crypto::TokenVault;
use center_drive_storage::domain::CenterDriveConfig;
use center_drive_storage::handlers::handle_request;
use center_drive_storage::http_server::{start_http_listener, HttpListenerHandle};
use center_drive_storage::rpc::{
    make_error_resp, read_bounded_stdio_line, BoundedLineOutcome, MAX_STDIO_LINE_BYTES,
};
use center_drive_storage::service::{spawn_quota_watcher, CenterDriveService};
use center_drive_storage::storage::{resolve_db_path_with_env, SqliteDriveStorage};
use center_drive_storage::transport::{
    GoogleDriveV3Client, LiveGoogleOAuthClient, SsrfGuardedUrlFetcher,
};
use serde_json::Value;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

enum CliAction {
    ExitClean,
    Run(DriveDaemonOpts),
}

#[derive(Default)]
struct DriveDaemonOpts {
    standalone_http: bool,
    bind_host: Option<String>,
    bind_port: Option<u16>,
    seed_config_file: Option<PathBuf>,
}

impl DriveDaemonOpts {
    fn parse_cli(raw_args: &[String]) -> CliAction {
        let mut iter = raw_args.iter().skip(1);
        let mut opts = Self::default();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "-V" | "--version" => {
                    println!("center-drive-storage {}", env!("CARGO_PKG_VERSION"));
                    return CliAction::ExitClean;
                }
                "-h" | "--help" => {
                    print_usage_banner();
                    return CliAction::ExitClean;
                }
                "--serve" => opts.standalone_http = true,
                "--http-host" => {
                    opts.bind_host = iter.next().map(|v| v.trim().to_owned());
                }
                "--http-port" => {
                    opts.bind_port = iter.next().and_then(|v| v.trim().parse::<u16>().ok());
                }
                "--config" => {
                    opts.seed_config_file = iter.next().map(|v| PathBuf::from(v.trim()));
                }
                _ => {}
            }
        }
        CliAction::Run(opts)
    }
}

fn print_usage_banner() {
    println!(
        "center-drive-storage v{}\n\
         Options:\n  \
         -V, --version          Print binary version\n  \
         -h, --help             Print CLI usage\n  \
         --serve                Run persistent HTTP Drive Hub & Load-Balancer server\n  \
         --http-host <ADDR>     Override HTTP bind host (default 127.0.0.1)\n  \
         --http-port <PORT>     Override HTTP port (default 8792 in --serve, 0 in stdio)\n  \
         --config <FILE>        Seed runtime configuration from JSON file",
        env!("CARGO_PKG_VERSION")
    );
}

fn detect_state_root() -> PathBuf {
    for env_key in ["CENTER_DRIVE_BASE_DIR", "TOOLCASE_MODULE_STATE_DIR"] {
        if let Some(dir) = std::env::var(env_key)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            return PathBuf::from(dir);
        }
    }
    let here = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let candidate = here.join("modules/center-drive-storage");
    if candidate.is_dir() {
        candidate
    } else {
        here
    }
}

fn read_initial_config(root: &Path, explicit: Option<&Path>) -> Option<CenterDriveConfig> {
    let path = explicit
        .map(Path::to_path_buf)
        .or_else(|| std::env::var("CENTER_DRIVE_CONFIG").ok().map(PathBuf::from))
        .unwrap_or_else(|| root.join("config.json"));
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn init_drive_hub_service(
    state_root: &Path,
    seed_cfg: Option<&Path>,
) -> Result<Arc<CenterDriveService>> {
    let sqlite_file = resolve_db_path_with_env(state_root, |k| std::env::var(k).ok());
    let gw_state_dir = std::env::var("GW_STATE_DIR")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let token_vault = TokenVault::from_env_or_keyfile(state_root, gw_state_dir.as_deref());
    let repo = match SqliteDriveStorage::open(&sqlite_file, token_vault.clone()) {
        Ok(db) => Arc::new(db),
        Err(open_err) => {
            eprintln!(
                "[center-drive-storage] SQLite file {} unavailable ({open_err}); using memory ledger",
                sqlite_file.display()
            );
            Arc::new(SqliteDriveStorage::open_in_memory(token_vault)?)
        }
    };

    let hub = Arc::new(CenterDriveService::new(
        repo,
        Arc::new(GoogleDriveV3Client::default()),
        Arc::new(LiveGoogleOAuthClient::new(None, None, None)),
        Arc::new(SsrfGuardedUrlFetcher::production()),
    ));

    if let Some(cfg_json) =
        read_initial_config(state_root, seed_cfg).and_then(|c| serde_json::to_value(c).ok())
    {
        let _ = hub.update_config(&cfg_json);
    }
    Ok(hub)
}

fn maybe_spawn_http_plane(
    opts: &DriveDaemonOpts,
    hub: &Arc<CenterDriveService>,
) -> Result<Option<HttpListenerHandle>> {
    let mut active_cfg = hub.get_config().unwrap_or_default();
    if let Some(p) = std::env::var("CENTER_DRIVE_HTTP_PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
    {
        active_cfg.http_port = p;
    }
    if let Some(ref host) = opts.bind_host {
        active_cfg.http_host.clone_from(host);
    }
    if let Some(port) = opts.bind_port {
        active_cfg.http_port = port;
    } else if opts.standalone_http && active_cfg.http_port == 0 {
        active_cfg.http_port = 8792;
    }

    if active_cfg.http_port == 0 {
        return Ok(None);
    }
    match start_http_listener(&active_cfg.http_host, active_cfg.http_port, Arc::clone(hub)) {
        Ok(listener) => {
            eprintln!(
                "[center-drive-storage] HTTP console ready at http://{}",
                listener.local_addr()
            );
            Ok(Some(listener))
        }
        Err(bind_err) if opts.standalone_http => Err(bind_err.into()),
        Err(bind_err) => {
            eprintln!(
                "[center-drive-storage] Optional HTTP port {}:{} skipped: {bind_err}",
                active_cfg.http_host, active_cfg.http_port
            );
            Ok(None)
        }
    }
}

fn process_stdio_frames(hub: &CenterDriveService) -> Result<()> {
    let stdin_handle = io::stdin();
    let stdout_handle = io::stdout();
    let mut input = stdin_handle.lock();
    let mut output = stdout_handle.lock();
    let mut line_buf = Vec::with_capacity(64 * 1024);

    loop {
        let reply = match read_bounded_stdio_line(&mut input, &mut line_buf, MAX_STDIO_LINE_BYTES)?
        {
            BoundedLineOutcome::Eof => break,
            BoundedLineOutcome::TooLarge { drained_bytes } => make_error_resp(
                413,
                "payload_too_large",
                &format!("IPC line ({drained_bytes} B) exceeds MAX_STDIO_LINE_BYTES"),
            ),
            BoundedLineOutcome::InvalidUtf8 => {
                make_error_resp(400, "invalid_request", "IPC frame contains non-UTF-8 bytes")
            }
            BoundedLineOutcome::Line(raw) => {
                let text = raw.trim();
                if text.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(text) {
                    Ok(envelope) => handle_request(&envelope, hub),
                    Err(parse_err) => make_error_resp(
                        400,
                        "invalid_request",
                        &format!("malformed JSON envelope: {parse_err}"),
                    ),
                }
            }
        };
        serde_json::to_writer(&mut output, &reply)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    let opts = match DriveDaemonOpts::parse_cli(&raw_args) {
        CliAction::ExitClean => return Ok(()),
        CliAction::Run(o) => o,
    };

    let root = detect_state_root();
    let hub = init_drive_hub_service(&root, opts.seed_config_file.as_deref())?;
    let mut listener = maybe_spawn_http_plane(&opts, &hub)?;

    let halted = Arc::new(AtomicBool::new(false));
    let watcher_handle = spawn_quota_watcher(Arc::clone(&hub), Arc::clone(&halted));

    let run_res = if opts.standalone_http {
        while !halted.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(250));
        }
        Ok(())
    } else {
        process_stdio_frames(&hub)
    };

    halted.store(true, Ordering::Release);
    let _ = watcher_handle.join();
    if let Some(mut h) = listener.take() {
        h.shutdown();
    }
    run_res
}
