//! Shared singleton loopback daemon coordinator for `stdio-stream` workers (`MT-5`).
//!
//! Ensures multiple concurrent `stdio-stream` processes spawned by `toolcase-gateway`
//! share a single `MuseStandaloneService` (`MuseAccountPool`, bounded queues, WAL SQLite,
//! and cleanup loop) over authenticated `127.0.0.1` RPC, auto-exiting cleanly when idle.

use super::handlers::handle_request;
use super::service::MuseStandaloneService;
use crate::providers::museai::queue::MuseJobQueue;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const DAEMON_WORKERS: usize = 48;
const DAEMON_QUEUE_DEPTH: usize = 1024;
const DEFAULT_DAEMON_IDLE_SECS: u64 = 900;
const SPAWN_WAIT_TIMEOUT: Duration = Duration::from_secs(6);
const RELAY_IO_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub addr: String,
    pub pid: u32,
    pub version: String,
    pub token: String,
}

fn resolve_state_dir(base_dir: &Path) -> PathBuf {
    std::env::var("GW_STATE_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| base_dir.join("data").join("state"))
}

fn daemon_info_path(base_dir: &Path) -> PathBuf {
    resolve_state_dir(base_dir).join("muse_ai_daemon.json")
}

fn daemon_spawn_lock_dir(base_dir: &Path) -> PathBuf {
    resolve_state_dir(base_dir).join("muse_ai_daemon.spawning.lock")
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn daemon_idle_ttl_secs() -> u64 {
    std::env::var("MUSE_AI_DAEMON_IDLE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_DAEMON_IDLE_SECS)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn load_daemon_info(base_dir: &Path) -> Option<DaemonInfo> {
    let bytes = fs::read(daemon_info_path(base_dir)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_daemon_info_atomic(base_dir: &Path, info: &DaemonInfo) -> io::Result<()> {
    let state_dir = resolve_state_dir(base_dir);
    fs::create_dir_all(&state_dir)?;
    let target = daemon_info_path(base_dir);
    let tmp = state_dir.join(format!(".tmp-daemon-{}.json", Uuid::new_v4().simple()));
    let encoded = serde_json::to_vec_pretty(info)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, encoded)?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn remove_daemon_info_if_token(base_dir: &Path, expected_token: &str) {
    if let Some(current) = load_daemon_info(base_dir) {
        if constant_time_eq(current.token.as_bytes(), expected_token.as_bytes()) {
            let _ = fs::remove_file(daemon_info_path(base_dir));
        }
    }
}

fn send_daemon_http(
    info: &DaemonInfo,
    method: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> io::Result<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(&info.addr)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nX-Muse-Daemon-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        info.addr,
        info.token,
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty daemon HTTP response",
        ));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    let mut resp_body = Vec::new();
    reader.read_to_end(&mut resp_body)?;
    Ok((status, resp_body))
}

fn is_daemon_healthy(info: &DaemonInfo) -> bool {
    if info.version != env!("CARGO_PKG_VERSION") {
        return false;
    }
    send_daemon_http(
        info,
        "GET",
        "/_internal/ping",
        b"",
        Duration::from_millis(750),
    )
    .is_ok_and(|(code, _)| code == 200)
}

/// Gracefully stops the background singleton daemon for `base_dir` if one is running.
pub fn shutdown_daemon_if_running(base_dir: &Path) -> bool {
    let Some(info) = load_daemon_info(base_dir) else {
        return false;
    };
    let ok = send_daemon_http(
        &info,
        "POST",
        "/_internal/shutdown",
        b"{}",
        Duration::from_secs(2),
    )
    .is_ok_and(|(code, _)| code == 200);
    let _ = fs::remove_file(daemon_info_path(base_dir));
    ok
}

fn clear_stale_spawn_lock(lock_dir: &Path) {
    let is_stale = fs::metadata(lock_dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age > Duration::from_secs(10));
    if is_stale {
        let _ = fs::remove_dir_all(lock_dir);
    }
}

fn spawn_detached_daemon_process(base_dir: &Path) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.arg("--daemon-worker")
        .env("MUSE_AI_BASE_DIR", base_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _child = cmd.spawn()?;
    Ok(())
}

fn wait_for_healthy_daemon(base_dir: &Path, timeout: Duration) -> io::Result<DaemonInfo> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(info) = load_daemon_info(base_dir) {
            if is_daemon_healthy(&info) {
                return Ok(info);
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out waiting for muse-ai singleton daemon startup",
    ))
}

/// Connects to an existing healthy singleton daemon or spawns one atomically.
pub fn ensure_daemon_running(base_dir: &Path) -> io::Result<DaemonInfo> {
    if let Some(existing) = load_daemon_info(base_dir) {
        if is_daemon_healthy(&existing) {
            return Ok(existing);
        }
        if existing.version != env!("CARGO_PKG_VERSION") {
            let _ = shutdown_daemon_if_running(base_dir);
        }
    }

    let state_dir = resolve_state_dir(base_dir);
    fs::create_dir_all(&state_dir)?;
    let lock_dir = daemon_spawn_lock_dir(base_dir);
    clear_stale_spawn_lock(&lock_dir);

    match fs::create_dir(&lock_dir) {
        Ok(()) => {
            let result = (|| {
                if let Some(existing) = load_daemon_info(base_dir) {
                    if is_daemon_healthy(&existing) {
                        return Ok(existing);
                    }
                }
                spawn_detached_daemon_process(base_dir)?;
                wait_for_healthy_daemon(base_dir, SPAWN_WAIT_TIMEOUT)
            })();
            let _ = fs::remove_dir_all(&lock_dir);
            result
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            wait_for_healthy_daemon(base_dir, SPAWN_WAIT_TIMEOUT)
        }
        Err(e) => Err(e),
    }
}

/// Forwards a single JSON-RPC request frame to the singleton daemon, reconnecting once on EOF.
pub fn relay_rpc_request(
    base_dir: &Path,
    cached: &mut Option<DaemonInfo>,
    raw_rpc_json: &[u8],
) -> io::Result<Vec<u8>> {
    for attempt in 0..2 {
        let info = match cached {
            Some(ref existing) => existing,
            None => cached.insert(ensure_daemon_running(base_dir)?),
        };
        match send_daemon_http(
            info,
            "POST",
            "/_internal/rpc",
            raw_rpc_json,
            RELAY_IO_TIMEOUT,
        ) {
            Ok((200, body)) => return Ok(body),
            Ok((code, _)) if attempt == 0 && (code == 401 || code >= 500) => {
                *cached = None;
            }
            Err(_) if attempt == 0 => {
                *cached = None;
            }
            Ok((code, body)) => {
                return Err(io::Error::other(format!(
                    "daemon RPC returned HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                )));
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("daemon RPC relay exhausted retries"))
}

fn handle_daemon_client(
    stream: &mut TcpStream,
    service: &MuseStandaloneService,
    expected_token: &str,
    base_dir: &Path,
    bind_addr: &str,
    stop_flag: &AtomicBool,
    last_activity: &AtomicU64,
) -> io::Result<()> {
    let req = match crate::http::read_request(stream) {
        Ok(r) => r,
        Err(e) => return crate::http::write_error(stream, 400, "Bad Request", &e.to_string()),
    };
    let provided = crate::http::header_value(&req.headers, "x-muse-daemon-token").unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), expected_token.as_bytes()) {
        return crate::http::write_error(stream, 401, "Unauthorized", "invalid daemon token");
    }
    last_activity.store(now_epoch_secs(), Ordering::Release);

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/_internal/ping") => {
            let body = json!({
                "ok": true,
                "pid": std::process::id(),
                "version": env!("CARGO_PKG_VERSION")
            })
            .to_string();
            crate::http::write_json_ok(stream, &body)
        }
        ("POST", "/_internal/shutdown") => {
            remove_daemon_info_if_token(base_dir, expected_token);
            stop_flag.store(true, Ordering::Release);
            let _ = crate::http::write_json_ok(stream, r#"{"ok":true,"shutting_down":true}"#);
            let _ = TcpStream::connect(bind_addr);
            Ok(())
        }
        ("POST", "/_internal/rpc") => {
            let rpc_val: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    let resp = super::rpc::make_json_resp(
                        400,
                        json!({ "error": format!("Invalid JSON-RPC frame: {e}") }),
                    );
                    let s = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                    return crate::http::write_json_ok(stream, &s);
                }
            };
            let resp = handle_request(&rpc_val, service);
            last_activity.store(now_epoch_secs(), Ordering::Release);
            let encoded = serde_json::to_string(&resp)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            crate::http::write_json_ok(stream, &encoded)
        }
        _ => crate::http::write_error(stream, 404, "Not Found", "unknown internal daemon route"),
    }
}

struct DaemonRuntimeCtx {
    service: Arc<MuseStandaloneService>,
    token: String,
    base_dir: PathBuf,
    bind_addr: String,
    stop_flag: Arc<AtomicBool>,
    last_activity: Arc<AtomicU64>,
    in_flight_rpcs: Arc<AtomicUsize>,
}

struct InFlightRpcGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InFlightRpcGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn spawn_daemon_idle_watchdog(ctx: Arc<DaemonRuntimeCtx>) {
    let idle_ttl = daemon_idle_ttl_secs();
    let _ = thread::Builder::new()
        .name("muse-daemon-idle".into())
        .spawn(move || {
            while !ctx.stop_flag.load(Ordering::Acquire) {
                thread::sleep(Duration::from_secs(2));
                let idle_for =
                    now_epoch_secs().saturating_sub(ctx.last_activity.load(Ordering::Acquire));
                if idle_for >= idle_ttl
                    && ctx.in_flight_rpcs.load(Ordering::Acquire) == 0
                    && ctx.service.is_idle()
                {
                    remove_daemon_info_if_token(&ctx.base_dir, &ctx.token);
                    ctx.stop_flag.store(true, Ordering::Release);
                    let _ = TcpStream::connect(&ctx.bind_addr);
                    break;
                }
            }
        });
}

fn dispatch_daemon_connection(
    worker_pool: &MuseJobQueue,
    ctx: &Arc<DaemonRuntimeCtx>,
    stream: TcpStream,
) {
    let _ = stream.set_read_timeout(Some(RELAY_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RELAY_IO_TIMEOUT));
    let slot = Arc::new(std::sync::Mutex::new(Some(stream)));
    let worker_slot = Arc::clone(&slot);
    let worker_ctx = Arc::clone(ctx);
    let enqueued = worker_pool.enqueue(move || {
        worker_ctx.in_flight_rpcs.fetch_add(1, Ordering::AcqRel);
        let _rpc_guard = InFlightRpcGuard {
            counter: Arc::clone(&worker_ctx.in_flight_rpcs),
        };
        let taken = worker_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut conn) = taken {
            let _ = handle_daemon_client(
                &mut conn,
                &worker_ctx.service,
                &worker_ctx.token,
                &worker_ctx.base_dir,
                &worker_ctx.bind_addr,
                &worker_ctx.stop_flag,
                &worker_ctx.last_activity,
            );
        }
    });
    if enqueued.is_err() {
        let taken = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut conn) = taken {
            let _ = crate::http::write_error(
                &mut conn,
                503,
                "Service Unavailable",
                "daemon RPC queue full",
            );
        }
    }
}

/// Runs the singleton loopback daemon loop (`muse-ai --daemon-worker`).
pub fn run_daemon_worker(base_dir: PathBuf, service: Arc<MuseStandaloneService>) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let bind_addr = listener.local_addr()?.to_string();
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let info = DaemonInfo {
        addr: bind_addr.clone(),
        pid: std::process::id(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        token: token.clone(),
    };
    write_daemon_info_atomic(&base_dir, &info)?;

    let ctx = Arc::new(DaemonRuntimeCtx {
        service,
        token,
        base_dir,
        bind_addr,
        stop_flag: Arc::new(AtomicBool::new(false)),
        last_activity: Arc::new(AtomicU64::new(now_epoch_secs())),
        in_flight_rpcs: Arc::new(AtomicUsize::new(0)),
    });
    let worker_pool = MuseJobQueue::new_recoverable(DAEMON_WORKERS, DAEMON_QUEUE_DEPTH);
    spawn_daemon_idle_watchdog(Arc::clone(&ctx));

    for incoming in listener.incoming() {
        if ctx.stop_flag.load(Ordering::Acquire) {
            break;
        }
        if let Ok(stream) = incoming {
            dispatch_daemon_connection(&worker_pool, &ctx, stream);
        }
    }

    remove_daemon_info_if_token(&ctx.base_dir, &ctx.token);
    let _ = worker_pool.wait_until_idle(Duration::from_secs(5));
    let _ = crate::providers::museai::webhook::wait_for_webhooks_idle(Duration::from_secs(2));
    Ok(())
}
