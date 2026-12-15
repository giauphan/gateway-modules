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
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const DAEMON_WORKERS: usize = 48;
const DAEMON_QUEUE_DEPTH: usize = 1024;
const DEFAULT_DAEMON_IDLE_SECS: u64 = 900;
const SPAWN_WAIT_TIMEOUT: Duration = Duration::from_secs(6);
const RELAY_IO_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_DAEMON_RESP_BYTES: usize = 96 * 1024 * 1024;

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

fn read_daemon_http_body<R: BufRead>(
    reader: &mut R,
    content_len: Option<usize>,
) -> io::Result<Vec<u8>> {
    if let Some(len) = content_len {
        if len > MAX_DAEMON_RESP_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "daemon HTTP response exceeds 96 MiB frame ceiling",
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        return Ok(buf);
    }
    let mut resp_body = Vec::new();
    reader
        .take((MAX_DAEMON_RESP_BYTES + 1) as u64)
        .read_to_end(&mut resp_body)?;
    if resp_body.len() > MAX_DAEMON_RESP_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "daemon HTTP response exceeds 96 MiB frame ceiling",
        ));
    }
    Ok(resp_body)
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

    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }
    let resp_body = read_daemon_http_body(&mut reader, content_len)?;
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
    remove_daemon_info_if_token(base_dir, &info.token);
    ok
}

fn clear_stale_spawn_lock(lock_dir: &Path) {
    let is_stale = fs::metadata(lock_dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age > Duration::from_secs(10));
    if !is_stale {
        return;
    }
    let Some(parent) = lock_dir.parent() else {
        return;
    };
    let trash_dir = parent.join(format!(".stale-daemon-lock-{}", Uuid::new_v4().simple()));
    if fs::rename(lock_dir, &trash_dir).is_ok() {
        let _ = fs::remove_dir_all(&trash_dir);
    }
}

fn spawn_detached_daemon_process(base_dir: &Path) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let state_dir = resolve_state_dir(base_dir);
    let mut cmd = Command::new(exe);
    cmd.arg("--daemon-worker")
        .env("MUSE_AI_BASE_DIR", base_dir)
        .env("GW_STATE_DIR", state_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    let _ = thread::Builder::new()
        .name("muse-daemon-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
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

struct DaemonRuntimeCtx {
    service: Arc<MuseStandaloneService>,
    token: String,
    base_dir: PathBuf,
    bind_addr: String,
    stop_flag: AtomicBool,
    stop_lock: Mutex<()>,
    stop_cv: Condvar,
    last_activity: AtomicU64,
    in_flight_rpcs: AtomicUsize,
}

impl DaemonRuntimeCtx {
    fn request_stop(&self) {
        remove_daemon_info_if_token(&self.base_dir, &self.token);
        self.stop_flag.store(true, Ordering::Release);
        let _g = self
            .stop_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.stop_cv.notify_all();
        let _ = TcpStream::connect(&self.bind_addr);
    }
}

struct InFlightRpcGuard {
    ctx: Arc<DaemonRuntimeCtx>,
}

impl InFlightRpcGuard {
    fn acquire(ctx: &Arc<DaemonRuntimeCtx>) -> Self {
        ctx.in_flight_rpcs.fetch_add(1, Ordering::AcqRel);
        ctx.last_activity.store(now_epoch_secs(), Ordering::Release);
        Self {
            ctx: Arc::clone(ctx),
        }
    }
}

impl Drop for InFlightRpcGuard {
    fn drop(&mut self) {
        self.ctx
            .last_activity
            .store(now_epoch_secs(), Ordering::Release);
        self.ctx.in_flight_rpcs.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_daemon_client(stream: &mut TcpStream, ctx: &DaemonRuntimeCtx) -> io::Result<()> {
    let req = match crate::http::read_request(stream) {
        Ok(r) => r,
        Err(e) => return crate::http::write_error(stream, 400, "Bad Request", &e.to_string()),
    };
    let provided = crate::http::header_value(&req.headers, "x-muse-daemon-token").unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), ctx.token.as_bytes()) {
        return crate::http::write_error(stream, 401, "Unauthorized", "invalid daemon token");
    }
    ctx.last_activity.store(now_epoch_secs(), Ordering::Release);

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
            let res = crate::http::write_json_ok(stream, r#"{"ok":true,"shutting_down":true}"#);
            let _ = stream.flush();
            ctx.request_stop();
            res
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
            let resp = handle_request(&rpc_val, &ctx.service);
            ctx.last_activity.store(now_epoch_secs(), Ordering::Release);
            let encoded = serde_json::to_string(&resp)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            crate::http::write_json_ok(stream, &encoded)
        }
        _ => crate::http::write_error(stream, 404, "Not Found", "unknown internal daemon route"),
    }
}

fn spawn_daemon_idle_watchdog(ctx: Arc<DaemonRuntimeCtx>) -> Option<JoinHandle<()>> {
    let idle_ttl = daemon_idle_ttl_secs();
    thread::Builder::new()
        .name("muse-daemon-idle".into())
        .spawn(move || {
            let mut guard = ctx
                .stop_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !ctx.stop_flag.load(Ordering::Acquire) {
                let (next_guard, _) = ctx
                    .stop_cv
                    .wait_timeout(guard, Duration::from_secs(2))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard = next_guard;
                if ctx.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let idle_for =
                    now_epoch_secs().saturating_sub(ctx.last_activity.load(Ordering::Acquire));
                if idle_for >= idle_ttl
                    && ctx.in_flight_rpcs.load(Ordering::Acquire) == 0
                    && ctx.service.is_idle()
                {
                    drop(guard);
                    ctx.request_stop();
                    return;
                }
            }
        })
        .ok()
}

fn dispatch_daemon_connection(
    worker_pool: &MuseJobQueue,
    ctx: &Arc<DaemonRuntimeCtx>,
    stream: TcpStream,
) {
    let _ = stream.set_read_timeout(Some(RELAY_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RELAY_IO_TIMEOUT));
    // Increment in_flight_rpcs BEFORE enqueue so the idle watchdog never shuts down
    // while an accepted connection is waiting in the worker queue.
    let rpc_guard = InFlightRpcGuard::acquire(ctx);
    let slot = Arc::new(Mutex::new(Some(stream)));
    let worker_slot = Arc::clone(&slot);
    let worker_ctx = Arc::clone(ctx);
    let enqueued = worker_pool.enqueue(move || {
        let _active_rpc = rpc_guard;
        let taken = worker_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut conn) = taken {
            let _ = handle_daemon_client(&mut conn, &worker_ctx);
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
    let _ = listener.set_nonblocking(false);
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
        stop_flag: AtomicBool::new(false),
        stop_lock: Mutex::new(()),
        stop_cv: Condvar::new(),
        last_activity: AtomicU64::new(now_epoch_secs()),
        in_flight_rpcs: AtomicUsize::new(0),
    });
    let worker_pool = MuseJobQueue::new_recoverable(DAEMON_WORKERS, DAEMON_QUEUE_DEPTH);
    let watchdog_handle = spawn_daemon_idle_watchdog(Arc::clone(&ctx));

    for incoming in listener.incoming() {
        if ctx.stop_flag.load(Ordering::Acquire) {
            break;
        }
        if let Ok(stream) = incoming {
            if ctx.stop_flag.load(Ordering::Acquire) {
                break;
            }
            dispatch_daemon_connection(&worker_pool, &ctx, stream);
        }
    }

    ctx.request_stop();
    if let Some(handle) = watchdog_handle {
        let _ = handle.join();
    }
    let _ = worker_pool.wait_until_idle(Duration::from_secs(5));
    let _ = crate::providers::museai::webhook::wait_for_webhooks_idle(Duration::from_secs(2));
    Ok(())
}
