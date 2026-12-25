//! Low-Level Process Lifecycle, ELF Architecture Validator & Path Discovery for Local Bridges.
//!
//! Clean Architecture: Infrastructure Process Adapter (`local_bridge::process`).

use super::PersistedBridgeSettings;
use crate::service::ProxyGuardService;
use std::fs::{self, OpenOptions};
use std::net::{SocketAddr, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub fn state_dir_for(service: &ProxyGuardService) -> PathBuf {
    let dir = service.bridge_state_dir().join(".state");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn write_secret_file_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating directory '{}': {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)
        .map_err(|e| format!("Failed writing temp file '{}': {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| format!("Failed committing file '{}': {e}", path.display()))
}

pub fn load_persisted_settings(service: &ProxyGuardService) -> PersistedBridgeSettings {
    let path = state_dir_for(service).join("local_bridges.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_persisted_settings(
    service: &ProxyGuardService,
    settings: &PersistedBridgeSettings,
) -> Result<(), String> {
    let path = state_dir_for(service).join("local_bridges.json");
    let raw = serde_json::to_vec_pretty(settings)
        .map_err(|e| format!("Failed serializing bridge settings: {e}"))?;
    write_secret_file_0600(&path, &raw)
}

pub fn sanitize_and_expand_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Path cannot be empty or contain NUL bytes".to_string());
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        PathBuf::from(home).join(rest)
    } else if trimmed == "~" {
        PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()))
    } else {
        PathBuf::from(trimmed)
    };
    if expanded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "Path '{}' must not contain '..' traversal segments",
            trimmed
        ));
    }
    Ok(expanded)
}

fn find_in_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(bin_name))
        .find(|candidate| candidate.is_file())
}

pub fn resolve_mihomo_work_dir(
    service: &ProxyGuardService,
    settings: &PersistedBridgeSettings,
    override_dir: Option<&str>,
) -> Result<PathBuf, String> {
    if let Some(d) = override_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return sanitize_and_expand_path(d);
    }
    if let Some(ref saved) = settings.mihomo_work_dir {
        if !saved.trim().is_empty() {
            return sanitize_and_expand_path(saved);
        }
    }
    if let Ok(env_dir) = std::env::var("PROXY_GUARD_MIHOMO_DIR") {
        if !env_dir.trim().is_empty() {
            return sanitize_and_expand_path(&env_dir);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let home_mihomo = PathBuf::from(home).join("mihomo");
        if home_mihomo.is_dir() {
            return Ok(home_mihomo);
        }
    }
    Ok(service.bridge_state_dir().join("bridges").join("mihomo"))
}

pub fn resolve_mihomo_bin(
    work_dir: &Path,
    settings: &PersistedBridgeSettings,
    override_bin: Option<&str>,
) -> Result<PathBuf, String> {
    if let Some(b) = override_bin.map(str::trim).filter(|s| !s.is_empty()) {
        return sanitize_and_expand_path(b);
    }
    if let Some(ref saved) = settings.mihomo_bin_path {
        if !saved.trim().is_empty() {
            return sanitize_and_expand_path(saved);
        }
    }
    if let Ok(env_bin) = std::env::var("PROXY_GUARD_MIHOMO_BIN") {
        if !env_bin.trim().is_empty() {
            return sanitize_and_expand_path(&env_bin);
        }
    }
    let mut candidates = vec![work_dir.join("mihomo")];
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(home).join("mihomo").join("mihomo"));
    }
    candidates.push(PathBuf::from("/usr/local/bin/mihomo"));
    candidates.push(PathBuf::from("/usr/bin/mihomo"));
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }
    Ok(find_in_path("mihomo").unwrap_or_else(|| work_dir.join("mihomo")))
}

pub fn resolve_gost_paths(
    service: &ProxyGuardService,
    settings: &PersistedBridgeSettings,
    override_dir: Option<&str>,
    override_bin: Option<&str>,
    override_cfg: Option<&str>,
) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let work_dir = if let Some(d) = override_dir.map(str::trim).filter(|s| !s.is_empty()) {
        sanitize_and_expand_path(d)?
    } else if let Some(ref saved) = settings.gost_work_dir {
        sanitize_and_expand_path(saved)?
    } else if let Ok(env_dir) = std::env::var("PROXY_GUARD_GOST_DIR") {
        sanitize_and_expand_path(&env_dir)?
    } else if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(&home);
        if h.join("gost").is_dir() {
            h.join("gost")
        } else if h.join("gost.yaml").is_file() {
            h
        } else {
            service.bridge_state_dir().join("bridges").join("gost")
        }
    } else {
        service.bridge_state_dir().join("bridges").join("gost")
    };

    let bin_path = if let Some(b) = override_bin.map(str::trim).filter(|s| !s.is_empty()) {
        sanitize_and_expand_path(b)?
    } else if let Some(ref saved) = settings.gost_bin_path {
        sanitize_and_expand_path(saved)?
    } else if let Ok(env_bin) = std::env::var("PROXY_GUARD_GOST_BIN") {
        sanitize_and_expand_path(&env_bin)?
    } else if work_dir.join("gost").is_file() {
        work_dir.join("gost")
    } else {
        find_in_path("gost").unwrap_or_else(|| PathBuf::from("/usr/local/bin/gost"))
    };

    let cfg_path = if let Some(c) = override_cfg.map(str::trim).filter(|s| !s.is_empty()) {
        sanitize_and_expand_path(c)?
    } else if let Some(ref saved) = settings.gost_config_path {
        sanitize_and_expand_path(saved)?
    } else {
        work_dir.join("gost.yaml")
    };
    Ok((work_dir, bin_path, cfg_path))
}

fn elf_machine_label(code: u16) -> &'static str {
    match code {
        62 => "x86_64",
        183 => "aarch64",
        40 => "arm",
        243 => "riscv64",
        _ => "unknown",
    }
}

fn expected_host_elf_machine() -> (u16, &'static str) {
    if cfg!(target_arch = "aarch64") {
        (183, "aarch64")
    } else if cfg!(target_arch = "x86_64") {
        (62, "x86_64")
    } else if cfg!(target_arch = "arm") {
        (40, "arm")
    } else if cfg!(target_arch = "riscv64") {
        (243, "riscv64")
    } else {
        (0, std::env::consts::ARCH)
    }
}

/// Validates that `bin_path` exists, is executable, and matches the host CPU architecture if ELF.
pub fn validate_executable_binary(bin_path: &Path) -> Result<(), String> {
    let meta = fs::metadata(bin_path).map_err(|_| {
        format!(
            "Bridge binary '{}' not found (install native {} binary or set bin_path)",
            bin_path.display(),
            std::env::consts::ARCH
        )
    })?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", bin_path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o111) == 0 {
            return Err(format!(
                "Binary '{}' is not executable (run chmod +x)",
                bin_path.display()
            ));
        }
    }
    let mut hdr = [0u8; 20];
    if let Ok(mut f) = fs::File::open(bin_path) {
        use std::io::Read;
        let n = f.read(&mut hdr).unwrap_or(0);
        if n >= 20 && hdr[0..4] == [0x7f, b'E', b'L', b'F'] {
            let e_machine = if hdr[5] == 2 {
                u16::from_be_bytes([hdr[18], hdr[19]])
            } else {
                u16::from_le_bytes([hdr[18], hdr[19]])
            };
            let (expected_code, expected_arch) = expected_host_elf_machine();
            if expected_code != 0 && e_machine != expected_code {
                return Err(format!(
                    "Binary '{}' is compiled for ELF {} (e_machine={e_machine}), incompatible with host architecture {expected_arch}",
                    bin_path.display(),
                    elf_machine_label(e_machine)
                ));
            }
        }
    }
    Ok(())
}

pub fn is_pid_alive_matching(pid: u32, keyword: &str) -> bool {
    if pid <= 1 {
        return false;
    }
    let Ok(stat_txt) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    if let Some((_, after_comm)) = stat_txt.rsplit_once(") ") {
        if matches!(after_comm.chars().next().unwrap_or(' '), 'Z' | 'X') {
            return false;
        }
    }
    let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    if raw.is_empty() {
        return false;
    }
    let cmdline: String = raw
        .into_iter()
        .map(|b| if b == 0 { ' ' } else { b as char })
        .collect();
    cmdline
        .to_ascii_lowercase()
        .contains(&keyword.to_ascii_lowercase())
}

#[cfg(unix)]
fn send_signal_to_pid(pid: u32, sig: i32) {
    if let Ok(raw_pid) = i32::try_from(pid) {
        if raw_pid > 1 {
            // SAFETY: Sending standard POSIX signal (SIGTERM/SIGKILL) to a `/proc`-verified child PID > 1.
            let _ = unsafe { libc::kill(raw_pid, sig) };
        }
    }
}

fn terminate_matching_pid(pid: u32, keyword: &str) -> bool {
    if !is_pid_alive_matching(pid, keyword) {
        return false;
    }
    #[cfg(unix)]
    {
        send_signal_to_pid(pid, libc::SIGTERM);
        let deadline = Instant::now() + Duration::from_millis(1200);
        while Instant::now() < deadline {
            if !is_pid_alive_matching(pid, keyword) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        send_signal_to_pid(pid, libc::SIGKILL);
        std::thread::sleep(Duration::from_millis(60));
    }
    !is_pid_alive_matching(pid, keyword)
}

pub fn stop_managed_daemon(pid_file: &Path, keyword: &str, config_match: Option<&Path>) -> bool {
    let mut stopped_any = false;
    if let Ok(txt) = fs::read_to_string(pid_file) {
        if let Ok(pid) = txt.trim().parse::<u32>() {
            if terminate_matching_pid(pid, keyword) {
                stopped_any = true;
            }
        }
    }
    let _ = fs::remove_file(pid_file);

    if let Some(cfg) = config_match.and_then(|p| p.to_str()) {
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<u32>().ok())
                else {
                    continue;
                };
                if pid != std::process::id()
                    && is_pid_alive_matching(pid, cfg)
                    && terminate_matching_pid(pid, keyword)
                {
                    stopped_any = true;
                }
            }
        }
    }
    stopped_any
}

pub fn is_loopback_port_listening(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(150),
    )
    .is_ok()
}

pub fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(txt) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = txt.lines().collect();
    lines[lines.len().saturating_sub(max_lines)..].join("\n")
}

pub struct DaemonSpawnSpec<'a> {
    pub bin_path: &'a Path,
    pub args: &'a [&'a str],
    pub work_dir: &'a Path,
    pub pid_file: &'a Path,
    pub log_file: &'a Path,
    pub keyword: &'a str,
    pub expect_port: u16,
    pub timeout_ms: u64,
}

pub fn spawn_and_wait_port(spec: &DaemonSpawnSpec<'_>) -> Result<u32, String> {
    validate_executable_binary(spec.bin_path)?;
    fs::create_dir_all(spec.work_dir).map_err(|e| {
        format!(
            "Failed creating work_dir '{}': {e}",
            spec.work_dir.display()
        )
    })?;

    let _ = spec.keyword;
    let mut child_opt = None;
    let mut last_spawn_err = String::new();
    for attempt in 0..6 {
        let out_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(spec.log_file)
            .map_err(|e| format!("Failed opening log '{}': {e}", spec.log_file.display()))?;
        let err_file = out_file
            .try_clone()
            .map_err(|e| format!("Failed cloning log fd: {e}"))?;
        let mut cmd = Command::new(spec.bin_path);
        cmd.args(spec.args)
            .current_dir(spec.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(out_file))
            .stderr(Stdio::from(err_file));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Isolate bridge daemons in their own POSIX process group so restarting
            // toolcase-gateway or exiting an ephemeral stdio-stream worker never kills mihomo/gost.
            cmd.process_group(0);
        }
        match cmd.spawn() {
            Ok(c) => {
                child_opt = Some(c);
                break;
            }
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && attempt < 5 => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                last_spawn_err = e.to_string();
                break;
            }
        }
    }
    let mut child = child_opt.ok_or_else(|| {
        format!(
            "Failed spawning '{}': {last_spawn_err}",
            spec.bin_path.display()
        )
    })?;

    let pid = child.id();
    let _ = fs::write(spec.pid_file, format!("{pid}\n"));

    let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms.clamp(300, 15_000));
    while Instant::now() < deadline {
        if is_loopback_port_listening(spec.expect_port) {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Ok(pid);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let tail = read_log_tail(spec.log_file, 15);
                return Err(format!(
                    "Daemon '{}' (pid {pid}) exited prematurely ({status}) before binding 127.0.0.1:{}. Log: {tail}",
                    spec.bin_path.display(),
                    spec.expect_port
                ));
            }
            Ok(None) => {}
            Err(e) => {
                return Err(format!(
                    "Failed polling daemon '{}' (pid {pid}): {e}",
                    spec.bin_path.display()
                ));
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = child.kill();
    let _ = child.wait();
    let tail = read_log_tail(spec.log_file, 15);
    Err(format!(
        "Timed out waiting for '{}' (pid {pid}) to listen on 127.0.0.1:{}. Log: {tail}",
        spec.bin_path.display(),
        spec.expect_port
    ))
}

static LAST_BRIDGE_HEAL_EPOCH_SECS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[doc(hidden)]
pub fn reset_bridge_heal_throttle_for_tests() {
    LAST_BRIDGE_HEAL_EPOCH_SECS.store(0, std::sync::atomic::Ordering::SeqCst);
}

fn any_registered_loopback_bridge_port_dead(
    proxies: &[crate::domain::UpstreamProxy],
    bridge_tag: &str,
) -> bool {
    proxies.iter().any(|p| {
        p.enabled
            && p.host == "127.0.0.1"
            && p.tags.iter().any(|t| t == bridge_tag)
            && !is_loopback_port_listening(p.port)
    })
}

/// Self-heals managed Mihomo / Gost local bridge daemons from `:3128` daemon ticks if they were
/// started (`*_autostart` or stale `.pid` present with registered bridge proxies) and died or lost
/// any registered per-node loopback listener port (`:27909`, `:27910`, etc.).
pub fn heal_managed_bridges_if_dead(service: &ProxyGuardService) {
    use crate::ports::ProxyPoolManagementPort;
    use std::sync::atomic::Ordering;
    use std::sync::Mutex;

    static HEAL_LOCK: Mutex<()> = Mutex::new(());

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let prev = LAST_BRIDGE_HEAL_EPOCH_SECS.load(Ordering::Relaxed);
    if now_secs.saturating_sub(prev) < 10
        || LAST_BRIDGE_HEAL_EPOCH_SECS
            .compare_exchange(prev, now_secs, Ordering::SeqCst, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let Ok(_guard) = HEAL_LOCK.try_lock() else {
        return;
    };

    let state_dir = state_dir_for(service);
    let settings = load_persisted_settings(service);
    let all_proxies = service.list_proxies();

    // 1. Heal Mihomo (mixed_port + all registered per-node ports)
    let mihomo_pid_file = state_dir.join("mihomo.pid");
    let has_mihomo_proxies = all_proxies
        .iter()
        .any(|p| p.tags.iter().any(|t| t == super::MIHOMO_BRIDGE_TAG));
    let mihomo_ports_degraded = !is_loopback_port_listening(settings.mihomo_mixed_port)
        || any_registered_loopback_bridge_port_dead(&all_proxies, super::MIHOMO_BRIDGE_TAG);

    if (settings.mihomo_autostart || (mihomo_pid_file.is_file() && has_mihomo_proxies))
        && mihomo_ports_degraded
    {
        if let Ok(work_dir) = resolve_mihomo_work_dir(service, &settings, None) {
            let cfg_path = work_dir.join("config.yaml");
            if let Ok(bin_path) = resolve_mihomo_bin(&work_dir, &settings, None) {
                if cfg_path.is_file() && validate_executable_binary(&bin_path).is_ok() {
                    let kw = bin_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("mihomo");
                    stop_managed_daemon(&mihomo_pid_file, kw, Some(&cfg_path));
                    let work_str = work_dir.to_string_lossy().to_string();
                    let cfg_str = cfg_path.to_string_lossy().to_string();
                    let log_file = state_dir.join("mihomo.log");
                    let _ = spawn_and_wait_port(&DaemonSpawnSpec {
                        bin_path: &bin_path,
                        args: &["-d", &work_str, "-f", &cfg_str],
                        work_dir: &work_dir,
                        pid_file: &mihomo_pid_file,
                        log_file: &log_file,
                        keyword: kw,
                        expect_port: settings.mihomo_mixed_port,
                        timeout_ms: 3_000,
                    });
                }
            }
        }
    }

    // 2. Heal Gost (`gost_autostart` + primary/registered loopback ports)
    let gost_pid_file = state_dir.join("gost.pid");
    let has_gost_proxies = all_proxies
        .iter()
        .any(|p| p.tags.iter().any(|t| t == super::GOST_BRIDGE_TAG));
    let gost_ports_degraded = !is_loopback_port_listening(settings.gost_port)
        || any_registered_loopback_bridge_port_dead(&all_proxies, super::GOST_BRIDGE_TAG);

    if (settings.gost_autostart || (gost_pid_file.is_file() && has_gost_proxies))
        && gost_ports_degraded
    {
        if let Ok((work_dir, bin_path, cfg_path)) =
            resolve_gost_paths(service, &settings, None, None, None)
        {
            if cfg_path.is_file() && validate_executable_binary(&bin_path).is_ok() {
                let kw = bin_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("gost");
                stop_managed_daemon(&gost_pid_file, kw, Some(&cfg_path));
                let cfg_str = cfg_path.to_string_lossy().to_string();
                let log_file = state_dir.join("gost.log");
                let _ = spawn_and_wait_port(&DaemonSpawnSpec {
                    bin_path: &bin_path,
                    args: &["-C", &cfg_str],
                    work_dir: &work_dir,
                    pid_file: &gost_pid_file,
                    log_file: &log_file,
                    keyword: kw,
                    expect_port: settings.gost_port,
                    timeout_ms: 3_000,
                });
            }
        }
    }
}
