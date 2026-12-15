//! Headless Google Colab Session Provisioning & Script Execution via `google-colab-cli` (`colab`).
//!
//! Writes an isolated per-account `token.json` under a temporary `$HOME/.config/colab-cli/`,
//! creates a live Colab VM via `colab --auth=oauth2 new -s <session>`, and runs a detached
//! Python bootstrap script via `colab --auth=oauth2 exec -s <session> -f <boot.py>`.

use crate::domain::{ColabAccount, DomainError, GpuType};
use crate::transport::colab_orphan_reclaim::{
    is_allocation_refused_error, reclaim_orphan_sessions,
};
use crate::transport::oauth::discover_colab_cli_oauth_client;
use crate::transport::process_runner::{
    run_command_with_timeout, DEFAULT_COLAB_EXEC_TIMEOUT, DEFAULT_COLAB_HELP_TIMEOUT,
    DEFAULT_COLAB_NEW_TIMEOUT,
};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

const LIVE_SESSIONS_FILE: &str = ".live_sessions.json";

const COLAB_CLI_SCOPES: &[&str] = &[
    "openid",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/colaboratory",
    "https://www.googleapis.com/auth/drive.file",
];

pub(crate) fn sanitize_slug(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let cleaned = out.trim_matches('-').to_string();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Locates the `colab` (`google-colab-cli`) executable on the host.
#[must_use]
pub fn find_colab_cli_bin() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("COLAB_CLI_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let mut candidates = Vec::with_capacity(4);
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            candidates.push(PathBuf::from(home.trim()).join(".local/bin/colab"));
        }
    }
    candidates.push(PathBuf::from("/usr/local/bin/colab"));
    candidates.push(PathBuf::from("/usr/bin/colab"));
    if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
        return Some(found);
    }
    let mut probe = Command::new("colab");
    probe.arg("--help");
    run_command_with_timeout(&mut probe, DEFAULT_COLAB_HELP_TIMEOUT, "colab --help")
        .ok()
        .filter(|o| o.status.success())
        .map(|_| PathBuf::from("colab"))
}

fn gpu_to_colab_new_flag(gpu: &GpuType) -> Option<&'static str> {
    match gpu {
        GpuType::Cpu => None,
        GpuType::T4 | GpuType::V100 => Some("T4"),
        GpuType::L4 => Some("L4"),
        GpuType::A100 => Some("A100"),
        GpuType::TpuV2 => Some("v5e1"),
        GpuType::Custom(raw) => {
            let up = raw.trim().to_ascii_uppercase();
            match up.as_str() {
                "T4" => Some("T4"),
                "L4" => Some("L4"),
                "A100" => Some("A100"),
                "H100" => Some("H100"),
                "G4" => Some("G4"),
                _ => None,
            }
        }
    }
}

#[cfg(unix)]
fn restrict_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        eprintln!(
            "colab-cron: warning: chmod {:o} on '{}' failed: {e}",
            mode,
            path.display()
        );
    }
}

#[cfg(not(unix))]
fn restrict_mode(_path: &Path, _mode: u32) {}

/// Reads the persisted `"token"` field from `<home_dir>/.config/colab-cli/token.json`, if present.
#[must_use]
pub fn read_account_token_from_home(home_dir: &Path) -> Option<String> {
    let token_path = home_dir
        .join(".config")
        .join("colab-cli")
        .join("token.json");
    let raw = fs::read_to_string(&token_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("token")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Reads back a refreshed OAuth `access_token` written to `token.json` under `base_dir` for
/// `account` when it differs from `account.access_token` and matches `account.refresh_token` (`BUG-5`).
#[must_use]
pub fn read_refreshed_account_token_in(base_dir: &Path, account: &ColabAccount) -> Option<String> {
    let acct_slug = sanitize_slug(account.id.as_str(), "default");
    let home_dir = base_dir.join(acct_slug);
    let token_path = home_dir
        .join(".config")
        .join("colab-cli")
        .join("token.json");
    let raw = fs::read_to_string(&token_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    if let Some(acct_refresh) = account
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let disk_refresh = val
            .get("refresh_token")
            .and_then(serde_json::Value::as_str)
            .map_or("", str::trim);
        if disk_refresh != acct_refresh {
            return None;
        }
    }
    let on_disk = val
        .get("token")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)?;
    let in_ram = account.access_token.as_deref().map_or("", str::trim);
    if on_disk == in_ram {
        None
    } else {
        Some(on_disk)
    }
}

/// Default-directory wrapper around [`read_refreshed_account_token_in`].
#[must_use]
pub fn read_refreshed_account_token(account: &ColabAccount) -> Option<String> {
    let base_dir = default_colab_cli_base_dir();
    read_refreshed_account_token_in(&base_dir, account)
}

fn preserve_fresher_disk_token(
    token_path: &Path,
    seeded_marker_path: &Path,
    account: &ColabAccount,
    ram_token: &str,
) -> Option<String> {
    let acct_refresh = account
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let raw = fs::read_to_string(token_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let disk_refresh = val
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .map_or("", str::trim);
    if disk_refresh != acct_refresh {
        return None;
    }
    let disk_token = val
        .get("token")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if disk_token == ram_token {
        return None;
    }

    // Track the credential generation that seeded `token.json` so same-second mtime ties
    // never overwrite an account token that has advanced past the previously seeded generation.
    if let Ok(seeded) = fs::read_to_string(seeded_marker_path) {
        if seeded.trim() == ram_token {
            return Some(disk_token.to_string());
        }
    }

    let meta = fs::metadata(token_path).ok()?;
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    if mtime_secs > account.updated_at {
        Some(disk_token.to_string())
    } else {
        None
    }
}

pub(crate) fn write_secret_file_0600(path: &Path, bytes: &[u8]) -> Result<(), DomainError> {
    let parent = path
        .parent()
        .ok_or_else(|| DomainError::Storage("secret file path has no parent".to_string()))?;
    let tmp = parent.join(format!(".tmp-secret-{}", uuid::Uuid::new_v4().simple()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| DomainError::Storage(format!("create secret temp file failed: {e}")))?;
        if let Err(e) = f.write_all(bytes) {
            if let Err(rm_err) = fs::remove_file(&tmp) {
                eprintln!("colab-cron: warning: cleanup secret temp file failed: {rm_err}");
            }
            return Err(DomainError::Storage(format!(
                "write secret temp file failed: {e}"
            )));
        }
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, bytes)
            .map_err(|e| DomainError::Storage(format!("write secret temp file failed: {e}")))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        if let Err(rm_err) = fs::remove_file(&tmp) {
            eprintln!("colab-cron: warning: cleanup secret temp file failed: {rm_err}");
        }
        DomainError::Storage(format!("commit secret file failed: {e}"))
    })
}

pub(crate) fn default_colab_cli_base_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("colab-cron-cli");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("state")
                .join("colab-cron-cli");
        }
    }
    std::env::temp_dir().join("colab-cron-cli")
}

fn write_account_token_json(
    home_dir: &Path,
    account: &ColabAccount,
    oauth_client: Option<(&str, &str)>,
) -> Result<(), DomainError> {
    let ram_token = account
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DomainError::Unauthorized(format!(
                "Colab account '{}' has no OAuth access_token — login via Google first",
                account.id
            ))
        })?;
    let (client_id, client_secret) = match oauth_client {
        Some((cid, csec)) if !cid.trim().is_empty() => (cid.trim().to_string(), csec.to_string()),
        _ => discover_colab_cli_oauth_client().map_or_else(
            || (String::new(), String::new()),
            |c| (c.client_id, c.client_secret.unwrap_or_default()),
        ),
    };
    let cfg_dir = home_dir.join(".config").join("colab-cli");
    fs::create_dir_all(&cfg_dir)
        .map_err(|e| DomainError::Storage(format!("create colab-cli config dir failed: {e}")))?;
    restrict_mode(&cfg_dir, 0o700);

    let token_path = cfg_dir.join("token.json");
    let seeded_marker_path = cfg_dir.join(".seeded_token");
    // Avoid clobbering a newer CLI-refreshed access token on disk with a stale RAM token (`BUG-5`).
    let effective_token =
        preserve_fresher_disk_token(&token_path, &seeded_marker_path, account, ram_token)
            .unwrap_or_else(|| ram_token.to_string());

    let payload = json!({
        "token": effective_token,
        "refresh_token": account.refresh_token.as_deref().unwrap_or(""),
        "token_uri": "https://oauth2.googleapis.com/token",
        "client_id": client_id,
        "client_secret": client_secret,
        "scopes": COLAB_CLI_SCOPES
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| DomainError::Storage(format!("serialize token.json failed: {e}")))?;
    write_secret_file_0600(&token_path, &bytes)?;
    if let Err(e) = write_secret_file_0600(&seeded_marker_path, ram_token.as_bytes()) {
        eprintln!("colab-cron: warning: write .seeded_token marker failed: {e}");
    }
    Ok(())
}

/// Provisions a Google Colab session via `colab new` and executes `python_script` via `colab exec`.
///
/// # Errors
fn session_exists_in_config(sessions_file: &Path, sess_slug: &str) -> bool {
    let Ok(raw) = fs::read_to_string(sessions_file) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    val.get("sessions")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|map| map.contains_key(sess_slug))
        || val
            .as_object()
            .is_some_and(|map| map.contains_key(sess_slug))
}

fn run_colab_new_with_orphan_reclaim(
    bin: &Path,
    home_dir: &Path,
    sessions_arg: &str,
    sess_slug: &str,
    gpu: &GpuType,
    account: &ColabAccount,
) -> Result<(), DomainError> {
    match run_colab_new(bin, home_dir, sessions_arg, sess_slug, gpu) {
        Ok(()) => Ok(()),
        Err(first_err) if is_allocation_refused_error(&first_err) => {
            if reclaim_orphan_sessions(bin, home_dir, sessions_arg, account) > 0 {
                run_colab_new(bin, home_dir, sessions_arg, sess_slug, gpu)
            } else {
                Err(first_err)
            }
        }
        Err(err) => Err(err),
    }
}

fn run_colab_new(
    bin: &Path,
    home_dir: &Path,
    sessions_arg: &str,
    sess_slug: &str,
    gpu: &GpuType,
) -> Result<(), DomainError> {
    let mut new_cmd = Command::new(bin);
    new_cmd.env("HOME", home_dir).args([
        "--auth=oauth2",
        "--config",
        sessions_arg,
        "new",
        "-s",
        sess_slug,
    ]);
    if let Some(gpu_flag) = gpu_to_colab_new_flag(gpu) {
        if matches!(gpu, GpuType::TpuV2) {
            new_cmd.args(["--tpu", gpu_flag]);
        } else {
            new_cmd.args(["--gpu", gpu_flag]);
        }
    }
    let new_out = run_command_with_timeout(
        &mut new_cmd,
        DEFAULT_COLAB_NEW_TIMEOUT,
        &format!("colab new -s {sess_slug}"),
    )?;
    if !new_out.status.success() {
        let stderr = String::from_utf8_lossy(&new_out.stderr);
        let stdout = String::from_utf8_lossy(&new_out.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        if !detail.to_ascii_lowercase().contains("already exists") {
            return Err(DomainError::Dispatch(format!(
                "colab new -s {sess_slug} failed: {detail}"
            )));
        }
    }
    Ok(())
}

fn run_colab_exec(
    bin: &Path,
    home_dir: &Path,
    sessions_arg: &str,
    sess_slug: &str,
    boot_arg: &str,
) -> Result<String, DomainError> {
    let mut exec_cmd = Command::new(bin);
    exec_cmd.env("HOME", home_dir).args([
        "--auth=oauth2",
        "--config",
        sessions_arg,
        "exec",
        "-s",
        sess_slug,
        "-f",
        boot_arg,
    ]);
    let exec_out = run_command_with_timeout(
        &mut exec_cmd,
        DEFAULT_COLAB_EXEC_TIMEOUT,
        &format!("colab exec -s {sess_slug}"),
    )?;
    if !exec_out.status.success() {
        let stderr = String::from_utf8_lossy(&exec_out.stderr);
        let stdout = String::from_utf8_lossy(&exec_out.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(DomainError::Dispatch(format!(
            "colab exec -s {sess_slug} failed: {detail}"
        )));
    }
    let out_text = String::from_utf8_lossy(&exec_out.stdout).trim().to_string();
    Ok(if out_text.is_empty() {
        format!("session:{sess_slug}")
    } else {
        out_text
    })
}

pub(crate) fn ensure_default_colab_cli_base_dir() -> Result<PathBuf, DomainError> {
    let base_dir = default_colab_cli_base_dir();
    if let Err(e) = fs::create_dir_all(&base_dir) {
        return Err(DomainError::Storage(format!(
            "create colab-cli base dir failed: {e}"
        )));
    }
    restrict_mode(&base_dir, 0o700);
    Ok(base_dir)
}

fn record_session_boot_marker(home_dir: &Path, sess_slug: &str) {
    let marker = home_dir.join(format!(".booted_{sess_slug}"));
    let now_secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Err(e) = fs::write(&marker, now_secs.to_string()) {
        eprintln!(
            "colab-cron: warning: failed to write boot marker '{}': {e}",
            marker.display()
        );
    }
}

/// Returns true if `session_name` was booted in `home_dir` within the last `grace_secs` seconds.
#[must_use]
pub(crate) fn is_session_recently_booted(
    home_dir: &Path,
    session_name: &str,
    grace_secs: u64,
) -> bool {
    let sess_slug = sanitize_slug(session_name, "gh-runner");
    let marker = home_dir.join(format!(".booted_{sess_slug}"));
    let Ok(raw) = fs::read_to_string(&marker) else {
        return false;
    };
    let Ok(booted_at) = raw.trim().parse::<u64>() else {
        return false;
    };
    let now_secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    now_secs.saturating_sub(booted_at) < grace_secs
}

/// Provisions (or reuses an existing live) Google Colab session via `colab new` / `colab exec`.
///
/// # Errors
/// Returns `DomainError` if `colab` CLI is missing, credentials are absent, or session boot fails.
pub fn execute_script_via_colab_cli(
    account: &ColabAccount,
    session_name: &str,
    gpu: &GpuType,
    python_script: &str,
    oauth_client: Option<(&str, &str)>,
) -> Result<String, DomainError> {
    let bin = find_colab_cli_bin().ok_or_else(|| {
        DomainError::Dispatch(
            "google-colab-cli ('colab') not found in PATH or ~/.local/bin/colab".to_string(),
        )
    })?;
    let base_dir = ensure_default_colab_cli_base_dir()?;
    execute_script_via_colab_cli_with_bin(
        &bin,
        &base_dir,
        account,
        session_name,
        gpu,
        python_script,
        oauth_client,
    )
}

pub(crate) fn prepare_account_cli_home(
    base_dir: &Path,
    account: &ColabAccount,
    oauth_client: Option<(&str, &str)>,
) -> Result<PathBuf, DomainError> {
    let acct_slug = sanitize_slug(account.id.as_str(), "default");
    let home_dir = base_dir.join(&acct_slug);
    fs::create_dir_all(&home_dir)
        .map_err(|e| DomainError::Storage(format!("create colab-cli home failed: {e}")))?;
    restrict_mode(&home_dir, 0o700);
    write_account_token_json(&home_dir, account, oauth_client)?;
    Ok(home_dir)
}

pub(crate) fn lock_account_cli(account_id: &str) -> Arc<Mutex<()>> {
    static ACCOUNT_LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let slug = sanitize_slug(account_id, "default");
    let map = ACCOUNT_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(
        guard
            .entry(slug)
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

pub(crate) fn write_live_sessions_snapshot(home_dir: &Path, live_names: &[String]) {
    let mut deduped: Vec<String> = Vec::with_capacity(live_names.len());
    for raw in live_names {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !deduped.iter().any(|x| x.eq_ignore_ascii_case(trimmed)) {
            deduped.push(trimmed.to_string());
        }
    }
    let path = home_dir.join(LIVE_SESSIONS_FILE);
    match serde_json::to_vec_pretty(&deduped) {
        Ok(bytes) => {
            if let Err(e) = write_secret_file_0600(&path, &bytes) {
                eprintln!(
                    "colab-cron: warning: failed to write '{}': {e}",
                    path.display()
                );
            }
        }
        Err(e) => {
            eprintln!("colab-cron: warning: failed to serialize live sessions snapshot: {e}");
        }
    }
}

fn read_sessions_config_keys(sessions_file: &Path) -> Option<Vec<String>> {
    let raw = fs::read_to_string(sessions_file).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let map = val
        .get("sessions")
        .and_then(serde_json::Value::as_object)
        .or_else(|| val.as_object())?;
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    Some(keys)
}

fn record_live_session_added(home_dir: &Path, session_name: &str) {
    let trimmed = session_name.trim();
    if trimmed.is_empty() {
        return;
    }
    let path = home_dir.join(LIVE_SESSIONS_FILE);
    let mut names = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .or_else(|| read_sessions_config_keys(&home_dir.join("sessions.json")))
        .unwrap_or_default();
    if !names.iter().any(|n| n.eq_ignore_ascii_case(trimmed)) {
        names.push(trimmed.to_string());
    }
    write_live_sessions_snapshot(home_dir, &names);
}

pub(crate) fn prune_session_from_config(sessions_file: &Path, session_name: &str) {
    let Ok(raw) = fs::read_to_string(sessions_file) else {
        return;
    };
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    let slug = sanitize_slug(session_name, "");
    let matches_key = |k: &str| {
        k.eq_ignore_ascii_case(session_name) || (!slug.is_empty() && k.eq_ignore_ascii_case(&slug))
    };
    let removed = if let Some(map) = val
        .get_mut("sessions")
        .and_then(serde_json::Value::as_object_mut)
    {
        let before = map.len();
        map.retain(|k, _| !matches_key(k));
        map.len() != before
    } else if let Some(map) = val.as_object_mut() {
        let before = map.len();
        map.retain(|k, _| !matches_key(k));
        map.len() != before
    } else {
        false
    };
    if removed {
        if let Ok(bytes) = serde_json::to_vec_pretty(&val) {
            if let Err(e) = write_secret_file_0600(sessions_file, &bytes) {
                eprintln!(
                    "colab-cron: warning: failed to prune '{}' from '{}': {e}",
                    session_name,
                    sessions_file.display()
                );
            }
        }
    }
}

/// Reads tracked live session names for `account` under `base_dir` from `.live_sessions.json`,
/// falling back to `sessions.json` keys when no live snapshot has been written yet.
#[must_use]
pub fn read_tracked_account_sessions_in(
    base_dir: &Path,
    account: &ColabAccount,
) -> Option<Vec<String>> {
    let acct_slug = sanitize_slug(account.id.as_str(), "default");
    let home_dir = base_dir.join(acct_slug);
    let live_path = home_dir.join(LIVE_SESSIONS_FILE);
    if let Ok(raw) = fs::read_to_string(&live_path) {
        if let Ok(names) = serde_json::from_str::<Vec<String>>(&raw) {
            return Some(names);
        }
    }
    read_sessions_config_keys(&home_dir.join("sessions.json"))
}

/// Default-directory wrapper around [`read_tracked_account_sessions_in`].
#[must_use]
pub fn read_tracked_account_sessions(account: &ColabAccount) -> Option<Vec<String>> {
    let base_dir = default_colab_cli_base_dir();
    read_tracked_account_sessions_in(&base_dir, account)
}

/// Testable / DI-friendly entrypoint for headless Colab session execution using an explicit
/// `colab` binary path and state base directory.
///
/// # Errors
/// Returns `DomainError` if credentials are absent or `colab new` / `colab exec` fails.
pub fn execute_script_via_colab_cli_with_bin(
    bin: &Path,
    base_dir: &Path,
    account: &ColabAccount,
    session_name: &str,
    gpu: &GpuType,
    python_script: &str,
    oauth_client: Option<(&str, &str)>,
) -> Result<String, DomainError> {
    let acct_lock = lock_account_cli(account.id.as_str());
    let _acct_guard = acct_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sess_slug = sanitize_slug(session_name, "gh-runner");
    let home_dir = prepare_account_cli_home(base_dir, account, oauth_client)?;

    let sessions_file = home_dir.join("sessions.json");
    let sessions_arg = sessions_file.to_string_lossy().to_string();

    let boot_path = home_dir.join(format!(
        "boot_{}_{}.py",
        sess_slug,
        uuid::Uuid::new_v4().simple()
    ));
    write_secret_file_0600(&boot_path, python_script.as_bytes())?;
    let boot_arg = boot_path.to_string_lossy().to_string();

    let marker_path = home_dir.join(format!(".booted_{sess_slug}"));
    let had_marker_prior = marker_path.is_file();
    record_session_boot_marker(&home_dir, &sess_slug);

    let result = if session_exists_in_config(&sessions_file, &sess_slug) {
        // Reuse existing live Colab session directly (avoids HTTP 412 TooManyAssignmentsError)
        match run_colab_exec(bin, &home_dir, &sessions_arg, &sess_slug, &boot_arg) {
            Ok(out) => Ok(format!("reused:{out}")),
            Err(err) if matches!(&err, DomainError::Dispatch(msg) if msg.contains("timed out after ")) =>
            {
                // Do not replay the bootstrap script on an exec timeout: the remote command may
                // still be starting on the existing session.
                Err(err)
            }
            Err(_stale_err) => {
                // Stale/pruned session: allocate a fresh VM (auto-reclaiming [?] orphans on 412)
                run_colab_new_with_orphan_reclaim(
                    bin,
                    &home_dir,
                    &sessions_arg,
                    &sess_slug,
                    gpu,
                    account,
                )
                .and_then(|()| run_colab_exec(bin, &home_dir, &sessions_arg, &sess_slug, &boot_arg))
            }
        }
    } else {
        run_colab_new_with_orphan_reclaim(bin, &home_dir, &sessions_arg, &sess_slug, gpu, account)
            .and_then(|()| run_colab_exec(bin, &home_dir, &sessions_arg, &sess_slug, &boot_arg))
    };

    if result.is_ok() {
        record_session_boot_marker(&home_dir, &sess_slug);
        record_live_session_added(&home_dir, session_name);
    } else if !had_marker_prior && !session_exists_in_config(&sessions_file, &sess_slug) {
        if let Err(e) = fs::remove_file(&marker_path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "colab-cron: warning: failed to remove boot marker '{}': {e}",
                    marker_path.display()
                );
            }
        }
    }

    // Always delete the temp boot script containing the registration token
    if let Err(e) = fs::remove_file(&boot_path) {
        eprintln!(
            "colab-cron: warning: failed to remove temp boot script '{}': {e}",
            boot_path.display()
        );
    }
    result
}
