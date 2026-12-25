//! Headless Google Colab Session Provisioning & Script Execution via `google-colab-cli` (`colab`).
//!
//! Writes an isolated per-account `token.json` (`"type": "authorized_user"`) under
//! `<home>/.config/colab-cli/`, creates a live Colab VM via `colab --auth=adc new -s <session>`
//! (falling back to `--auth=oauth2` only when `refresh_token` is absent), and runs a detached
//! Python bootstrap script via `colab --auth=adc exec -s <session> -f <boot.py>`.

use crate::domain::{ColabAccount, DomainError, GpuType};
pub use crate::transport::colab_cli_auth::{
    clean_colab_cli_error_detail, read_account_token_from_home, read_refreshed_account_token,
    read_refreshed_account_token_in,
};
pub(crate) use crate::transport::colab_cli_auth::{
    configure_colab_command, default_colab_cli_base_dir, ensure_default_colab_cli_base_dir,
    prepare_account_cli_auth, write_secret_file_0600, AccountCliAuth,
};
use crate::transport::colab_hosted_runners::{
    load_hosted_runners_map, prune_host_or_guest_from_hosted_map, save_hosted_runners_map,
};
use crate::transport::colab_orphan_reclaim::{
    is_allocation_refused_error, reclaim_orphan_sessions,
};
use crate::transport::process_runner::{
    run_command_with_timeout, DEFAULT_COLAB_EXEC_TIMEOUT, DEFAULT_COLAB_HELP_TIMEOUT,
    DEFAULT_COLAB_NEW_TIMEOUT,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

const LIVE_SESSIONS_FILE: &str = ".live_sessions.json";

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

pub(crate) fn session_exists_in_config(sessions_file: &Path, sess_slug: &str) -> bool {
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
    auth: &AccountCliAuth,
    sessions_arg: &str,
    sess_slug: &str,
    gpu: &GpuType,
    account: &ColabAccount,
) -> Result<(), DomainError> {
    match run_colab_new(bin, auth, sessions_arg, sess_slug, gpu) {
        Ok(()) => Ok(()),
        Err(first_err) if is_allocation_refused_error(&first_err) => {
            if reclaim_orphan_sessions(bin, auth, sessions_arg, account) > 0 {
                run_colab_new(bin, auth, sessions_arg, sess_slug, gpu)
            } else {
                Err(first_err)
            }
        }
        Err(err) => Err(err),
    }
}

fn run_colab_new(
    bin: &Path,
    auth: &AccountCliAuth,
    sessions_arg: &str,
    sess_slug: &str,
    gpu: &GpuType,
) -> Result<(), DomainError> {
    let mut new_cmd = Command::new(bin);
    configure_colab_command(&mut new_cmd, auth, sessions_arg);
    new_cmd.args(["new", "-s", sess_slug]);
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
        let raw_detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        let detail = clean_colab_cli_error_detail(raw_detail);
        if !detail.to_ascii_lowercase().contains("already exists") {
            return Err(DomainError::Dispatch(format!(
                "colab new -s {sess_slug} failed: {detail}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn run_colab_exec(
    bin: &Path,
    auth: &AccountCliAuth,
    sessions_arg: &str,
    sess_slug: &str,
    boot_arg: &str,
) -> Result<String, DomainError> {
    let mut exec_cmd = Command::new(bin);
    configure_colab_command(&mut exec_cmd, auth, sessions_arg);
    exec_cmd.args(["exec", "-s", sess_slug, "-f", boot_arg]);
    let exec_out = run_command_with_timeout(
        &mut exec_cmd,
        DEFAULT_COLAB_EXEC_TIMEOUT,
        &format!("colab exec -s {sess_slug}"),
    )?;
    if !exec_out.status.success() {
        let stderr = String::from_utf8_lossy(&exec_out.stderr);
        let stdout = String::from_utf8_lossy(&exec_out.stdout);
        let raw_detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        let detail = clean_colab_cli_error_detail(raw_detail);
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

pub(crate) fn record_session_boot_marker(home_dir: &Path, sess_slug: &str) {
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

fn restore_or_remove_failed_boot_marker(
    marker_path: &Path,
    sessions_file: &Path,
    sess_slug: &str,
    prev_marker_raw: Option<&str>,
) {
    if session_exists_in_config(sessions_file, sess_slug) {
        if let Some(prev) = prev_marker_raw {
            let _ = fs::write(marker_path, prev);
        }
        return;
    }
    if let Err(e) = fs::remove_file(marker_path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!(
                "colab-cron: warning: failed to remove boot marker '{}': {e}",
                marker_path.display()
            );
        }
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

fn record_live_session_added(home_dir: &Path, host_slug: &str, session_name: &str) {
    let trimmed = session_name.trim();
    if trimmed.is_empty() {
        return;
    }
    let sessions_file = home_dir.join("sessions.json");
    if let Some(live_hosts) = read_sessions_config_keys(&sessions_file) {
        let mut hosted_map = load_hosted_runners_map(home_dir, &live_hosts);
        let entry = hosted_map
            .entry(host_slug.to_string())
            .or_insert_with(|| vec![trimmed.to_string()]);
        if !entry.iter().any(|r| r.eq_ignore_ascii_case(trimmed)) {
            entry.push(trimmed.to_string());
        }
        save_hosted_runners_map(home_dir, &hosted_map);
    }
    let path = home_dir.join(LIVE_SESSIONS_FILE);
    let mut names = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .or_else(|| read_sessions_config_keys(&sessions_file))
        .unwrap_or_default();
    if !names.iter().any(|n| n.eq_ignore_ascii_case(trimmed)) {
        names.push(trimmed.to_string());
    }
    write_live_sessions_snapshot(home_dir, &names);
}

pub(crate) fn prune_session_from_config(sessions_file: &Path, session_name: &str) {
    let slug = sanitize_slug(session_name, "");
    if let Some(home_dir) = sessions_file.parent() {
        if !slug.is_empty() {
            let _ = fs::remove_file(home_dir.join(format!(".booted_{slug}")));
        }
        prune_host_or_guest_from_hosted_map(home_dir, session_name);
        if !slug.is_empty() && !slug.eq_ignore_ascii_case(session_name) {
            prune_host_or_guest_from_hosted_map(home_dir, &slug);
        }
    }
    let Ok(raw) = fs::read_to_string(sessions_file) else {
        return;
    };
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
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

fn is_boot_marker_file_fresh(path: &Path, now_secs: u64, grace_secs: u64) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .is_some_and(|booted_at| now_secs.saturating_sub(booted_at) < grace_secs)
}

/// Reads session/runner names under `base_dir` for `account` whose `.booted_<slug>` timestamp is
/// within `grace_secs` seconds (including sessions currently mid-flight in `colab new` / `exec`).
#[must_use]
pub fn read_recently_booted_account_sessions_in(
    base_dir: &Path,
    account: &ColabAccount,
    grace_secs: u64,
) -> Vec<String> {
    if grace_secs == 0 {
        return Vec::new();
    }
    let acct_slug = sanitize_slug(account.id.as_str(), "default");
    let home_dir = base_dir.join(acct_slug);
    let mut out: Vec<String> = Vec::new();
    if let Some(tracked) = read_tracked_account_sessions_in(base_dir, account) {
        for name in tracked {
            if is_session_recently_booted(&home_dir, &name, grace_secs)
                && !out.iter().any(|x| x.eq_ignore_ascii_case(&name))
            {
                out.push(name);
            }
        }
    }
    let now_secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(entries) = fs::read_dir(&home_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(slug) = fname.to_str().and_then(|s| s.strip_prefix(".booted_")) else {
                continue;
            };
            if !slug.is_empty()
                && is_boot_marker_file_fresh(&entry.path(), now_secs, grace_secs)
                && !out.iter().any(|x| x.eq_ignore_ascii_case(slug))
            {
                out.push(slug.to_string());
            }
        }
    }
    out
}

/// Default-directory wrapper around [`read_recently_booted_account_sessions_in`].
#[must_use]
pub fn read_recently_booted_account_sessions(
    account: &ColabAccount,
    grace_secs: u64,
) -> Vec<String> {
    let base_dir = default_colab_cli_base_dir();
    read_recently_booted_account_sessions_in(&base_dir, account, grace_secs)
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
    let auth = prepare_account_cli_auth(base_dir, account, oauth_client)?;

    let sessions_file = auth.home_dir.join("sessions.json");
    let sessions_arg = sessions_file.to_string_lossy().to_string();

    let boot_path = auth.home_dir.join(format!(
        "boot_{}_{}.py",
        sess_slug,
        uuid::Uuid::new_v4().simple()
    ));
    write_secret_file_0600(&boot_path, python_script.as_bytes())?;
    let boot_arg = boot_path.to_string_lossy().to_string();

    let marker_path = auth.home_dir.join(format!(".booted_{sess_slug}"));
    let prev_marker_raw = fs::read_to_string(&marker_path).ok();
    record_session_boot_marker(&auth.home_dir, &sess_slug);

    let result = if session_exists_in_config(&sessions_file, &sess_slug) {
        match run_colab_exec(bin, &auth, &sessions_arg, &sess_slug, &boot_arg) {
            Ok(out) => Ok(format!("reused:{out}")),
            Err(err)
                if matches!(
                    &err,
                    DomainError::Dispatch(msg) if msg.contains("timed out after ")
                ) =>
            {
                Err(err)
            }
            Err(_stale_err) => run_colab_new_with_orphan_reclaim(
                bin,
                &auth,
                &sessions_arg,
                &sess_slug,
                gpu,
                account,
            )
            .and_then(|()| run_colab_exec(bin, &auth, &sessions_arg, &sess_slug, &boot_arg)),
        }
    } else {
        run_colab_new_with_orphan_reclaim(bin, &auth, &sessions_arg, &sess_slug, gpu, account)
            .and_then(|()| run_colab_exec(bin, &auth, &sessions_arg, &sess_slug, &boot_arg))
    };

    if result.is_ok() {
        record_session_boot_marker(&auth.home_dir, &sess_slug);
        record_live_session_added(&auth.home_dir, &sess_slug, session_name);
    } else {
        restore_or_remove_failed_boot_marker(
            &marker_path,
            &sessions_file,
            &sess_slug,
            prev_marker_raw.as_deref(),
        );
    }

    if let Err(e) = fs::remove_file(&boot_path) {
        eprintln!(
            "colab-cron: warning: failed to remove temp boot script '{}': {e}",
            boot_path.display()
        );
    }
    result
}
