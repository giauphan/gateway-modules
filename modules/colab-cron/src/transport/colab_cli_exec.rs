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
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const COLAB_CLI_SCOPES: &[&str] = &[
    "openid",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/colaboratory",
    "https://www.googleapis.com/auth/drive.file",
];

fn sanitize_slug(raw: &str, fallback: &str) -> String {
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
    Command::new("colab")
        .arg("--help")
        .output()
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

fn write_account_token_json(
    home_dir: &Path,
    account: &ColabAccount,
    oauth_client: Option<(&str, &str)>,
) -> Result<(), DomainError> {
    let token = account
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

    let payload = json!({
        "token": token,
        "refresh_token": account.refresh_token.as_deref().unwrap_or(""),
        "token_uri": "https://oauth2.googleapis.com/token",
        "client_id": client_id,
        "client_secret": client_secret,
        "scopes": COLAB_CLI_SCOPES
    });
    let token_path = cfg_dir.join("token.json");
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| DomainError::Storage(format!("serialize token.json failed: {e}")))?;
    fs::write(&token_path, bytes)
        .map_err(|e| DomainError::Storage(format!("write token.json failed: {e}")))?;
    restrict_mode(&token_path, 0o600);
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
    let new_out = new_cmd
        .output()
        .map_err(|e| DomainError::Dispatch(format!("spawn colab new failed: {e}")))?;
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
    let exec_out = Command::new(bin)
        .env("HOME", home_dir)
        .args([
            "--auth=oauth2",
            "--config",
            sessions_arg,
            "exec",
            "-s",
            sess_slug,
            "-f",
            boot_arg,
        ])
        .output()
        .map_err(|e| DomainError::Dispatch(format!("spawn colab exec failed: {e}")))?;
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
    let base_dir = std::env::temp_dir().join("colab-cron-cli");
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
    let sess_slug = sanitize_slug(session_name, "gh-runner");
    let home_dir = prepare_account_cli_home(base_dir, account, oauth_client)?;

    let sessions_file = home_dir.join("sessions.json");
    let sessions_arg = sessions_file.to_string_lossy().to_string();

    let boot_path = home_dir.join(format!(
        "boot_{}_{}.py",
        sess_slug,
        uuid::Uuid::new_v4().simple()
    ));
    fs::write(&boot_path, python_script)
        .map_err(|e| DomainError::Storage(format!("write boot script failed: {e}")))?;
    restrict_mode(&boot_path, 0o600);
    let boot_arg = boot_path.to_string_lossy().to_string();

    let result = if session_exists_in_config(&sessions_file, &sess_slug) {
        // Reuse existing live Colab session directly (avoids HTTP 412 TooManyAssignmentsError)
        if let Ok(out) = run_colab_exec(bin, &home_dir, &sessions_arg, &sess_slug, &boot_arg) {
            Ok(format!("reused:{out}"))
        } else {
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
    } else {
        run_colab_new_with_orphan_reclaim(bin, &home_dir, &sessions_arg, &sess_slug, gpu, account)
            .and_then(|()| run_colab_exec(bin, &home_dir, &sessions_arg, &sess_slug, &boot_arg))
    };

    // Always delete the temp boot script containing the registration token
    if let Err(e) = fs::remove_file(&boot_path) {
        eprintln!(
            "colab-cron: warning: failed to remove temp boot script '{}': {e}",
            boot_path.display()
        );
    }
    result
}
