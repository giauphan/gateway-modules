//! Headless Credential Preparation, `--auth=adc` Environment Configuration, and Stderr Sanitization
//! for `google-colab-cli` (`colab` v0.8+).
//!
//! Headless Linux servers rarely run an unlocked desktop `SecretService` / `gnome-keyring` daemon.
//! Under `--auth=oauth2`, `google-colab-cli` v0.8+ migrates and deletes `token.json` into the OS
//! keyring, printing `Could not read/save the OAuth token from the OS keyring` warnings and losing
//! persisted credentials across invocations. Whenever an account has a `refresh_token` and OAuth
//! client credentials (`client_id` + `client_secret`), we write `"type": "authorized_user"` into
//! `<home_dir>/.config/colab-cli/token.json`, set `GOOGLE_APPLICATION_CREDENTIALS` to that file,
//! and invoke `colab --auth=adc` so `google-auth` refreshes tokens cleanly without touching any
//! OS keyring.

use crate::domain::{ColabAccount, DomainError};
use crate::transport::colab_cli_exec::sanitize_slug;
use crate::transport::oauth::discover_colab_cli_oauth_client;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const COLAB_CLI_SCOPES: &[&str] = &[
    "openid",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/colaboratory",
    "https://www.googleapis.com/auth/drive.file",
];

const NULL_KEYRING_BACKEND: &str = "keyring.backends.null.Keyring";
const STALE_BOOT_SCRIPT_TTL_SECS: u64 = 600;

#[derive(Debug, Clone)]
pub(crate) struct AccountCliAuth {
    pub home_dir: PathBuf,
    pub token_path: PathBuf,
    pub use_adc: bool,
}

#[cfg(unix)]
pub(crate) fn restrict_mode(path: &Path, mode: u32) {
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
pub(crate) fn restrict_mode(_path: &Path, _mode: u32) {}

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

fn resolve_oauth_client_pair(oauth_client: Option<(&str, &str)>) -> (String, String) {
    let discovered = discover_colab_cli_oauth_client();
    match oauth_client {
        Some((cid, csec)) if !cid.trim().is_empty() => {
            let trimmed_cid = cid.trim().to_string();
            let trimmed_sec = csec.trim().to_string();
            if trimmed_sec.is_empty() {
                if let Some(d) = discovered.filter(|d| d.client_id == trimmed_cid) {
                    return (trimmed_cid, d.client_secret.unwrap_or_default());
                }
            }
            (trimmed_cid, trimmed_sec)
        }
        _ => discovered.map_or_else(
            || (String::new(), String::new()),
            |c| (c.client_id, c.client_secret.unwrap_or_default()),
        ),
    }
}

fn ensure_headless_cli_settings(cfg_dir: &Path) {
    let settings_path = cfg_dir.join("settings.json");
    if settings_path.is_file() {
        return;
    }
    let body = br#"{"enable_update_check": false}"#;
    if let Err(e) = write_secret_file_0600(&settings_path, body) {
        eprintln!(
            "colab-cron: warning: write '{}' failed: {e}",
            settings_path.display()
        );
    }
}

fn sweep_stale_boot_scripts(home_dir: &Path) {
    let Ok(entries) = fs::read_dir(home_dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.starts_with("boot_")
            || !Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
        {
            continue;
        }
        let is_stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age.as_secs() >= STALE_BOOT_SCRIPT_TTL_SECS);
        if is_stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn resolve_token_uri(token_path: &Path) -> String {
    if let Ok(raw) = fs::read_to_string(token_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(uri) = val
                .get("token_uri")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|u| u.starts_with("http://127.0.0.1:"))
            {
                return uri.to_string();
            }
        }
    }
    "https://oauth2.googleapis.com/token".to_string()
}

pub(crate) fn prepare_account_cli_auth(
    base_dir: &Path,
    account: &ColabAccount,
    oauth_client: Option<(&str, &str)>,
) -> Result<AccountCliAuth, DomainError> {
    let acct_slug = sanitize_slug(account.id.as_str(), "default");
    let home_dir = base_dir.join(acct_slug);
    fs::create_dir_all(&home_dir)
        .map_err(|e| DomainError::Storage(format!("create colab-cli home failed: {e}")))?;
    restrict_mode(&home_dir, 0o700);
    sweep_stale_boot_scripts(&home_dir);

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
    let (client_id, client_secret) = resolve_oauth_client_pair(oauth_client);
    let refresh_token = account
        .refresh_token
        .as_deref()
        .map_or("", str::trim)
        .to_string();
    let cfg_dir = home_dir.join(".config").join("colab-cli");
    fs::create_dir_all(&cfg_dir)
        .map_err(|e| DomainError::Storage(format!("create colab-cli config dir failed: {e}")))?;
    restrict_mode(&cfg_dir, 0o700);
    ensure_headless_cli_settings(&cfg_dir);

    let token_path = cfg_dir.join("token.json");
    let seeded_marker_path = cfg_dir.join(".seeded_token");
    let token_uri = resolve_token_uri(&token_path);
    let effective_token =
        preserve_fresher_disk_token(&token_path, &seeded_marker_path, account, ram_token)
            .unwrap_or_else(|| ram_token.to_string());

    let payload = json!({
        "type": "authorized_user",
        "token": effective_token,
        "refresh_token": refresh_token,
        "token_uri": token_uri,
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

    let use_adc = !refresh_token.is_empty() && !client_id.is_empty() && !client_secret.is_empty();
    Ok(AccountCliAuth {
        home_dir,
        token_path,
        use_adc,
    })
}

pub(crate) fn configure_colab_command(
    cmd: &mut Command,
    auth: &AccountCliAuth,
    sessions_arg: &str,
) {
    // Bound `google-colab-cli` internal 502/503/timeout retries (`1` retry with `2s` backoff instead
    // of default `3` retries sleeping `10+20+40 = 70s`) so multi-account failover advances rapidly.
    cmd.env("HOME", &auth.home_dir)
        .env("PYTHON_KEYRING_BACKEND", NULL_KEYRING_BACKEND)
        .env("COLAB_CLI_ASSIGN_RETRIES", "1")
        .env("COLAB_CLI_RETRY_BACKOFF", "2")
        .env("COLAB_CLI_REQUEST_TIMEOUT", "20");
    if auth.use_adc {
        cmd.env("GOOGLE_APPLICATION_CREDENTIALS", &auth.token_path)
            .args(["--auth=adc", "--config", sessions_arg]);
    } else {
        cmd.env_remove("GOOGLE_APPLICATION_CREDENTIALS").args([
            "--auth=oauth2",
            "--config",
            sessions_arg,
        ]);
    }
}

fn is_keyring_noise_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    (lower.starts_with("warning: could not ") && lower.contains("os keyring"))
        || lower.starts_with("you will be asked to sign in again on the next command")
        || lower.starts_with("unlock or configure your keyring")
}

/// Strips headless OS keyring warnings printed by `google-colab-cli` from CLI error output
/// so only actionable Google Colab API diagnostics remain.
#[must_use]
pub fn clean_colab_cli_error_detail(raw: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(idx) = trimmed.find("[colab]") {
            if idx > 0 && is_keyring_noise_line(trimmed[..idx].trim()) {
                kept.push(trimmed[idx..].trim());
                continue;
            }
        }
        if is_keyring_noise_line(trimmed) {
            continue;
        }
        kept.push(trimmed);
    }
    if kept.is_empty() {
        raw.trim().to_string()
    } else {
        kept.join(" ")
    }
}
