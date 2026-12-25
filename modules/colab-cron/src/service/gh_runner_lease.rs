//! Cross-Process File Lease & Status Formatting Helpers for 24/7 Keep-Alive Reconcile.

use crate::service::gh_runner_liveness::{is_account_exhausted_error, is_colab_503_or_tos_error};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const KEEPALIVE_LOCK_FILE: &str = "colab-cron-keepalive.lock";
const KEEPALIVE_LOCK_STALE_SECS: u64 = 300;

pub(crate) struct KeepAliveLease {
    path: Option<PathBuf>,
}

impl KeepAliveLease {
    pub(crate) fn try_acquire(lock_dir: Option<PathBuf>, now: u64) -> Option<Self> {
        let Some(dir) = lock_dir else {
            return Some(Self { path: None });
        };
        if let Err(e) = fs::create_dir_all(&dir) {
            eprintln!("colab-cron: warning: failed to create lock dir: {e}");
            return Some(Self { path: None });
        }
        let path = dir.join(KEEPALIVE_LOCK_FILE);
        for attempt in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    if let Err(e) = writeln!(file, "{}:{}", std::process::id(), now) {
                        eprintln!("colab-cron: warning: failed to write keepalive lock: {e}");
                    }
                    return Some(Self { path: Some(path) });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt == 0 => {
                    if is_lock_stale(&path, now) {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    return None;
                }
                Err(_) => return None,
            }
        }
        None
    }

    pub(crate) fn refresh(&self, now: u64) {
        if let Some(ref path) = self.path {
            if let Err(e) = fs::write(path, format!("{}:{now}\n", std::process::id())) {
                eprintln!("colab-cron: warning: failed to refresh keepalive lock: {e}");
            }
        }
    }

    #[must_use]
    pub(crate) fn is_active(lock_dir: Option<&Path>, now: u64) -> bool {
        let Some(dir) = lock_dir else {
            return false;
        };
        let path = dir.join(KEEPALIVE_LOCK_FILE);
        path.is_file() && !is_lock_stale(&path, now)
    }
}

impl Drop for KeepAliveLease {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            if let Err(e) = fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("colab-cron: warning: failed to release keepalive lock: {e}");
                }
            }
        }
    }
}

fn is_lock_stale(path: &Path, now: u64) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Some((pid_str, ts_str)) = raw.trim().split_once(':') else {
        return true;
    };
    let Ok(pid) = pid_str.parse::<u32>() else {
        return true;
    };
    #[cfg(target_os = "linux")]
    if pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
        return true;
    }
    let Ok(ts) = ts_str.parse::<u64>() else {
        return true;
    };
    now.saturating_sub(ts) >= KEEPALIVE_LOCK_STALE_SECS
}

#[must_use]
pub(crate) fn format_reconcile_heal_message(
    matching_online: usize,
    desired: usize,
    healed: usize,
    last_err: Option<&str>,
) -> String {
    let after_heal = (matching_online + healed).min(desired);
    if let Some(err) = last_err {
        let concise = summarize_keepalive_boot_error(err);
        if healed > 0 {
            format!(
                "Healed {healed} runner(s) ({matching_online} -> {after_heal}/{desired} online/booting); last error: {concise}"
            )
        } else {
            format!(
                "Healed 0 runner(s) ({matching_online}/{desired} online); last error: {concise}"
            )
        }
    } else {
        format!(
            "Auto-healed {healed} missing runner(s) ({matching_online} -> {after_heal}/{desired} online/booting)"
        )
    }
}

#[must_use]
pub(crate) fn summarize_keepalive_boot_error(raw: &str) -> String {
    if is_colab_503_or_tos_error(raw) {
        return "Colab backend HTTP 503 / Terms of Service check needed across accounts — placed on cooldown & will auto-retry".to_string();
    }
    if is_account_exhausted_error(raw)
        || raw
            .to_ascii_lowercase()
            .contains("all enabled colab accounts are full")
    {
        return "Colab VM capacity reached across accounts (HTTP 412 Allocation refused) — will auto-retry".to_string();
    }
    let unwrapped = raw
        .find("Headless Colab boot skipped (")
        .and_then(|start| {
            let after = &raw[start + "Headless Colab boot skipped (".len()..];
            after
                .find("). Registration token ready")
                .map(|end| &after[..end])
        })
        .unwrap_or(raw);
    let cleaned = crate::transport::colab_cli_auth::clean_colab_cli_error_detail(unwrapped);
    cleaned
        .strip_prefix("Dispatch failure: ")
        .unwrap_or(&cleaned)
        .trim()
        .to_string()
}
