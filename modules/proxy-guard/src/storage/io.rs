//! Atomic File I/O and JSON State Helpers for Storage Adapter.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn cleanup_temp(temp_path: &Path) {
    if let Err(cleanup_err) = fs::remove_file(temp_path) {
        if cleanup_err.kind() != std::io::ErrorKind::NotFound {
            eprintln!(
                "[proxy-guard] Warning: Failed to remove temp file {temp_path:?}: {cleanup_err}"
            );
        }
    }
}

/// Atomically replaces `target_path` using a private (`0o600`) temporary file + POSIX `rename`.
/// Set `sync_to_disk` to `true` for critical config files (`rules.json`, `proxies.json`) and
/// `false` for high-frequency telemetry (`metrics.json`, `request_logs.json`, `rr_counter.txt`)
/// to avoid per-request `fsync` stalls while still preventing partial writes.
pub(super) fn atomic_write_file_opts(
    target_path: &Path,
    content: &str,
    sync_to_disk: bool,
) -> Result<(), String> {
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    let counter = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let temp_filename = format!(
        ".{}_{}_{}.tmp",
        target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state"),
        pid,
        counter
    );
    let temp_path = parent.join(temp_filename);

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);

    let mut file = options
        .open(&temp_path)
        .map_err(|e| format!("Failed to create temporary state file {temp_path:?}: {e}"))?;

    if let Err(e) = file.write_all(content.as_bytes()) {
        cleanup_temp(&temp_path);
        return Err(format!(
            "Failed to write temporary state file {temp_path:?}: {e}"
        ));
    }

    if sync_to_disk {
        if let Err(e) = file.sync_all() {
            cleanup_temp(&temp_path);
            return Err(format!(
                "Failed to sync temporary state file {temp_path:?}: {e}"
            ));
        }
    }
    drop(file);

    fs::rename(&temp_path, target_path).map_err(|e| {
        cleanup_temp(&temp_path);
        format!("Failed to atomically rename {temp_path:?} to {target_path:?}: {e}")
    })?;

    #[cfg(unix)]
    if let Err(e) = fs::set_permissions(target_path, fs::Permissions::from_mode(0o600)) {
        eprintln!(
            "[proxy-guard] Warning: Failed to set private permissions on {target_path:?}: {e}"
        );
    }

    Ok(())
}
