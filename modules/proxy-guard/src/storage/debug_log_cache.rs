//! File-Backed Debug Log Cache with Atomic Size-Based ZIP Rotation and 2-Day Retention.
//!
//! Clean Architecture: Infrastructure Adapter (`storage::debug_log_cache`).
//! Persists newline-delimited JSON (`proxy-guard-debug.jsonl`) for offline debugging,
//! atomically stages and compresses rotated files into standard PKZIP Deflate `.zip`
//! archives once they reach `max_file_bytes` (default: 5 MiB), caps total retained
//! archives (`MAX_DEBUG_LOG_ARCHIVES`), and prunes archives older than `retention_secs`
//! (default: 48 hours / 2 days).

use super::zip_writer::{format_utc_filename_stamp, write_single_entry_zip};
use crate::domain::RequestLogEntry;
use crate::ports::{DebugLogArchivePort, DebugLogConfigSummary, DebugLogFileInfo};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default rotation threshold (`5 MiB`) — keeps raw JSONL easy to open/grep and zips to ~500 KB.
pub const DEFAULT_DEBUG_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
/// Default maximum retention (`2 days` = `48 hours` = `172_800` seconds).
pub const DEFAULT_DEBUG_LOG_RETENTION_SECS: u64 = 2 * 24 * 60 * 60;
/// Active uncompressed debug log file name.
pub const ACTIVE_DEBUG_LOG_FILE: &str = "proxy-guard-debug.jsonl";
/// Default hard ceiling on retained `.zip` archives so log storms cannot exhaust disk within 48h.
pub const DEFAULT_MAX_DEBUG_LOG_ARCHIVES: usize = 100;

const ARCHIVE_PREFIX: &str = "proxy-guard-debug-";
const PRUNE_CHECK_INTERVAL_SECS: u64 = 300;
const STALE_TEMP_TTL_SECS: u64 = 3_600;
const MIN_ROTATE_BYTES: u64 = 1024;

struct ActiveLogWriter {
    file: File,
    current_len: u64,
}

/// File-backed rotating & zipping debug log cache.
pub struct DebugLogFileCache {
    log_dir: PathBuf,
    max_file_bytes: u64,
    retention_secs: u64,
    max_archives: usize,
    writer: Mutex<Option<ActiveLogWriter>>,
    archive_lock: Mutex<()>,
    rotate_seq: AtomicU64,
    last_prune_epoch_secs: AtomicU64,
}

impl DebugLogFileCache {
    /// Creates a new debug log cache under `log_dir` with explicit `max_file_bytes` and `retention_secs`.
    pub fn new(log_dir: PathBuf, max_file_bytes: u64, retention_secs: u64) -> Self {
        Self::with_max_archives(
            log_dir,
            max_file_bytes,
            retention_secs,
            DEFAULT_MAX_DEBUG_LOG_ARCHIVES,
        )
    }

    /// Creates a debug log cache with an explicit maximum retained `.zip` archive count.
    pub fn with_max_archives(
        log_dir: PathBuf,
        max_file_bytes: u64,
        retention_secs: u64,
        max_archives: usize,
    ) -> Self {
        if let Err(e) = fs::create_dir_all(&log_dir) {
            eprintln!(
                "[proxy-guard] Warning: Failed to create debug log cache dir {log_dir:?}: {e}"
            );
        }
        let cache = Self {
            log_dir,
            max_file_bytes: max_file_bytes.max(MIN_ROTATE_BYTES),
            retention_secs: retention_secs.max(60),
            max_archives: max_archives.max(1),
            writer: Mutex::new(None),
            archive_lock: Mutex::new(()),
            rotate_seq: AtomicU64::new(0),
            last_prune_epoch_secs: AtomicU64::new(0),
        };
        let _pruned = cache.prune_expired();
        cache
    }

    /// Creates a debug log cache configured from `base_dir/cache/logs` and optional environment overrides:
    /// - `PROXY_GUARD_DEBUG_LOG_DIR`: custom directory
    /// - `PROXY_GUARD_LOG_MAX_BYTES` or `PROXY_GUARD_LOG_MAX_MB`: rotation threshold (default 5 MiB)
    /// - `PROXY_GUARD_LOG_RETENTION_HOURS`: max retention in hours (default 48h / 2 days)
    pub fn from_base_dir(base_dir: &Path) -> Self {
        let log_dir = std::env::var("PROXY_GUARD_DEBUG_LOG_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| base_dir.join("cache").join("logs"));

        let max_file_bytes = std::env::var("PROXY_GUARD_LOG_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .or_else(|| {
                std::env::var("PROXY_GUARD_LOG_MAX_MB")
                    .ok()
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .map(|mb| mb.saturating_mul(1024 * 1024))
            })
            .map(|b| b.clamp(64 * 1024, 100 * 1024 * 1024))
            .unwrap_or(DEFAULT_DEBUG_LOG_MAX_BYTES);

        let retention_secs = std::env::var("PROXY_GUARD_LOG_RETENTION_HOURS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|h| h.clamp(1, 168).saturating_mul(3600))
            .unwrap_or(DEFAULT_DEBUG_LOG_RETENTION_SECS);

        Self::new(log_dir, max_file_bytes, retention_secs)
    }

    pub fn active_log_path(&self) -> PathBuf {
        self.log_dir.join(ACTIVE_DEBUG_LOG_FILE)
    }

    fn current_epoch_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Atomically renames `active_path` to a PID-scoped staging file while `writer` is held,
    /// allowing `writer` to be released immediately so concurrent `:3128` loggers keep appending
    /// while Deflate ZIP compression proceeds under `archive_lock`.
    fn stage_active_for_rotation(
        &self,
        active_path: &Path,
    ) -> Result<Option<(PathBuf, String, u64, u64)>, String> {
        let now_secs = Self::current_epoch_secs();
        let stamp = format_utc_filename_stamp(now_secs);
        let pid = std::process::id();
        let seq = self.rotate_seq.fetch_add(1, Ordering::Relaxed) + 1;

        let staging_name = format!(".staging-{stamp}-p{pid}-{seq}.jsonl");
        let staging_path = self.log_dir.join(&staging_name);
        match fs::rename(active_path, &staging_path) {
            Ok(()) => Ok(Some((staging_path, stamp, now_secs, seq))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!(
                "Failed to stage active debug log for rotation: {e}"
            )),
        }
    }

    fn compress_staged_log(
        &self,
        staging_path: &Path,
        stamp: &str,
        now_secs: u64,
        seq: u64,
    ) -> Result<(), String> {
        let _archive_guard = self
            .archive_lock
            .lock()
            .map_err(|_| "archive_lock poisoned".to_string())?;
        let pid = std::process::id();
        let raw_bytes = match fs::read(staging_path) {
            Ok(b) => b,
            Err(e) => {
                let _ = fs::remove_file(staging_path);
                return Err(format!("Failed to read staged debug log: {e}"));
            }
        };
        if raw_bytes.is_empty() {
            let _ = fs::remove_file(staging_path);
            return Ok(());
        }

        let inner_name = format!("{ARCHIVE_PREFIX}{stamp}-p{pid}-{seq}.jsonl");
        let zip_name = format!("{ARCHIVE_PREFIX}{stamp}-p{pid}-{seq}.zip");
        let zip_path = self.log_dir.join(&zip_name);
        let tmp_path = self.log_dir.join(format!(".{zip_name}.tmp"));

        let zip_bytes = match write_single_entry_zip(&inner_name, &raw_bytes, now_secs) {
            Ok(bytes) => bytes,
            Err(e) => {
                let _ = fs::remove_file(staging_path);
                return Err(e);
            }
        };
        if let Err(e) = fs::write(&tmp_path, &zip_bytes) {
            let _ = fs::remove_file(staging_path);
            return Err(format!(
                "Failed to write temp zip archive {tmp_path:?}: {e}"
            ));
        }
        if let Err(e) = fs::rename(&tmp_path, &zip_path) {
            if let Err(rm_err) = fs::remove_file(&tmp_path) {
                eprintln!("[proxy-guard] Warning: Failed to clean temp zip {tmp_path:?}: {rm_err}");
            }
            let _ = fs::remove_file(staging_path);
            return Err(format!("Failed to finalize zip archive {zip_path:?}: {e}"));
        }

        if let Err(e) = fs::remove_file(staging_path) {
            eprintln!("[proxy-guard] Warning: Failed to remove staged log {staging_path:?}: {e}");
        }

        let _pruned = self.prune_expired_locked();
        Ok(())
    }

    fn prune_expired_locked(&self) -> usize {
        let now = SystemTime::now();
        let cutoff = now
            .checked_sub(Duration::from_secs(self.retention_secs))
            .unwrap_or(UNIX_EPOCH);
        let temp_cutoff = now
            .checked_sub(Duration::from_secs(STALE_TEMP_TTL_SECS))
            .unwrap_or(UNIX_EPOCH);
        let mut removed = 0usize;
        let mut retained_archives: Vec<(SystemTime, PathBuf)> = Vec::new();

        let Ok(entries) = fs::read_dir(&self.log_dir) else {
            return 0;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };

            let is_stale_tmp = (name.starts_with('.') && name.ends_with(".tmp"))
                || (name.starts_with(".staging-") && name.ends_with(".jsonl"));
            if is_stale_tmp {
                if modified < temp_cutoff && fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
                continue;
            }

            let is_managed_archive = name.starts_with(ARCHIVE_PREFIX)
                && (name.ends_with(".zip") || name.ends_with(".jsonl"));
            if !is_managed_archive {
                continue;
            }
            if modified < cutoff {
                if let Err(e) = fs::remove_file(&path) {
                    eprintln!(
                        "[proxy-guard] Warning: Failed to prune expired debug log {path:?}: {e}"
                    );
                } else {
                    removed += 1;
                }
            } else {
                retained_archives.push((modified, path));
            }
        }

        if retained_archives.len() > self.max_archives {
            retained_archives.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let excess = retained_archives.len() - self.max_archives;
            for (_, path) in retained_archives.into_iter().take(excess) {
                if let Err(e) = fs::remove_file(&path) {
                    eprintln!(
                        "[proxy-guard] Warning: Failed to evict excess debug log {path:?}: {e}"
                    );
                } else {
                    removed += 1;
                }
            }
        }

        self.last_prune_epoch_secs
            .store(Self::current_epoch_secs(), Ordering::Relaxed);
        removed
    }
}

impl DebugLogArchivePort for DebugLogFileCache {
    fn append_entry(&self, entry: &RequestLogEntry) {
        let Ok(mut line) = serde_json::to_string(entry) else {
            return;
        };
        line.push('\n');

        let staged = {
            let Ok(mut guard) = self.writer.lock() else {
                return;
            };
            let active_path = self.active_log_path();
            if guard.is_none() || !active_path.exists() {
                if let Err(e) = fs::create_dir_all(&self.log_dir) {
                    eprintln!("[proxy-guard] Warning: Failed to ensure debug log dir: {e}");
                    return;
                }
                let file = match OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&active_path)
                {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!(
                            "[proxy-guard] Warning: Failed to open debug log {active_path:?}: {e}"
                        );
                        return;
                    }
                };
                let initial_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                *guard = Some(ActiveLogWriter {
                    file,
                    current_len: initial_len,
                });
            }

            let Some(active) = guard.as_mut() else {
                return;
            };
            if let Err(e) = active.file.write_all(line.as_bytes()) {
                eprintln!("[proxy-guard] Warning: Failed to write debug log entry: {e}");
                *guard = None;
                return;
            }
            active.current_len = active.current_len.saturating_add(line.len() as u64);
            if active.current_len >= self.max_file_bytes {
                let _ = active.file.flush();
                *guard = None;
                match self.stage_active_for_rotation(&active_path) {
                    Ok(info) => info,
                    Err(e) => {
                        eprintln!("[proxy-guard] Warning: Debug log stage rotation failed: {e}");
                        None
                    }
                }
            } else {
                None
            }
        };

        if let Some((staging_path, stamp, now_secs, seq)) = staged {
            if let Err(e) = self.compress_staged_log(&staging_path, &stamp, now_secs, seq) {
                eprintln!("[proxy-guard] Warning: Debug log zip compression failed: {e}");
            }
        } else {
            let now = Self::current_epoch_secs();
            let last_prune = self.last_prune_epoch_secs.load(Ordering::Relaxed);
            if now.saturating_sub(last_prune) >= PRUNE_CHECK_INTERVAL_SECS {
                let _ = self.prune_expired();
            }
        }
    }

    fn list_files(&self) -> Vec<DebugLogFileInfo> {
        if let Ok(mut guard) = self.writer.lock() {
            if let Some(active) = guard.as_mut() {
                let _ = active.file.flush();
            }
        }
        let _archive_guard = self.archive_lock.lock().ok();
        let Ok(entries) = fs::read_dir(&self.log_dir) else {
            return Vec::new();
        };
        let mut files = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name != ACTIVE_DEBUG_LOG_FILE && !name.starts_with(ARCHIVE_PREFIX) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let modified_epoch_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            files.push(DebugLogFileInfo {
                name: name.to_string(),
                path: path.to_string_lossy().into_owned(),
                size_bytes: meta.len(),
                compressed: name.ends_with(".zip"),
                modified_epoch_secs,
            });
        }
        files.sort_by(|a, b| {
            b.modified_epoch_secs
                .cmp(&a.modified_epoch_secs)
                .then_with(|| a.name.cmp(&b.name))
        });
        files
    }

    fn prune_expired(&self) -> usize {
        let Ok(_guard) = self.archive_lock.lock() else {
            return 0;
        };
        self.prune_expired_locked()
    }

    fn clear_all(&self) {
        if let Ok(mut guard) = self.writer.lock() {
            *guard = None;
        }
        let _archive_guard = self.archive_lock.lock().ok();
        let Ok(entries) = fs::read_dir(&self.log_dir) else {
            return;
        };
        for entry_res in entries.flatten() {
            let path = entry_res.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name == ACTIVE_DEBUG_LOG_FILE
                || name.starts_with(ARCHIVE_PREFIX)
                || name.starts_with(".staging-")
            {
                let _ = fs::remove_file(&path);
            }
        }
    }

    fn config_summary(&self) -> DebugLogConfigSummary {
        DebugLogConfigSummary {
            enabled: true,
            directory: self.log_dir.to_string_lossy().into_owned(),
            max_file_bytes: self.max_file_bytes,
            retention_secs: self.retention_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::DeflateDecoder;
    use std::io::Read;

    fn sample_entry(idx: usize) -> RequestLogEntry {
        RequestLogEntry {
            id: format!("report_gw:9521:sess_{idx}"),
            timestamp: "14:25:00 UTC".to_string(),
            method: "REPORT".to_string(),
            url: "proxy://gw:9521".to_string(),
            host: "gw:9521".to_string(),
            action: "Report OK".to_string(),
            category: "ProxyHealth".to_string(),
            reason: format!("Client health report · saved 10.00 MB, entry {idx}"),
            bytes_saved: 10_485_760,
            client_ip: Some("127.0.0.1".to_string()),
            upstream_proxy: Some("gw:9521".to_string()),
        }
    }

    #[test]
    fn test_debug_log_cache_rotates_and_zips_valid_archive() {
        let dir = std::env::temp_dir().join("pg_test_debug_log_zip_rotate");
        let _ = fs::remove_dir_all(&dir);
        let cache = DebugLogFileCache::new(dir.clone(), 1024, DEFAULT_DEBUG_LOG_RETENTION_SECS);

        for idx in 0..12 {
            cache.append_entry(&sample_entry(idx));
        }

        let files = cache.list_files();
        let zips: Vec<_> = files.iter().filter(|f| f.compressed).collect();
        assert!(
            !zips.is_empty(),
            "Expected at least one rotated .zip archive"
        );
        assert!(
            zips[0].name.contains("-p"),
            "Archive name must include PID scope"
        );

        let raw_zip = fs::read(&zips[0].path).expect("read zip");
        assert!(
            raw_zip.starts_with(b"PK\x03\x04"),
            "Must start with PKZIP local header"
        );
        // MS-DOS mod date (bytes 12..14) must be a real year >= 2020, not 1980 (0x0021)
        let dos_date = u16::from_le_bytes([raw_zip[12], raw_zip[13]]);
        assert!(
            dos_date > 0x0021,
            "Expected real UTC MS-DOS date, got {dos_date:#x}"
        );

        let name_len = u16::from_le_bytes([raw_zip[26], raw_zip[27]]) as usize;
        let comp_len =
            u32::from_le_bytes([raw_zip[18], raw_zip[19], raw_zip[20], raw_zip[21]]) as usize;
        let comp_start = 30 + name_len;
        let comp_slice = &raw_zip[comp_start..comp_start + comp_len];
        let mut decoder = DeflateDecoder::new(comp_slice);
        let mut inflated = String::new();
        decoder
            .read_to_string(&mut inflated)
            .expect("inflate deflate payload");
        assert!(inflated.contains("Client health report"));
        assert!(inflated.lines().count() >= 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_debug_log_cache_prunes_archives_older_than_retention_and_caps_max_archives() {
        let dir = std::env::temp_dir().join("pg_test_debug_log_prune_cap");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let cache = DebugLogFileCache::with_max_archives(
            dir.clone(),
            1024,
            DEFAULT_DEBUG_LOG_RETENTION_SECS,
            2,
        );
        for idx in 0..30 {
            cache.append_entry(&sample_entry(idx));
        }
        let zips: Vec<_> = cache
            .list_files()
            .into_iter()
            .filter(|f| f.compressed)
            .collect();
        assert!(
            zips.len() <= 2,
            "Max archives cap (2) must evict excess zips during log storms, got {}",
            zips.len()
        );
        assert_eq!(cache.config_summary().retention_secs, 2 * 24 * 60 * 60);

        let _ = fs::remove_dir_all(&dir);
    }
}
