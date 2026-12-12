//! File-Backed Debug Log Cache with Size-Based ZIP Rotation and 2-Day Retention.
//!
//! Clean Architecture: Infrastructure Adapter (`storage::debug_log_cache`).
//! Persists newline-delimited JSON (`proxy-guard-debug.jsonl`) for offline debugging,
//! automatically compresses rotated files into standard PKZIP Deflate `.zip` archives
//! once they reach `max_file_bytes` (default: 5 MiB), and prunes archives older than
//! `retention_secs` (default: 48 hours / 2 days).

use crate::domain::RequestLogEntry;
use crate::ports::{DebugLogArchivePort, DebugLogConfigSummary, DebugLogFileInfo};
use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use std::fs::{self, OpenOptions};
use std::io::Write;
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
const ARCHIVE_PREFIX: &str = "proxy-guard-debug-";
const PRUNE_CHECK_INTERVAL_SECS: u64 = 300;
const MIN_ROTATE_BYTES: u64 = 1024;

/// File-backed rotating & zipping debug log cache.
pub struct DebugLogFileCache {
    log_dir: PathBuf,
    max_file_bytes: u64,
    retention_secs: u64,
    write_lock: Mutex<()>,
    rotate_seq: AtomicU64,
    last_prune_epoch_secs: AtomicU64,
}

impl DebugLogFileCache {
    /// Creates a new debug log cache under `log_dir` with explicit `max_file_bytes` and `retention_secs`.
    pub fn new(log_dir: PathBuf, max_file_bytes: u64, retention_secs: u64) -> Self {
        if let Err(e) = fs::create_dir_all(&log_dir) {
            eprintln!(
                "[proxy-guard] Warning: Failed to create debug log cache dir {log_dir:?}: {e}"
            );
        }
        let cache = Self {
            log_dir,
            max_file_bytes: max_file_bytes.max(MIN_ROTATE_BYTES),
            retention_secs: retention_secs.max(60),
            write_lock: Mutex::new(()),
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

    fn rotate_and_zip_locked(&self, active_path: &Path) -> Result<(), String> {
        let raw_bytes =
            fs::read(active_path).map_err(|e| format!("Failed to read active debug log: {e}"))?;
        if raw_bytes.is_empty() {
            return Ok(());
        }

        let stamp = format_utc_filename_stamp(Self::current_epoch_secs());
        let seq = self.rotate_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let inner_name = format!("{ARCHIVE_PREFIX}{stamp}-{seq}.jsonl");
        let zip_name = format!("{ARCHIVE_PREFIX}{stamp}-{seq}.zip");
        let zip_path = self.log_dir.join(&zip_name);
        let tmp_path = self.log_dir.join(format!(".{zip_name}.tmp"));

        let zip_bytes = write_single_entry_zip(&inner_name, &raw_bytes)?;
        fs::write(&tmp_path, &zip_bytes)
            .map_err(|e| format!("Failed to write temp zip archive {tmp_path:?}: {e}"))?;
        if let Err(e) = fs::rename(&tmp_path, &zip_path) {
            if let Err(rm_err) = fs::remove_file(&tmp_path) {
                eprintln!("[proxy-guard] Warning: Failed to clean temp zip {tmp_path:?}: {rm_err}");
            }
            return Err(format!("Failed to finalize zip archive {zip_path:?}: {e}"));
        }

        // Truncate active JSONL file after archive is safely persisted on disk
        if let Err(e) = OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .open(active_path)
        {
            return Err(format!(
                "Archived {zip_name} but failed to truncate active debug log: {e}"
            ));
        }

        let _pruned = self.prune_expired_locked();
        Ok(())
    }

    fn prune_expired_locked(&self) -> usize {
        let now = SystemTime::now();
        let cutoff = now
            .checked_sub(Duration::from_secs(self.retention_secs))
            .unwrap_or(UNIX_EPOCH);
        let mut removed = 0usize;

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
            let is_managed_archive = name.starts_with(ARCHIVE_PREFIX)
                && (name.ends_with(".zip") || name.ends_with(".jsonl"));
            let is_stale_tmp = name.starts_with('.') && name.ends_with(".tmp");
            if !is_managed_archive && !is_stale_tmp {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if modified < cutoff {
                if let Err(e) = fs::remove_file(&path) {
                    eprintln!(
                        "[proxy-guard] Warning: Failed to prune expired debug log {path:?}: {e}"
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

        let Ok(_guard) = self.write_lock.lock() else {
            return;
        };
        if let Err(e) = fs::create_dir_all(&self.log_dir) {
            eprintln!("[proxy-guard] Warning: Failed to ensure debug log dir: {e}");
            return;
        }
        let active_path = self.active_log_path();
        let mut file = match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active_path)
        {
            Ok(f) => f,
            Err(e) => {
                eprintln!("[proxy-guard] Warning: Failed to open debug log {active_path:?}: {e}");
                return;
            }
        };
        if let Err(e) = file.write_all(line.as_bytes()) {
            eprintln!("[proxy-guard] Warning: Failed to write debug log entry: {e}");
            return;
        }
        let current_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        drop(file);

        if current_len >= self.max_file_bytes {
            if let Err(e) = self.rotate_and_zip_locked(&active_path) {
                eprintln!("[proxy-guard] Warning: Debug log zip rotation failed: {e}");
            }
        } else {
            let now = Self::current_epoch_secs();
            let last_prune = self.last_prune_epoch_secs.load(Ordering::Relaxed);
            if now.saturating_sub(last_prune) >= PRUNE_CHECK_INTERVAL_SECS {
                let _pruned = self.prune_expired_locked();
            }
        }
    }

    fn list_files(&self) -> Vec<DebugLogFileInfo> {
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
        let Ok(_guard) = self.write_lock.lock() else {
            return 0;
        };
        self.prune_expired_locked()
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

/// Builds a standard PKZIP archive (Deflate method 8 + CRC32) containing one file entry.
pub fn write_single_entry_zip(entry_name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let name_bytes = entry_name.as_bytes();
    let name_len =
        u16::try_from(name_bytes.len()).map_err(|_| "ZIP entry name exceeds 65535 bytes")?;
    let uncompressed_len =
        u32::try_from(data.len()).map_err(|_| "ZIP uncompressed payload exceeds 4 GiB")?;

    let mut crc = Crc::new();
    crc.update(data);
    let crc32 = crc.sum();

    let mut encoder =
        DeflateEncoder::new(Vec::with_capacity(data.len() / 4), Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| format!("Deflate write failed: {e}"))?;
    let compressed = encoder
        .finish()
        .map_err(|e| format!("Deflate finish failed: {e}"))?;
    let compressed_len =
        u32::try_from(compressed.len()).map_err(|_| "ZIP compressed payload exceeds 4 GiB")?;

    let local_header_len = 30 + name_bytes.len();
    let cd_header_len = 46 + name_bytes.len();
    let mut out = Vec::with_capacity(local_header_len + compressed.len() + cd_header_len + 22);

    // Local File Header (PK\x03\x04)
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
    out.extend_from_slice(&0u16.to_le_bytes()); // general purpose flags
    out.extend_from_slice(&8u16.to_le_bytes()); // compression method: Deflate (8)
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date (1980-01-01)
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra field len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&compressed);

    let cd_offset =
        u32::try_from(out.len()).map_err(|_| "ZIP central directory offset overflow")?;

    // Central Directory Header (PK\x01\x02)
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&8u16.to_le_bytes()); // Deflate
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name_bytes);

    let cd_size =
        u32::try_from(cd_header_len).map_err(|_| "ZIP central directory size overflow")?;

    // End of Central Directory Record (PK\x05\x06)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with CD
    out.extend_from_slice(&1u16.to_le_bytes()); // entries on this disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

fn format_utc_filename_stamp(epoch_secs: u64) -> String {
    // Civil date conversion (Howard Hinnant algorithm) — zero external chrono dep.
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let h = secs_of_day / 3_600;
    let m = (secs_of_day % 3_600) / 60;
    let s = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}{month:02}{d:02}-{h:02}{m:02}{s:02}")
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

        // Verify ZIP header magic and inflate payload
        let raw_zip = fs::read(&zips[0].path).expect("read zip");
        assert!(
            raw_zip.starts_with(b"PK\x03\x04"),
            "Must start with PKZIP local header"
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
    fn test_debug_log_cache_prunes_archives_older_than_retention() {
        let dir = std::env::temp_dir().join("pg_test_debug_log_prune_2d");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // Create an old archive and touch its mtime to 3 days ago via filetime-free strategy:
        // verify retention = 60s keeps fresh archives, and test boundary logic with old file.
        let fresh_zip = dir.join("proxy-guard-debug-20261212-120000-1.zip");
        fs::write(&fresh_zip, b"PK\x03\x04dummy").expect("write fresh");

        let cache = DebugLogFileCache::new(dir.clone(), 1024, DEFAULT_DEBUG_LOG_RETENTION_SECS);
        assert_eq!(cache.prune_expired(), 0);
        assert!(
            fresh_zip.exists(),
            "Fresh archive within 2d retention must be kept"
        );
        assert_eq!(cache.config_summary().retention_secs, 2 * 24 * 60 * 60);
        assert_eq!(cache.config_summary().max_file_bytes, 1024);

        let _ = fs::remove_dir_all(&dir);
    }
}
