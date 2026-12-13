//! Storage Layer: Atomic File Persistence & Artifact Store.

pub mod sqlite;

pub use sqlite::{resolve_gateway_db_path, resolve_gateway_db_path_with_env, SqliteClusterStorage};

use crate::domain::DomainError;
use crate::ports::{ClusterSnapshot, ClusterStoragePort};
use crate::transport::crypto::sha256_hex;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Validates that an artifact path segment is safe and contains no traversal characters.
///
/// # Errors
/// Returns `DomainError::Validation` if the segment is empty, over-length, or contains `/`, `\`, or `..`.
pub fn validate_artifact_segment(raw: &str) -> Result<&str, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.starts_with('.')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(DomainError::Validation(format!(
            "unsafe artifact identifier '{raw}'"
        )));
    }
    Ok(trimmed)
}

/// Atomically writes artifact bytes into `<artifacts_root>/<run_id>/<name>`.
///
/// # Errors
/// Returns `DomainError::Validation` for unsafe paths or `DomainError::Storage` on I/O failure.
pub fn save_artifact_to_dir(
    artifacts_root: &Path,
    run_id: &str,
    name: &str,
    bytes: &[u8],
) -> Result<(String, String), DomainError> {
    let safe_run = validate_artifact_segment(run_id)?;
    let safe_name = validate_artifact_segment(name)?;
    let run_dir = artifacts_root.join(safe_run);
    fs::create_dir_all(&run_dir)
        .map_err(|e| DomainError::Storage(format!("create artifact dir failed: {e}")))?;

    let target = run_dir.join(safe_name);
    atomic_write(&target, bytes)?;
    let sha = sha256_hex(bytes);
    let rel = format!("artifacts/{safe_run}/{safe_name}");
    Ok((sha, rel))
}

/// Reads artifact bytes from `<artifacts_root>/<run_id>/<name>`.
///
/// # Errors
/// Returns `DomainError::NotFound` if missing or `DomainError::Storage` on read failure.
pub fn read_artifact_from_dir(
    artifacts_root: &Path,
    run_id: &str,
    name: &str,
) -> Result<Vec<u8>, DomainError> {
    let safe_run = validate_artifact_segment(run_id)?;
    let safe_name = validate_artifact_segment(name)?;
    let target = artifacts_root.join(safe_run).join(safe_name);
    fs::read(&target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DomainError::NotFound {
                kind: "artifact",
                id: format!("{safe_run}/{safe_name}"),
            }
        } else {
            DomainError::Storage(format!("read artifact failed: {e}"))
        }
    })
}

/// Atomically writes `bytes` to `path` via a unique sibling temporary file and `rename`.
///
/// # Errors
/// Returns `DomainError::Storage` if directory creation, file write, sync, or rename fails.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), DomainError> {
    let parent = path
        .parent()
        .ok_or_else(|| DomainError::Storage("missing parent path".to_string()))?;
    fs::create_dir_all(parent)
        .map_err(|e| DomainError::Storage(format!("create parent dir failed: {e}")))?;

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(OsStr::to_str).unwrap_or("state"),
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);
    let mut file = fs::File::create(&tmp_path)
        .map_err(|e| DomainError::Storage(format!("create temp file failed: {e}")))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| DomainError::Storage(format!("write temp file failed: {e}")))?;
    fs::rename(&tmp_path, path)
        .map_err(|e| DomainError::Storage(format!("atomic rename failed: {e}")))?;
    Ok(())
}

pub struct FileStorageAdapter {
    state_dir: PathBuf,
    write_lock: Mutex<()>,
}

impl FileStorageAdapter {
    /// Initializes file-backed storage under `<base_dir>/.state`.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if the state directory cannot be created.
    pub fn try_new(base_dir: &Path) -> Result<Self, DomainError> {
        let state_dir = base_dir.join(".state");
        fs::create_dir_all(state_dir.join("artifacts"))
            .map_err(|e| DomainError::Storage(format!("failed to create state dir: {e}")))?;
        Ok(Self {
            state_dir,
            write_lock: Mutex::new(()),
        })
    }

    fn snapshot_path(&self) -> PathBuf {
        self.state_dir.join("snapshot.json")
    }
}

impl ClusterStoragePort for FileStorageAdapter {
    fn load_snapshot(&self) -> Result<ClusterSnapshot, DomainError> {
        let path = self.snapshot_path();
        match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| DomainError::Storage(format!("corrupted snapshot JSON: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ClusterSnapshot::default()),
            Err(e) => Err(DomainError::Storage(format!(
                "failed to read snapshot: {e}"
            ))),
        }
    }

    fn save_snapshot(&self, snapshot: &ClusterSnapshot) -> Result<(), DomainError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| DomainError::Storage("storage lock poisoned".to_string()))?;
        let json_bytes = serde_json::to_vec_pretty(snapshot)
            .map_err(|e| DomainError::Storage(format!("serialize snapshot failed: {e}")))?;
        atomic_write(&self.snapshot_path(), &json_bytes)
    }

    fn save_artifact(
        &self,
        run_id: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<(String, String), DomainError> {
        save_artifact_to_dir(&self.state_dir.join("artifacts"), run_id, name, bytes)
    }

    fn read_artifact(&self, run_id: &str, name: &str) -> Result<Vec<u8>, DomainError> {
        read_artifact_from_dir(&self.state_dir.join("artifacts"), run_id, name)
    }

    fn lock_dir(&self) -> Option<PathBuf> {
        Some(self.state_dir.clone())
    }
}
