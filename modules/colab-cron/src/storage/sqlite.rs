//! SQLite Cluster Storage Adapter (`rusqlite` bundled, WAL mode).

use crate::domain::DomainError;
use crate::ports::{ClusterSnapshot, ClusterStoragePort};
use crate::storage::{read_artifact_from_dir, save_artifact_to_dir};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Resolves the gateway SQLite database path if configured or present in standard locations.
#[must_use]
pub fn resolve_gateway_db_path(base_dir: &Path) -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("COLAB_CRON_DB_PATH") {
        let p = PathBuf::from(env_path.trim());
        if !p.as_os_str().is_empty() {
            return Some(p);
        }
    }
    if let Ok(env_path) = std::env::var("GATEWAY_DB_PATH") {
        let p = PathBuf::from(env_path.trim());
        if !p.as_os_str().is_empty() {
            return Some(p);
        }
    }
    let candidates = [
        base_dir.join(".gw_state/gateway.db"),
        base_dir.join("../../.gw_state/gateway.db"),
        base_dir.join(".state/colab-cron.db"),
    ];
    for c in &candidates {
        if c.exists() {
            return Some(c.clone());
        }
    }
    Some(base_dir.join(".state/colab-cron.db"))
}

pub struct SqliteClusterStorage {
    conn: Mutex<Connection>,
    artifacts_root: PathBuf,
}

impl SqliteClusterStorage {
    /// Opens or creates the SQLite cluster database and initializes schema tables.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if SQLite cannot open or migrate.
    pub fn open(db_path: &Path, base_dir: &Path) -> Result<Self, DomainError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| DomainError::Storage(format!("create db parent dir failed: {e}")))?;
        }
        let artifacts_root = base_dir.join(".state/artifacts");
        fs::create_dir_all(&artifacts_root)
            .map_err(|e| DomainError::Storage(format!("create artifacts dir failed: {e}")))?;

        let conn = Connection::open(db_path)
            .map_err(|e| DomainError::Storage(format!("open sqlite failed: {e}")))?;
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(|e| DomainError::Storage(format!("sqlite busy_timeout failed: {e}")))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            CREATE TABLE IF NOT EXISTS colab_cron_snapshot (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                payload TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS colab_cron_runs_index (
                run_id TEXT PRIMARY KEY,
                pipeline_id TEXT NOT NULL,
                status TEXT NOT NULL,
                branch TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                finished_at INTEGER
            );
            ",
        )
        .map_err(|e| DomainError::Storage(format!("sqlite schema init failed: {e}")))?;

        Ok(Self {
            conn: Mutex::new(conn),
            artifacts_root,
        })
    }
}

impl ClusterStoragePort for SqliteClusterStorage {
    fn load_snapshot(&self) -> Result<ClusterSnapshot, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let raw_opt: Option<String> = guard
            .query_row(
                "SELECT payload FROM colab_cron_snapshot WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| DomainError::Storage(format!("sqlite read snapshot failed: {e}")))?;

        match raw_opt {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| DomainError::Storage(format!("corrupted sqlite snapshot: {e}"))),
            None => Ok(ClusterSnapshot::default()),
        }
    }

    fn save_snapshot(&self, snapshot: &ClusterSnapshot) -> Result<(), DomainError> {
        let payload = serde_json::to_string(snapshot)
            .map_err(|e| DomainError::Storage(format!("serialize snapshot failed: {e}")))?;
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));

        let mut guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| DomainError::Storage(format!("sqlite tx start failed: {e}")))?;

        tx.execute(
            "INSERT INTO colab_cron_snapshot (id, payload, updated_at)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at",
            params![payload, now_epoch],
        )
        .map_err(|e| DomainError::Storage(format!("sqlite upsert snapshot failed: {e}")))?;

        tx.execute("DELETE FROM colab_cron_runs_index", [])
            .map_err(|e| DomainError::Storage(format!("sqlite clear runs index failed: {e}")))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO colab_cron_runs_index
                     (run_id, pipeline_id, status, branch, created_at, finished_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(|e| DomainError::Storage(format!("sqlite prepare index failed: {e}")))?;
            for run in &snapshot.runs {
                let status_str = serde_json::to_string(&run.status)
                    .unwrap_or_else(|_| "\"unknown\"".to_string())
                    .trim_matches('"')
                    .to_string();
                let created = i64::try_from(run.created_at).unwrap_or(0);
                let finished = run.finished_at.and_then(|v| i64::try_from(v).ok());
                stmt.execute(params![
                    run.id.as_str(),
                    run.pipeline_id.as_str(),
                    status_str,
                    run.branch,
                    created,
                    finished
                ])
                .map_err(|e| DomainError::Storage(format!("sqlite insert index failed: {e}")))?;
            }
        }

        tx.commit()
            .map_err(|e| DomainError::Storage(format!("sqlite commit failed: {e}")))?;
        Ok(())
    }

    fn save_artifact(
        &self,
        run_id: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<(String, String), DomainError> {
        save_artifact_to_dir(&self.artifacts_root, run_id, name, bytes)
    }

    fn read_artifact(&self, run_id: &str, name: &str) -> Result<Vec<u8>, DomainError> {
        read_artifact_from_dir(&self.artifacts_root, run_id, name)
    }
}
