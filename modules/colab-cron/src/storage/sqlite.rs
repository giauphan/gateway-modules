//! `SQLite` Cluster Storage Adapter (`rusqlite` bundled, WAL mode, `gateway.db` `mod_colab_cron__task`).

use crate::domain::{
    ColabTask, DomainError, GpuType, PipelineId, RunId, TaskId, TaskStatus, WorkerId, MODULE_ID,
    PHYSICAL_TABLE_TASK, TABLE_TASK,
};
use crate::ports::{ClusterSnapshot, ClusterStoragePort};
use crate::storage::{read_artifact_from_dir, save_artifact_to_dir};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const TASK_COLS: &str = "id, title, command, pipeline_id, required_gpu, status, run_id, worker_id, result_text, error_message, metadata_json, created_at, updated_at";
const DB_ENV_KEYS: [&str; 4] = [
    "COLAB_CRON_DB_PATH",
    "GW_MODULE_DB_PATH",
    "GATEWAY_DB_PATH",
    "TOOLCASE_GATEWAY_DB",
];

/// Resolves the gateway `SQLite` database path if configured or present in standard locations.
#[must_use]
pub fn resolve_gateway_db_path(base_dir: &Path) -> Option<PathBuf> {
    Some(resolve_gateway_db_path_with_env(base_dir, |k| {
        std::env::var(k).ok()
    }))
}

/// Pure helper resolving the `SQLite` database path without mutating process-wide env vars.
pub fn resolve_gateway_db_path_with_env(
    base_dir: &Path,
    mut get_env: impl FnMut(&str) -> Option<String>,
) -> PathBuf {
    for key in DB_ENV_KEYS {
        if let Some(val) = get_env(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    if let Some(state_dir) = get_env("GW_STATE_DIR") {
        let trimmed = state_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("gateway.db");
        }
    }
    let cfg_file = base_dir.join("config.json");
    if let Ok(raw) = fs::read_to_string(&cfg_file) {
        if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
            if let Some(cfg_db) = parsed
                .get("db_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let p = PathBuf::from(cfg_db);
                return if p.is_absolute() { p } else { base_dir.join(p) };
            }
        }
    }

    let in_temp = base_dir.starts_with(std::env::temp_dir());
    let mut roots = vec![base_dir.to_path_buf()];
    if !in_temp {
        if let Ok(cwd) = std::env::current_dir() {
            roots.push(cwd);
        }
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        {
            roots.push(exe_dir);
        }
    }
    for root in roots {
        for ancestor in root.ancestors().take(5) {
            let direct = ancestor.join("gateway.db");
            if direct.is_file() {
                return direct;
            }
            let gw_state = ancestor.join(".gw_state").join("gateway.db");
            if gw_state.is_file() {
                return gw_state;
            }
            if !in_temp {
                let sibling_gw = ancestor
                    .join("toolcase-gateway-rs")
                    .join(".gw_state")
                    .join("gateway.db");
                if sibling_gw.is_file() {
                    return sibling_gw;
                }
            }
        }
    }

    base_dir.join(".state/colab-cron.db")
}

pub struct SqliteClusterStorage {
    conn: Mutex<Connection>,
    artifacts_root: PathBuf,
}

impl SqliteClusterStorage {
    /// Opens or creates the `SQLite` cluster database, initializes `mod_colab_cron__task`
    /// and registers it in `module_tables`.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if `SQLite` cannot open or migrate.
    pub fn open(db_path: &Path, base_dir: &Path) -> Result<Self, DomainError> {
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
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
        init_sqlite_schema(&conn)?;
        migrate_legacy_state_if_empty(&conn, db_path, base_dir);

        Ok(Self {
            conn: Mutex::new(conn),
            artifacts_root,
        })
    }
}

fn init_sqlite_schema(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS module_tables (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             module_id TEXT NOT NULL,
             table_name TEXT NOT NULL,
             physical_table TEXT NOT NULL UNIQUE,
             columns_json TEXT NOT NULL,
             created_at TEXT NOT NULL DEFAULT (datetime('now')),
             UNIQUE(module_id, table_name)
         );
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
         CREATE TABLE IF NOT EXISTS \"{PHYSICAL_TABLE_TASK}\" (
             id TEXT PRIMARY KEY NOT NULL,
             title TEXT NOT NULL,
             command TEXT NOT NULL,
             pipeline_id TEXT,
             required_gpu TEXT,
             status TEXT NOT NULL,
             run_id TEXT,
             worker_id TEXT,
             result_text TEXT,
             error_message TEXT,
             metadata_json TEXT NOT NULL DEFAULT '{{}}',
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_colab_cron_task_status ON \"{PHYSICAL_TABLE_TASK}\"(status);
         CREATE INDEX IF NOT EXISTS idx_colab_cron_task_run ON \"{PHYSICAL_TABLE_TASK}\"(run_id);"
    ))
    .map_err(|e| DomainError::Storage(format!("sqlite schema init failed: {e}")))?;

    let columns_json = json!([
        {"name": "id", "type": "TEXT", "primary_key": true, "not_null": true},
        {"name": "title", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "command", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "pipeline_id", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "required_gpu", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "status", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "run_id", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "worker_id", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "result_text", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "error_message", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "metadata_json", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "created_at", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "updated_at", "type": "TEXT", "primary_key": false, "not_null": true}
    ])
    .to_string();

    conn.execute(
        "INSERT INTO module_tables (module_id, table_name, physical_table, columns_json)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(module_id, table_name) DO UPDATE SET
             physical_table = excluded.physical_table,
             columns_json = excluded.columns_json",
        params![MODULE_ID, TABLE_TASK, PHYSICAL_TABLE_TASK, columns_json],
    )
    .map_err(|e| DomainError::Storage(format!("register module_tables failed: {e}")))?;

    Ok(())
}

fn migrate_legacy_state_if_empty(conn: &Connection, db_path: &Path, base_dir: &Path) {
    let has_snap: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM colab_cron_snapshot WHERE id = 1)",
            [],
            |r| r.get(0),
        )
        .unwrap_or(1);
    if has_snap != 0 {
        return;
    }

    let legacy_db = base_dir.join(".state/colab-cron.db");
    if db_path != legacy_db && legacy_db.is_file() {
        if let Ok(old_conn) = Connection::open(&legacy_db) {
            if let Ok(Some((payload, updated_at))) = old_conn
                .query_row(
                    "SELECT payload, updated_at FROM colab_cron_snapshot WHERE id = 1",
                    [],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()
            {
                if let Err(e) = conn.execute(
                    "INSERT OR IGNORE INTO colab_cron_snapshot (id, payload, updated_at) VALUES (1, ?1, ?2)",
                    params![payload, updated_at],
                ) {
                    eprintln!("[colab-cron] WARN: legacy sqlite snapshot migration skipped: {e}");
                }
                return;
            }
        }
    }

    let legacy_json = base_dir.join(".state/snapshot.json");
    if let Ok(raw) = fs::read_to_string(&legacy_json) {
        if serde_json::from_str::<ClusterSnapshot>(&raw).is_ok() {
            let now_epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
            if let Err(e) = conn.execute(
                "INSERT OR IGNORE INTO colab_cron_snapshot (id, payload, updated_at) VALUES (1, ?1, ?2)",
                params![raw, now_epoch],
            ) {
                eprintln!("[colab-cron] WARN: legacy JSON snapshot migration skipped: {e}");
            }
        }
    }
}

fn format_gpu_opt(gpu: Option<&GpuType>) -> Option<String> {
    gpu.and_then(|g| {
        serde_json::to_value(g)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
    })
}

fn row_to_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<ColabTask>> {
    let task_id_col: String = row.get(0)?;
    let Ok(id) = TaskId::parse(&task_id_col) else {
        return Ok(None);
    };
    let title: String = row.get(1)?;
    let command: String = row.get(2)?;
    let pipeline_col: Option<String> = row.get(3)?;
    let pipeline_id = pipeline_col
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| PipelineId::parse(s).ok());
    let gpu_col: Option<String> = row.get(4)?;
    let required_gpu = gpu_col
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(GpuType::parse_lossy);
    let status_col: String = row.get(5)?;
    let status = TaskStatus::parse(&status_col).unwrap_or(TaskStatus::Pending);
    let run_col: Option<String> = row.get(6)?;
    let run_id = run_col
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| RunId::parse(s).ok());
    let worker_col: Option<String> = row.get(7)?;
    let worker_id = worker_col
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| WorkerId::parse(s).ok());
    Ok(Some(ColabTask {
        id,
        title,
        command,
        pipeline_id,
        required_gpu,
        status,
        run_id,
        worker_id,
        result_text: row.get(8)?,
        error_message: row.get(9)?,
        metadata_json: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    }))
}

fn load_tasks_table(conn: &Connection) -> Result<Vec<ColabTask>, DomainError> {
    let sql = format!("SELECT {TASK_COLS} FROM \"{PHYSICAL_TABLE_TASK}\" ORDER BY rowid DESC");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| DomainError::Storage(format!("sqlite prepare tasks query failed: {e}")))?;
    let rows = stmt
        .query_map([], row_to_task)
        .map_err(|e| DomainError::Storage(format!("sqlite query tasks failed: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        if let Some(task) =
            row.map_err(|e| DomainError::Storage(format!("sqlite task row decode failed: {e}")))?
        {
            out.push(task);
        }
    }
    Ok(out)
}

fn sync_tasks_table(tx: &Transaction<'_>, tasks: &[ColabTask]) -> Result<(), DomainError> {
    tx.execute(&format!("DELETE FROM \"{PHYSICAL_TABLE_TASK}\""), [])
        .map_err(|e| DomainError::Storage(format!("sqlite clear tasks table failed: {e}")))?;
    let sql = format!(
        "INSERT INTO \"{PHYSICAL_TABLE_TASK}\" ({TASK_COLS})
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
    );
    let mut stmt = tx
        .prepare(&sql)
        .map_err(|e| DomainError::Storage(format!("sqlite prepare task insert failed: {e}")))?;
    // Insert oldest-first so `ORDER BY rowid DESC` matches `tasks` (stored newest-first).
    for task in tasks.iter().rev() {
        let gpu_str = format_gpu_opt(task.required_gpu.as_ref());
        stmt.execute(params![
            task.id.as_str(),
            task.title,
            task.command,
            task.pipeline_id.as_ref().map(PipelineId::as_str),
            gpu_str,
            task.status.as_str(),
            task.run_id.as_ref().map(RunId::as_str),
            task.worker_id.as_ref().map(WorkerId::as_str),
            task.result_text,
            task.error_message,
            task.metadata_json,
            task.created_at,
            task.updated_at,
        ])
        .map_err(|e| DomainError::Storage(format!("sqlite insert task failed: {e}")))?;
    }
    Ok(())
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

        let mut snapshot = match raw_opt {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| DomainError::Storage(format!("corrupted sqlite snapshot: {e}"))),
            None => Ok(ClusterSnapshot::default()),
        }?;

        let table_tasks = load_tasks_table(&guard)?;
        if !table_tasks.is_empty() {
            let mut seen: HashSet<String> = table_tasks
                .iter()
                .map(|t| t.id.as_str().to_string())
                .collect();
            let mut merged = table_tasks;
            for snap_task in snapshot.tasks {
                if seen.insert(snap_task.id.as_str().to_string()) {
                    merged.push(snap_task);
                }
            }
            snapshot.tasks = merged;
        }
        Ok(snapshot)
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

        sync_tasks_table(&tx, &snapshot.tasks)?;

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

    fn lock_dir(&self) -> Option<PathBuf> {
        Some(self.artifacts_root.clone())
    }
}
