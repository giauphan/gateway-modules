//! Infrastructure Persistence Layer: SQLite (`gateway.db` `mod_gemini_web_module__task`).

use crate::domain::{
    extract_candidate_id_from_metadata, extract_sapisid_from_cookie, normalize_opt_str,
    now_iso_or_epoch, ConversationContext, CreateTaskInput, DomainError, GeminiConfig, GeminiTask,
    TaskId, TaskStatus, UpdateTaskInput, MODULE_ID, PHYSICAL_TABLE_TASK, TABLE_TASK,
};
use crate::ports::TaskRepository;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const TBL_SETTINGS: &str = "mod_gemini_web_module__settings";
const TASK_SELECT_COLS: &str = "id, title, prompt, model, status, conversation_id, response_id, result_text, error_message, authuser, metadata_json, created_at, updated_at";
const DB_ENV_KEYS: [&str; 4] = [
    "GEMINI_WEB_DB_PATH",
    "GW_MODULE_DB_PATH",
    "GATEWAY_DB_PATH",
    "TOOLCASE_GATEWAY_DB",
];

/// SQLite-backed repository persisting tasks into `mod_gemini_web_module__task`
/// and registering the schema in `module_tables`.
pub struct SqliteTaskRepository {
    conn: Mutex<Connection>,
    db_path: PathBuf,
}

impl SqliteTaskRepository {
    /// Opens (or creates) the SQLite database resolved from env/config/gateway/`base_dir`,
    /// migrating legacy `.state/gemini-web.db` tasks and initial `config.json` when applicable.
    pub fn new(base_dir: &Path) -> Result<Self, DomainError> {
        let db_path = resolve_db_path(base_dir);
        let repo = Self::open_path(&db_path)?;
        repo.migrate_legacy_sqlite_if_empty(base_dir);
        repo.seed_config_from_file_if_unset(base_dir);
        Ok(repo)
    }

    /// Opens a repository at an explicit SQLite path.
    pub fn open_path(db_path: &Path) -> Result<Self, DomainError> {
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                DomainError::Storage(format!(
                    "Failed to create database directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
        let conn = Connection::open(db_path).map_err(|e| {
            DomainError::Storage(format!(
                "Failed to open SQLite database '{}': {e}",
                db_path.display()
            ))
        })?;
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(|e| DomainError::Storage(format!("Failed to set SQLite busy_timeout: {e}")))?;
        init_schema(&conn)?;
        enforce_private_db_permissions(db_path)?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: db_path.to_path_buf(),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, DomainError> {
        self.conn
            .lock()
            .map_err(|_| DomainError::Storage("SQLite mutex poisoned".to_string()))
    }

    fn migrate_legacy_sqlite_if_empty(&self, base_dir: &Path) {
        let legacy_path = base_dir.join(".state").join("gemini-web.db");
        if self.db_path == legacy_path || !legacy_path.is_file() {
            return;
        }
        let Ok(mut conn) = self.lock_conn() else {
            return;
        };
        let task_count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM \"{PHYSICAL_TABLE_TASK}\""),
                [],
                |r| r.get(0),
            )
            .unwrap_or(1);
        let settings_count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM \"{TBL_SETTINGS}\""),
                [],
                |r| r.get(0),
            )
            .unwrap_or(1);
        if task_count > 0 && settings_count > 0 {
            return;
        }
        let Ok(legacy_conn) = Connection::open(&legacy_path) else {
            return;
        };
        let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
            return;
        };
        if task_count == 0 {
            let select_sql = format!(
                "SELECT {TASK_SELECT_COLS} FROM \"{PHYSICAL_TABLE_TASK}\" ORDER BY rowid ASC"
            );
            if let Ok(mut stmt) = legacy_conn.prepare(&select_sql) {
                if let Ok(tasks) = collect_mapped_tasks(&mut stmt, []) {
                    let insert_sql = format!(
                        "INSERT OR IGNORE INTO \"{PHYSICAL_TABLE_TASK}\" ({TASK_SELECT_COLS})
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
                    );
                    for t in tasks {
                        if let Err(e) = tx.execute(
                            &insert_sql,
                            params![
                                t.id,
                                t.title,
                                t.prompt,
                                t.model,
                                t.status.as_str(),
                                t.conversation_id,
                                t.response_id,
                                t.result_text,
                                t.error_message,
                                t.authuser,
                                t.metadata_json,
                                t.created_at,
                                t.updated_at,
                            ],
                        ) {
                            eprintln!("[gemini-web] WARN: legacy task migration row skipped: {e}");
                        }
                    }
                }
            }
        }
        if settings_count == 0 {
            if let Ok(Some((val_json, updated_at))) = legacy_conn
                .query_row(
                    &format!(
                        "SELECT value_json, updated_at FROM \"{TBL_SETTINGS}\" WHERE key = 'config'"
                    ),
                    [],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()
            {
                if let Err(e) = tx.execute(
                    &format!(
                        "INSERT OR IGNORE INTO \"{TBL_SETTINGS}\" (key, value_json, updated_at)
                         VALUES ('config', ?1, ?2)"
                    ),
                    params![val_json, updated_at],
                ) {
                    eprintln!("[gemini-web] WARN: legacy settings migration skipped: {e}");
                }
            }
        }
        if let Err(e) = tx.commit() {
            eprintln!("[gemini-web] WARN: legacy migration commit failed: {e}");
        }
    }

    fn seed_config_from_file_if_unset(&self, base_dir: &Path) {
        let cfg_file = base_dir.join("config.json");
        let Ok(raw) = std::fs::read_to_string(&cfg_file) else {
            return;
        };
        let Ok(mut file_cfg) = serde_json::from_str::<GeminiConfig>(&raw) else {
            return;
        };
        let has_stored = self
            .lock_conn()
            .ok()
            .and_then(|conn| {
                conn.query_row(
                    &format!(
                        "SELECT EXISTS(SELECT 1 FROM \"{TBL_SETTINGS}\" WHERE key = 'config')"
                    ),
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .ok()
            })
            .unwrap_or(0)
            != 0;
        if has_stored {
            return;
        }
        if file_cfg.sapisid.trim().is_empty() && !file_cfg.cookie.trim().is_empty() {
            file_cfg.sapisid = extract_sapisid_from_cookie(&file_cfg.cookie).unwrap_or_default();
        }
        if let Err(e) = self.save_config(&file_cfg) {
            eprintln!("[gemini-web] WARN: seeding config from config.json failed: {e}");
        }
    }
}

#[cfg(unix)]
fn enforce_private_db_permissions(db_path: &Path) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;

    if db_path.as_os_str().is_empty() || db_path == Path::new(":memory:") {
        return Ok(());
    }
    let private_mode = std::fs::Permissions::from_mode(0o600);
    if db_path.exists() {
        std::fs::set_permissions(db_path, private_mode.clone()).map_err(|e| {
            DomainError::Storage(format!(
                "Failed to set 0600 permissions on SQLite DB '{}': {e}",
                db_path.display()
            ))
        })?;
    }
    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = PathBuf::from(os);
        if sidecar.exists() {
            if let Err(e) = std::fs::set_permissions(&sidecar, private_mode.clone()) {
                eprintln!(
                    "[gemini-web-module] warning: could not set 0600 permissions on '{}': {e}",
                    sidecar.display()
                );
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_private_db_permissions(_db_path: &Path) -> Result<(), DomainError> {
    Ok(())
}

/// Resolves the SQLite database path from environment variables, `config.json`, Toolcase Gateway's
/// shared `gateway.db`, or `base_dir/.state/gemini-web.db`.
pub fn resolve_db_path(base_dir: &Path) -> PathBuf {
    resolve_db_path_with_env(base_dir, |k| std::env::var(k).ok())
}

/// Pure helper for testing database path resolution without mutating process-wide environment variables.
pub fn resolve_db_path_with_env(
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
    if let Ok(raw) = std::fs::read_to_string(&cfg_file) {
        if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
            if let Some(cfg_db) = parsed
                .get("db_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let path = PathBuf::from(cfg_db);
                return if path.is_absolute() {
                    path
                } else {
                    base_dir.join(path)
                };
            }
        }
    }

    let in_temp = base_dir.starts_with(std::env::temp_dir());
    let mut search_roots = vec![base_dir.to_path_buf()];
    if !in_temp {
        if let Ok(cwd) = std::env::current_dir() {
            search_roots.push(cwd);
        }
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        {
            search_roots.push(exe_dir);
        }
    }
    for root in search_roots {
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

    base_dir.join(".state").join("gemini-web.db")
}

fn init_schema(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(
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
         );",
    )
    .map_err(|e| DomainError::Storage(format!("Failed to initialize module_tables: {e}")))?;

    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS \"{PHYSICAL_TABLE_TASK}\" (
            id TEXT PRIMARY KEY NOT NULL,
            title TEXT NOT NULL,
            prompt TEXT NOT NULL,
            model TEXT NOT NULL,
            status TEXT NOT NULL,
            conversation_id TEXT,
            response_id TEXT,
            result_text TEXT,
            error_message TEXT,
            authuser INTEGER NOT NULL DEFAULT 2,
            metadata_json TEXT NOT NULL DEFAULT '{{}}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_gemini_web_task_status ON \"{PHYSICAL_TABLE_TASK}\"(status);
        CREATE INDEX IF NOT EXISTS idx_gemini_web_task_conv ON \"{PHYSICAL_TABLE_TASK}\"(conversation_id);
        CREATE TABLE IF NOT EXISTS \"{TBL_SETTINGS}\" (
            key TEXT PRIMARY KEY NOT NULL,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );"
    ))
    .map_err(|e| {
        DomainError::Storage(format!("Failed to initialize {PHYSICAL_TABLE_TASK}: {e}"))
    })?;

    let columns_json = json!([
        {"name": "id", "type": "TEXT", "primary_key": true, "not_null": true},
        {"name": "title", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "prompt", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "model", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "status", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "conversation_id", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "response_id", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "result_text", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "error_message", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "authuser", "type": "INTEGER", "primary_key": false, "not_null": true},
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
    .map_err(|e| DomainError::Storage(format!("Failed to register task table: {e}")))?;

    Ok(())
}

fn row_to_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<GeminiTask> {
    let status_str: String = row.get(4)?;
    let status = TaskStatus::parse(&status_str).unwrap_or(TaskStatus::Pending);
    Ok(GeminiTask {
        id: row.get(0)?,
        title: row.get(1)?,
        prompt: row.get(2)?,
        model: row.get(3)?,
        status,
        conversation_id: row.get(5)?,
        response_id: row.get(6)?,
        result_text: row.get(7)?,
        error_message: row.get(8)?,
        authuser: row.get(9)?,
        metadata_json: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn query_task_by_id(conn: &Connection, valid: &TaskId) -> Result<GeminiTask, DomainError> {
    let sql = format!("SELECT {TASK_SELECT_COLS} FROM \"{PHYSICAL_TABLE_TASK}\" WHERE id = ?1");
    conn.query_row(&sql, params![valid.as_str()], row_to_task)
        .optional()
        .map_err(|e| DomainError::Storage(format!("Failed to query task: {e}")))?
        .ok_or_else(|| DomainError::NotFound(format!("Task '{}' not found", valid.as_str())))
}

fn collect_mapped_tasks(
    stmt: &mut rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
) -> Result<Vec<GeminiTask>, DomainError> {
    let rows = stmt
        .query_map(params, row_to_task)
        .map_err(|e| DomainError::Storage(format!("Failed to query tasks: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| DomainError::Storage(format!("Row decode error: {e}")))?);
    }
    Ok(out)
}

impl TaskRepository for SqliteTaskRepository {
    fn create_task(
        &self,
        input: &CreateTaskInput,
        default_model: &str,
        default_authuser: i64,
    ) -> Result<GeminiTask, DomainError> {
        let task = GeminiTask::from_create_input(input, default_model, default_authuser)?;
        let conn = self.lock_conn()?;
        conn.execute(
            &format!(
                "INSERT INTO \"{PHYSICAL_TABLE_TASK}\" ({TASK_SELECT_COLS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
            ),
            params![
                task.id,
                task.title,
                task.prompt,
                task.model,
                task.status.as_str(),
                task.conversation_id,
                task.response_id,
                task.result_text,
                task.error_message,
                task.authuser,
                task.metadata_json,
                task.created_at,
                task.updated_at,
            ],
        )
        .map_err(|e| DomainError::Storage(format!("Failed to insert task: {e}")))?;
        Ok(task)
    }

    fn get_task(&self, id: &str) -> Result<GeminiTask, DomainError> {
        let valid = TaskId::parse(id)?;
        let conn = self.lock_conn()?;
        query_task_by_id(&conn, &valid)
    }

    fn list_tasks(
        &self,
        status: Option<TaskStatus>,
        limit: usize,
    ) -> Result<Vec<GeminiTask>, DomainError> {
        let capped = i64::try_from(limit.clamp(1, 500)).unwrap_or(500);
        let conn = self.lock_conn()?;
        if let Some(st) = status {
            let sql = format!(
                "SELECT {TASK_SELECT_COLS} FROM \"{PHYSICAL_TABLE_TASK}\" WHERE status = ?1 ORDER BY rowid DESC LIMIT ?2"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| DomainError::Storage(format!("Failed to prepare list_tasks: {e}")))?;
            collect_mapped_tasks(&mut stmt, params![st.as_str(), capped])
        } else {
            let sql = format!(
                "SELECT {TASK_SELECT_COLS} FROM \"{PHYSICAL_TABLE_TASK}\" ORDER BY rowid DESC LIMIT ?1"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| DomainError::Storage(format!("Failed to prepare list_tasks: {e}")))?;
            collect_mapped_tasks(&mut stmt, params![capped])
        }
    }

    fn update_task(&self, id: &str, patch: &UpdateTaskInput) -> Result<GeminiTask, DomainError> {
        let valid = TaskId::parse(id)?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                DomainError::Storage(format!("Failed to begin SQLite IMMEDIATE transaction: {e}"))
            })?;
        let mut current = query_task_by_id(&tx, &valid)?;
        current.apply_patch(patch)?;

        tx.execute(
            &format!(
                "UPDATE \"{PHYSICAL_TABLE_TASK}\"
                 SET title = ?1, prompt = ?2, model = ?3, status = ?4, conversation_id = ?5, response_id = ?6, result_text = ?7, error_message = ?8, authuser = ?9, metadata_json = ?10, updated_at = ?11
                 WHERE id = ?12"
            ),
            params![
                current.title,
                current.prompt,
                current.model,
                current.status.as_str(),
                current.conversation_id,
                current.response_id,
                current.result_text,
                current.error_message,
                current.authuser,
                current.metadata_json,
                current.updated_at,
                current.id,
            ],
        )
        .map_err(|e| DomainError::Storage(format!("Failed to update task: {e}")))?;
        tx.commit()
            .map_err(|e| DomainError::Storage(format!("Failed to commit task update: {e}")))?;
        Ok(current)
    }

    fn delete_task(&self, id: &str) -> Result<bool, DomainError> {
        let valid = TaskId::parse(id)?;
        let conn = self.lock_conn()?;
        let affected = conn
            .execute(
                &format!("DELETE FROM \"{PHYSICAL_TABLE_TASK}\" WHERE id = ?1"),
                params![valid.as_str()],
            )
            .map_err(|e| DomainError::Storage(format!("Failed to delete task: {e}")))?;
        Ok(affected > 0)
    }

    fn count_tasks(&self) -> Result<usize, DomainError> {
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM \"{PHYSICAL_TABLE_TASK}\""),
                [],
                |r| r.get(0),
            )
            .map_err(|e| DomainError::Storage(format!("Failed to count tasks: {e}")))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    fn has_matching_turn(
        &self,
        conversation_id: &str,
        response_id: Option<&str>,
        prompt: &str,
    ) -> Result<bool, DomainError> {
        let Some(cid) = normalize_opt_str(Some(conversation_id)) else {
            return Ok(false);
        };
        let conn = self.lock_conn()?;
        let found: i64 = if let Some(rid) = normalize_opt_str(response_id) {
            conn.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM \"{PHYSICAL_TABLE_TASK}\" WHERE conversation_id = ?1 AND response_id = ?2)"
                ),
                params![cid, rid],
                |r| r.get(0),
            )
            .map_err(|e| DomainError::Storage(format!("Failed checking turn duplicate: {e}")))?
        } else {
            conn.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM \"{PHYSICAL_TABLE_TASK}\" WHERE conversation_id = ?1 AND prompt = ?2)"
                ),
                params![cid, prompt.trim()],
                |r| r.get(0),
            )
            .map_err(|e| DomainError::Storage(format!("Failed checking turn duplicate: {e}")))?
        };
        Ok(found != 0)
    }

    fn find_latest_conversation_context(
        &self,
        conversation_id: &str,
    ) -> Result<Option<ConversationContext>, DomainError> {
        let Some(cid) = normalize_opt_str(Some(conversation_id)) else {
            return Ok(None);
        };
        let conn = self.lock_conn()?;
        let row: Option<(Option<String>, String)> = conn
            .query_row(
                &format!(
                    "SELECT response_id, metadata_json FROM \"{PHYSICAL_TABLE_TASK}\"
                     WHERE conversation_id = ?1 AND status = 'completed'
                     ORDER BY rowid DESC LIMIT 1"
                ),
                params![cid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                DomainError::Storage(format!("Failed querying conversation context: {e}"))
            })?;
        Ok(row.and_then(|(resp_id, meta)| {
            let cand = extract_candidate_id_from_metadata(&meta);
            ConversationContext::new(&cid, resp_id.as_deref(), cand.as_deref())
        }))
    }

    fn load_config(&self) -> GeminiConfig {
        let Ok(conn) = self.conn.lock() else {
            return GeminiConfig::default();
        };
        let raw: Option<String> = conn
            .query_row(
                &format!("SELECT value_json FROM \"{TBL_SETTINGS}\" WHERE key = 'config'"),
                [],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        raw.and_then(|s| serde_json::from_str::<GeminiConfig>(&s).ok())
            .unwrap_or_default()
    }

    fn save_config(&self, cfg: &GeminiConfig) -> Result<(), DomainError> {
        cfg.validate()?;
        let json_str = serde_json::to_string(cfg)
            .map_err(|e| DomainError::Storage(format!("Failed to serialize config: {e}")))?;
        let now = now_iso_or_epoch();
        let conn = self.lock_conn()?;
        conn.execute(
            &format!(
                "INSERT INTO \"{TBL_SETTINGS}\" (key, value_json, updated_at)
                 VALUES ('config', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at"
            ),
            params![json_str, now],
        )
        .map_err(|e| DomainError::Storage(format!("Failed to save config: {e}")))?;
        enforce_private_db_permissions(&self.db_path)?;
        Ok(())
    }
}
