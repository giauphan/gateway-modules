//! Infrastructure Persistence Layer: SQLite (`gateway.db` `mod_gemini_web_module__task`)
//! and In-Memory Test Repository.

use crate::domain::{
    derive_title_from_prompt, now_iso_or_epoch, CreateTaskInput, DomainError, GeminiConfig,
    GeminiTask, TaskId, TaskStatus, UpdateTaskInput, MODULE_ID, PHYSICAL_TABLE_TASK, TABLE_TASK,
};
use crate::ports::TaskRepository;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

const TBL_SETTINGS: &str = "mod_gemini_web_module__settings";

/// SQLite-backed repository persisting tasks into `mod_gemini_web_module__task`
/// and registering the schema in `module_tables`.
pub struct SqliteTaskRepository {
    conn: Mutex<Connection>,
    db_path: PathBuf,
}

impl SqliteTaskRepository {
    /// Opens (or creates) the SQLite database and provisions `mod_gemini_web_module__task`.
    pub fn new(base_dir: &Path) -> Result<Self, DomainError> {
        let db_path = resolve_db_path(base_dir);
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                DomainError::Storage(format!(
                    "Failed to create database directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
        let conn = Connection::open(&db_path).map_err(|e| {
            DomainError::Storage(format!(
                "Failed to open SQLite database '{}': {e}",
                db_path.display()
            ))
        })?;
        conn.busy_timeout(std::time::Duration::from_millis(5000))
            .map_err(|e| DomainError::Storage(format!("Failed to set SQLite busy_timeout: {e}")))?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
        })
    }

    /// Opens a repository at an explicit SQLite path (useful for integration tests).
    pub fn open_path(db_path: &Path) -> Result<Self, DomainError> {
        if let Some(parent) = db_path.parent() {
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
        init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: db_path.to_path_buf(),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

fn resolve_db_path(base_dir: &Path) -> PathBuf {
    if let Ok(explicit) = std::env::var("GEMINI_WEB_DB_PATH") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(gw_db) = std::env::var("GATEWAY_DB_PATH") {
        let trimmed = gw_db.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let default_gw = PathBuf::from("/home/ubuntu/toolcase-gateway-rs/.gw_state/gateway.db");
    if default_gw.exists() {
        return default_gw;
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

impl TaskRepository for SqliteTaskRepository {
    fn create_task(
        &self,
        input: &CreateTaskInput,
        default_model: &str,
        default_authuser: i64,
    ) -> Result<GeminiTask, DomainError> {
        let prompt = input.prompt.trim();
        if prompt.is_empty() {
            return Err(DomainError::Validation(
                "Prompt cannot be empty".to_string(),
            ));
        }
        let id = format!("task_{}", Uuid::new_v4().simple());
        let title = input
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| derive_title_from_prompt(prompt));
        let model = input
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_model)
            .to_string();
        let authuser = input.authuser.unwrap_or(default_authuser);
        let metadata_json = input
            .metadata_json
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("{}")
            .to_string();
        let now = now_iso_or_epoch();

        let task = GeminiTask {
            id,
            title,
            prompt: prompt.to_string(),
            model,
            status: TaskStatus::Pending,
            conversation_id: input.conversation_id.clone(),
            response_id: None,
            result_text: None,
            error_message: None,
            authuser,
            metadata_json,
            created_at: now.clone(),
            updated_at: now,
        };

        let conn = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("SQLite mutex poisoned".to_string()))?;
        conn.execute(
            &format!(
                "INSERT INTO \"{PHYSICAL_TABLE_TASK}\"
                 (id, title, prompt, model, status, conversation_id, response_id, result_text, error_message, authuser, metadata_json, created_at, updated_at)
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
        let conn = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("SQLite mutex poisoned".to_string()))?;
        conn.query_row(
            &format!(
                "SELECT id, title, prompt, model, status, conversation_id, response_id, result_text, error_message, authuser, metadata_json, created_at, updated_at
                 FROM \"{PHYSICAL_TABLE_TASK}\" WHERE id = ?1"
            ),
            params![valid.as_str()],
            row_to_task,
        )
        .optional()
        .map_err(|e| DomainError::Storage(format!("Failed to query task: {e}")))?
        .ok_or_else(|| DomainError::NotFound(format!("Task '{}' not found", valid.as_str())))
    }

    fn list_tasks(
        &self,
        status: Option<TaskStatus>,
        limit: usize,
    ) -> Result<Vec<GeminiTask>, DomainError> {
        let capped = i64::try_from(limit.clamp(1, 500)).unwrap_or(500);
        let conn = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("SQLite mutex poisoned".to_string()))?;
        let mut out = Vec::new();
        if let Some(st) = status {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT id, title, prompt, model, status, conversation_id, response_id, result_text, error_message, authuser, metadata_json, created_at, updated_at
                     FROM \"{PHYSICAL_TABLE_TASK}\" WHERE status = ?1 ORDER BY rowid DESC LIMIT ?2"
                ))
                .map_err(|e| DomainError::Storage(format!("Failed to prepare list_tasks: {e}")))?;
            let rows = stmt
                .query_map(params![st.as_str(), capped], row_to_task)
                .map_err(|e| DomainError::Storage(format!("Failed to query tasks: {e}")))?;
            for r in rows {
                out.push(r.map_err(|e| DomainError::Storage(format!("Row decode error: {e}")))?);
            }
        } else {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT id, title, prompt, model, status, conversation_id, response_id, result_text, error_message, authuser, metadata_json, created_at, updated_at
                     FROM \"{PHYSICAL_TABLE_TASK}\" ORDER BY rowid DESC LIMIT ?1"
                ))
                .map_err(|e| DomainError::Storage(format!("Failed to prepare list_tasks: {e}")))?;
            let rows = stmt
                .query_map(params![capped], row_to_task)
                .map_err(|e| DomainError::Storage(format!("Failed to query tasks: {e}")))?;
            for r in rows {
                out.push(r.map_err(|e| DomainError::Storage(format!("Row decode error: {e}")))?);
            }
        }
        Ok(out)
    }

    fn update_task(&self, id: &str, patch: &UpdateTaskInput) -> Result<GeminiTask, DomainError> {
        let valid = TaskId::parse(id)?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("SQLite mutex poisoned".to_string()))?;

        let mut current = conn
            .query_row(
                &format!(
                    "SELECT id, title, prompt, model, status, conversation_id, response_id, result_text, error_message, authuser, metadata_json, created_at, updated_at
                     FROM \"{PHYSICAL_TABLE_TASK}\" WHERE id = ?1"
                ),
                params![valid.as_str()],
                row_to_task,
            )
            .optional()
            .map_err(|e| DomainError::Storage(format!("Failed to query task: {e}")))?
            .ok_or_else(|| DomainError::NotFound(format!("Task '{}' not found", valid.as_str())))?;

        if let Some(ref st) = patch.status {
            current.status = TaskStatus::parse(st)?;
        }
        if let Some(ref t) = patch.title {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                current.title = trimmed.to_string();
            }
        }
        if let Some(ref cid) = patch.conversation_id {
            current.conversation_id = Some(cid.clone());
        }
        if let Some(ref rid) = patch.response_id {
            current.response_id = Some(rid.clone());
        }
        if let Some(ref res) = patch.result_text {
            current.result_text = Some(res.clone());
        }
        if let Some(ref err) = patch.error_message {
            current.error_message = Some(err.clone());
        }
        if let Some(ref meta) = patch.metadata_json {
            current.metadata_json = meta.clone();
        }
        current.updated_at = now_iso_or_epoch();

        conn.execute(
            &format!(
                "UPDATE \"{PHYSICAL_TABLE_TASK}\"
                 SET title = ?1, status = ?2, conversation_id = ?3, response_id = ?4, result_text = ?5, error_message = ?6, metadata_json = ?7, updated_at = ?8
                 WHERE id = ?9"
            ),
            params![
                current.title,
                current.status.as_str(),
                current.conversation_id,
                current.response_id,
                current.result_text,
                current.error_message,
                current.metadata_json,
                current.updated_at,
                current.id,
            ],
        )
        .map_err(|e| DomainError::Storage(format!("Failed to update task: {e}")))?;

        Ok(current)
    }

    fn delete_task(&self, id: &str) -> Result<bool, DomainError> {
        let valid = TaskId::parse(id)?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("SQLite mutex poisoned".to_string()))?;
        let affected = conn
            .execute(
                &format!("DELETE FROM \"{PHYSICAL_TABLE_TASK}\" WHERE id = ?1"),
                params![valid.as_str()],
            )
            .map_err(|e| DomainError::Storage(format!("Failed to delete task: {e}")))?;
        Ok(affected > 0)
    }

    fn count_tasks(&self) -> Result<usize, DomainError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("SQLite mutex poisoned".to_string()))?;
        let count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM \"{PHYSICAL_TABLE_TASK}\""),
                [],
                |r| r.get(0),
            )
            .map_err(|e| DomainError::Storage(format!("Failed to count tasks: {e}")))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    fn load_config(&self) -> GeminiConfig {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return GeminiConfig::default(),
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
        let json_str = serde_json::to_string(cfg)
            .map_err(|e| DomainError::Storage(format!("Failed to serialize config: {e}")))?;
        let now = now_iso_or_epoch();
        let conn = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("SQLite mutex poisoned".to_string()))?;
        conn.execute(
            &format!(
                "INSERT INTO \"{TBL_SETTINGS}\" (key, value_json, updated_at)
                 VALUES ('config', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at"
            ),
            params![json_str, now],
        )
        .map_err(|e| DomainError::Storage(format!("Failed to save config: {e}")))?;
        Ok(())
    }
}
