//! SQLite account repository and `config.json` / environment configuration loader.

use crate::config::{parse_muse_approval_mode, Config};
use crate::providers::museai::accounts::{parse_muse_accounts_env, MuseAccount};
use rusqlite::{params, Connection};
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct SqliteAccountStore {
    db_path: PathBuf,
    table_name: String,
}

fn sanitize_sql_identifier(prefix: &str) -> String {
    let cleaned: String = prefix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "mod_muse_ai__".to_string()
    } else {
        cleaned
    }
}

impl SqliteAccountStore {
    pub fn open(base_dir: &Path) -> io::Result<Self> {
        let db_path = std::env::var("GW_MODULE_DB_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| base_dir.join("data").join("muse_ai.db"));
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let prefix =
            std::env::var("GW_MODULE_DB_PREFIX").unwrap_or_else(|_| "mod_muse_ai__".to_string());
        let safe_prefix = sanitize_sql_identifier(&prefix);
        let table_name = format!("{safe_prefix}account");

        let store = Self {
            db_path,
            table_name,
        };
        store.init_schema()?;
        Ok(store)
    }

    fn connect(&self) -> io::Result<Connection> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| io::Error::other(format!("sqlite open failed: {e}")))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| io::Error::other(format!("sqlite busy_timeout failed: {e}")))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| io::Error::other(format!("sqlite pragma init failed: {e}")))?;
        Ok(conn)
    }

    fn init_schema(&self) -> io::Result<()> {
        let conn = self.connect()?;
        let ddl = format!(
            "CREATE TABLE IF NOT EXISTS \"{}\" (
                id TEXT PRIMARY KEY NOT NULL,
                label TEXT NOT NULL,
                base_url TEXT NOT NULL,
                cookie TEXT NOT NULL,
                ws_url TEXT NOT NULL,
                vm_id TEXT NOT NULL,
                access_token TEXT NOT NULL,
                notary_token TEXT NOT NULL,
                proxy_url TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL
            )",
            self.table_name
        );
        conn.execute(&ddl, [])
            .map_err(|e| io::Error::other(format!("sqlite schema init failed: {e}")))?;
        Ok(())
    }

    pub fn table_name(&self) -> &str {
        &self.table_name
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn table_prefix(&self) -> &str {
        self.table_name
            .strip_suffix("account")
            .unwrap_or("mod_muse_ai__")
    }

    pub fn load_accounts(&self) -> io::Result<Vec<MuseAccount>> {
        let conn = self.connect()?;
        let sql = format!(
            "SELECT id, label, base_url, cookie, ws_url, vm_id, access_token, notary_token, proxy_url, enabled
             FROM \"{}\" ORDER BY updated_at ASC, id ASC",
            self.table_name
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| io::Error::other(format!("sqlite prepare failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(MuseAccount {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    base_url: row.get(2)?,
                    cookie: row.get(3)?,
                    ws_url: row.get(4)?,
                    vm_id: row.get(5)?,
                    access_token: row.get(6)?,
                    notary_token: row.get(7)?,
                    proxy_url: row.get(8)?,
                    enabled: row.get::<_, i64>(9)? != 0,
                })
            })
            .map_err(|e| io::Error::other(format!("sqlite query failed: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| io::Error::other(format!("sqlite row decode failed: {e}")))?);
        }
        Ok(out)
    }

    pub fn save_all_accounts(&self, accounts: &[MuseAccount]) -> io::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| io::Error::other(format!("sqlite tx begin failed: {e}")))?;
        let del_sql = format!("DELETE FROM \"{}\"", self.table_name);
        tx.execute(&del_sql, [])
            .map_err(|e| io::Error::other(format!("sqlite clear failed: {e}")))?;

        let ins_sql = format!(
            "INSERT INTO \"{}\" (id, label, base_url, cookie, ws_url, vm_id, access_token, notary_token, proxy_url, enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            self.table_name
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        for (idx, acc) in accounts.iter().enumerate() {
            tx.execute(
                &ins_sql,
                params![
                    acc.id,
                    acc.label,
                    acc.base_url,
                    acc.cookie,
                    acc.ws_url,
                    acc.vm_id,
                    acc.access_token,
                    acc.notary_token,
                    acc.proxy_url,
                    i64::from(acc.enabled),
                    now + idx as i64,
                ],
            )
            .map_err(|e| io::Error::other(format!("sqlite insert failed: {e}")))?;
        }
        tx.commit()
            .map_err(|e| io::Error::other(format!("sqlite commit failed: {e}")))?;
        Ok(())
    }
}

fn json_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn json_u64(obj: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(n) = v
                .as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            {
                return Some(n);
            }
        }
    }
    None
}

fn json_bool(obj: &Value, keys: &[&str]) -> Option<bool> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(b) = v.as_bool() {
                return Some(b);
            }
            if let Some(s) = v.as_str() {
                match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => return Some(true),
                    "false" | "0" | "no" | "off" => return Some(false),
                    _ => {}
                }
            }
        }
    }
    None
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn apply_env_endpoint_overrides(cfg: &mut Config) {
    if let Some(v) = env_non_empty("GW_MUSEAI_BASE_URL") {
        cfg.museai_base_url = v.trim_end_matches('/').to_string();
    }
    if let Some(v) = env_non_empty("GW_MUSEAI_COOKIE") {
        cfg.museai_cookie = v;
    }
    if let Some(v) = env_non_empty("GW_MUSEAI_WS_URL") {
        cfg.museai_ws_url = v;
    }
    if let Ok(v) = std::env::var("GW_MUSEAI_ACCESS_TOKEN") {
        cfg.museai_access_token = v.trim().to_string();
    }
    if let Ok(v) = std::env::var("GW_MUSEAI_NOTARY_TOKEN") {
        cfg.museai_notary_token = v.trim().to_string();
    }
    if let Ok(v) = std::env::var("GW_MUSEAI_VM_ID") {
        cfg.museai_vm_id = v.trim().to_string();
    }
    if let Ok(v) = std::env::var("GW_MUSEAI_PROXY_URL") {
        cfg.museai_proxy_url = v.trim().to_string();
    }
}

fn apply_env_pool_overrides(cfg: &mut Config) {
    let accounts_raw = std::env::var("GW_MUSEAI_ACCOUNTS").unwrap_or_default();
    let cookies_raw = std::env::var("GW_MUSEAI_COOKIES").unwrap_or_default();
    if !accounts_raw.trim().is_empty() || !cookies_raw.trim().is_empty() {
        cfg.museai_accounts = parse_muse_accounts_env(&accounts_raw, &cookies_raw);
    }
    if let Some(n) = env_non_empty("GW_MUSEAI_THREAD_RETENTION_SECS").and_then(|v| v.parse().ok()) {
        cfg.museai_thread_retention_secs = n;
    }
    if let Some(n) = env_non_empty("GW_MUSEAI_QUEUE_WORKERS").and_then(|v| v.parse::<usize>().ok())
    {
        cfg.museai_queue_workers = n.clamp(1, 512);
    }
    if let Some(n) =
        env_non_empty("GW_MUSEAI_MAX_QUEUE_DEPTH").and_then(|v| v.parse::<usize>().ok())
    {
        cfg.museai_max_queue_depth = n.max(16);
    }
}

pub fn load_config_from_env_and_disk(base_dir: &Path) -> Config {
    let _ = dotenvy::from_path(base_dir.join(".env"));
    let mut cfg = Config::default();
    apply_env_endpoint_overrides(&mut cfg);
    apply_env_pool_overrides(&mut cfg);

    let config_json_path = base_dir.join("config.json");
    if let Ok(raw) = fs::read_to_string(&config_json_path) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            apply_json_overrides(&mut cfg, &val);
        }
    }
    cfg
}

fn is_unmasked_secret(s: &str) -> bool {
    !s.contains('…') && s != "****"
}

fn apply_json_endpoint_overrides(cfg: &mut Config, val: &Value) {
    if let Some(s) = json_str(val, &["base_url", "museai_base_url"]) {
        cfg.museai_base_url = s.trim_end_matches('/').to_string();
    }
    if let Some(s) = json_str(val, &["cookie", "museai_cookie"]).filter(|s| is_unmasked_secret(s)) {
        cfg.museai_cookie = s.to_string();
    }
    if let Some(s) = json_str(val, &["ws_url", "museai_ws_url"])
        .filter(|s| !s.ends_with("?[credentials masked]"))
    {
        cfg.museai_ws_url = s.to_string();
    }
    if let Some(s) = json_str(val, &["vm_id", "museai_vm_id"]) {
        cfg.museai_vm_id = s.to_string();
    }
    if let Some(s) =
        json_str(val, &["access_token", "museai_access_token"]).filter(|s| is_unmasked_secret(s))
    {
        cfg.museai_access_token = s.to_string();
    }
    if let Some(s) =
        json_str(val, &["notary_token", "museai_notary_token"]).filter(|s| is_unmasked_secret(s))
    {
        cfg.museai_notary_token = s.to_string();
    }
    if let Some(trimmed) = val
        .get("proxy_url")
        .or_else(|| val.get("museai_proxy_url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.contains("[REDACTED]"))
    {
        cfg.museai_proxy_url = trimmed.to_string();
    }
}

fn apply_json_pool_and_queue_overrides(cfg: &mut Config, val: &Value) {
    if let Some(n) = json_u64(
        val,
        &[
            "max_concurrent_per_account",
            "museai_max_concurrent_per_account",
        ],
    ) {
        cfg.museai_max_concurrent_per_account = usize::try_from(n).unwrap_or(2).max(1);
    }
    if let Some(n) = json_u64(
        val,
        &["account_cooldown_secs", "museai_account_cooldown_secs"],
    ) {
        cfg.museai_account_cooldown_secs = n.max(1);
    }
    if let Some(n) = json_u64(
        val,
        &["session_cache_ttl_secs", "museai_session_cache_ttl_secs"],
    ) {
        cfg.museai_session_cache_ttl_secs = n;
    }
    if let Some(b) = json_bool(val, &["round_robin_enabled", "museai_round_robin_enabled"]) {
        cfg.museai_round_robin_enabled = b;
    }
    if let Some(s) = json_str(val, &["rotation_strategy", "museai_rotation_strategy"]) {
        cfg.museai_rotation_strategy = s.to_string();
    }
    if let Some(n) = json_u64(
        val,
        &["pool_wait_timeout_secs", "museai_pool_wait_timeout_secs"],
    ) {
        cfg.museai_pool_wait_timeout_secs = n.max(1);
    }
    if let Some(n) = json_u64(val, &["queue_workers", "museai_queue_workers"]) {
        cfg.museai_queue_workers = usize::try_from(n).unwrap_or(8).clamp(1, 512);
    }
    if let Some(n) = json_u64(val, &["max_queue_depth", "museai_max_queue_depth"]) {
        cfg.museai_max_queue_depth = usize::try_from(n).unwrap_or(500).max(16);
    }
}

fn apply_json_lifecycle_overrides(cfg: &mut Config, val: &Value) {
    if let Some(b) = json_bool(
        val,
        &["auto_cleanup_threads", "museai_auto_cleanup_threads"],
    ) {
        cfg.museai_auto_cleanup_threads = b;
    }
    if let Some(n) = json_u64(
        val,
        &["thread_retention_secs", "museai_thread_retention_secs"],
    ) {
        cfg.museai_thread_retention_secs = n;
    }
    if let Some(n) = json_u64(
        val,
        &["cleanup_interval_secs", "museai_cleanup_interval_secs"],
    ) {
        cfg.museai_cleanup_interval_secs = n.max(10);
    }
    if let Some(s) = json_str(val, &["approval_mode"]) {
        cfg.muse_approval.mode = parse_muse_approval_mode(s);
    }
    if let Some(parsed) = val
        .get("accounts")
        .and_then(Value::as_array)
        .and_then(|arr| serde_json::from_value::<Vec<MuseAccount>>(Value::Array(arr.clone())).ok())
    {
        cfg.museai_accounts = parsed;
    }
}

pub fn apply_json_overrides(cfg: &mut Config, val: &Value) {
    apply_json_endpoint_overrides(cfg, val);
    apply_json_pool_and_queue_overrides(cfg, val);
    apply_json_lifecycle_overrides(cfg, val);
}
