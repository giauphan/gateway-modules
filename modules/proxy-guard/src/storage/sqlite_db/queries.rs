//! SQLite Schema Initialization, Legacy `.state` Migration, and Table Queries
//! for Toolcase Gateway's `gateway.db`.
//!
//! Clean Architecture: Infrastructure / Persistence Layer (`storage::sqlite_db`).

use super::dispatch_decisions::{
    dispatch_decisions_schema_json, ensure_dispatch_decisions_table, TBL_DISPATCH_DECISIONS,
};
use crate::domain::{DefaultRoute, FlowMetrics, RequestLogEntry, Rule, RuleAction, UpstreamProxy};
use crate::http_cache::HttpCacheConfig;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const MODULE_ID: &str = "proxy-guard";
pub(super) const TBL_METRICS: &str = "mod_proxy_guard__metrics";
pub(super) const TBL_LOGS: &str = "mod_proxy_guard__request_logs";
pub(super) const TBL_PROXIES: &str = "mod_proxy_guard__proxies";
pub(super) const TBL_RULES: &str = "mod_proxy_guard__rules";
pub(super) const TBL_SETTINGS: &str = "mod_proxy_guard__settings";
pub(super) const TBL_PROVIDER_HEALTH: &str = "mod_proxy_guard__provider_health";

pub(super) fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn rule_action_label(action: &RuleAction) -> String {
    match action {
        RuleAction::Block204 => "block_204".to_string(),
        RuleAction::MockScript => "mock_script".to_string(),
        RuleAction::MockPixel => "mock_pixel".to_string(),
        RuleAction::BlockEmptyJson => "block_empty_json".to_string(),
        RuleAction::Block403 => "block_403".to_string(),
        RuleAction::BypassDirect => "bypass_direct".to_string(),
        RuleAction::ForwardUpstream => "forward_upstream".to_string(),
        RuleAction::RoutePool(pool) => format!("route_pool:{pool}"),
    }
}

pub(super) fn configure_connection_pragmas(conn: &Connection) -> Result<(), String> {
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap_or_default();
    if !journal_mode.eq_ignore_ascii_case("wal") {
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(|e| format!("Failed to enable SQLite WAL mode: {e}"))?;
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(|e| format!("Failed to configure SQLite PRAGMAs: {e}"))
}

fn ensure_logs_client_ip_column(conn: &Connection) -> Result<bool, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{TBL_LOGS}\")"))
        .map_err(|e| format!("Failed to inspect {TBL_LOGS} schema: {e}"))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| format!("Failed to read {TBL_LOGS} columns: {e}"))?;
    let has_client_ip = cols.flatten().any(|name| name == "client_ip");
    if !has_client_ip {
        conn.execute(
            &format!("ALTER TABLE \"{TBL_LOGS}\" ADD COLUMN client_ip TEXT"),
            [],
        )
        .map_err(|e| format!("Failed to add client_ip column to {TBL_LOGS}: {e}"))?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn init_gateway_tables(conn: &Connection) -> Result<(), String> {
    let core_tables_exist = [
        TBL_METRICS,
        TBL_LOGS,
        TBL_PROXIES,
        TBL_RULES,
        TBL_SETTINGS,
        TBL_PROVIDER_HEALTH,
    ]
    .iter()
    .all(|tbl| {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            params![tbl],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
            == 1
    });
    if core_tables_exist {
        let migrated_logs = ensure_logs_client_ip_column(conn)?;
        let migrated_decisions = ensure_dispatch_decisions_table(conn)?;
        let reg_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM module_tables WHERE module_id = ?1",
                params![MODULE_ID],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if reg_count == 7 && !migrated_logs && !migrated_decisions {
            return Ok(());
        }
        return register_schema_metadata(conn);
    }

    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS module_tables (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            module_id TEXT NOT NULL,
            table_name TEXT NOT NULL,
            physical_table TEXT NOT NULL UNIQUE,
            columns_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(module_id, table_name)
        );
        CREATE TABLE IF NOT EXISTS \"{TBL_METRICS}\" (
            id TEXT PRIMARY KEY NOT NULL,
            total_requests INTEGER NOT NULL,
            blocked_requests INTEGER NOT NULL,
            saved_bytes INTEGER NOT NULL,
            upstream_bytes INTEGER NOT NULL,
            metrics_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS \"{TBL_LOGS}\" (
            id TEXT PRIMARY KEY NOT NULL,
            timestamp TEXT NOT NULL,
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            host TEXT NOT NULL,
            action TEXT NOT NULL,
            category TEXT NOT NULL,
            reason TEXT NOT NULL,
            bytes_saved INTEGER NOT NULL,
            client_ip TEXT,
            upstream_proxy TEXT
        );
        CREATE TABLE IF NOT EXISTS \"{TBL_PROXIES}\" (
            id TEXT PRIMARY KEY NOT NULL,
            name TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            country TEXT,
            weight INTEGER NOT NULL,
            enabled INTEGER NOT NULL,
            failure_count INTEGER NOT NULL,
            success_count INTEGER NOT NULL,
            proxy_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS \"{TBL_RULES}\" (
            id TEXT PRIMARY KEY NOT NULL,
            pattern TEXT NOT NULL,
            action TEXT NOT NULL,
            category TEXT NOT NULL,
            enabled INTEGER NOT NULL,
            rule_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS \"{TBL_SETTINGS}\" (
            key TEXT PRIMARY KEY NOT NULL,
            value_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS \"{TBL_PROVIDER_HEALTH}\" (
            proxy_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            success_count INTEGER NOT NULL,
            failure_count INTEGER NOT NULL,
            cooldown_until INTEGER,
            last_leased_seq INTEGER NOT NULL,
            lease_count INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (proxy_id, provider)
        );"
    ))
    .map_err(|e| format!("Failed to initialize proxy-guard tables in gateway.db: {e}"))?;

    let _ = ensure_logs_client_ip_column(conn)?;
    let _ = ensure_dispatch_decisions_table(conn)?;
    register_schema_metadata(conn)
}

fn register_schema_metadata(conn: &Connection) -> Result<(), String> {
    let schemas = [
        (
            "metrics",
            TBL_METRICS,
            json!([
                {"name": "id", "type": "TEXT", "primary_key": true, "not_null": true},
                {"name": "total_requests", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "blocked_requests", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "saved_bytes", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "upstream_bytes", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "metrics_json", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "updated_at", "type": "INTEGER", "primary_key": false, "not_null": true}
            ]),
        ),
        (
            "request_logs",
            TBL_LOGS,
            json!([
                {"name": "id", "type": "TEXT", "primary_key": true, "not_null": true},
                {"name": "timestamp", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "method", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "url", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "host", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "action", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "category", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "reason", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "bytes_saved", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "client_ip", "type": "TEXT", "primary_key": false, "not_null": false},
                {"name": "upstream_proxy", "type": "TEXT", "primary_key": false, "not_null": false}
            ]),
        ),
        (
            "proxies",
            TBL_PROXIES,
            json!([
                {"name": "id", "type": "TEXT", "primary_key": true, "not_null": true},
                {"name": "name", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "host", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "port", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "country", "type": "TEXT", "primary_key": false, "not_null": false},
                {"name": "weight", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "enabled", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "failure_count", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "success_count", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "proxy_json", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "updated_at", "type": "INTEGER", "primary_key": false, "not_null": true}
            ]),
        ),
        (
            "rules",
            TBL_RULES,
            json!([
                {"name": "id", "type": "TEXT", "primary_key": true, "not_null": true},
                {"name": "pattern", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "action", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "category", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "enabled", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "rule_json", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "updated_at", "type": "INTEGER", "primary_key": false, "not_null": true}
            ]),
        ),
        (
            "settings",
            TBL_SETTINGS,
            json!([
                {"name": "key", "type": "TEXT", "primary_key": true, "not_null": true},
                {"name": "value_json", "type": "TEXT", "primary_key": false, "not_null": true},
                {"name": "updated_at", "type": "INTEGER", "primary_key": false, "not_null": true}
            ]),
        ),
        (
            "provider_health",
            TBL_PROVIDER_HEALTH,
            json!([
                {"name": "proxy_id", "type": "TEXT", "primary_key": true, "not_null": true},
                {"name": "provider", "type": "TEXT", "primary_key": true, "not_null": true},
                {"name": "success_count", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "failure_count", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "cooldown_until", "type": "INTEGER", "primary_key": false, "not_null": false},
                {"name": "last_leased_seq", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "lease_count", "type": "INTEGER", "primary_key": false, "not_null": true},
                {"name": "updated_at", "type": "INTEGER", "primary_key": false, "not_null": true}
            ]),
        ),
        (
            "dispatch_decisions",
            TBL_DISPATCH_DECISIONS,
            dispatch_decisions_schema_json(),
        ),
    ];

    for (table_name, physical_table, cols_val) in schemas {
        conn.execute(
            "INSERT INTO module_tables (module_id, table_name, physical_table, columns_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(module_id, table_name) DO UPDATE SET
                columns_json = excluded.columns_json",
            params![MODULE_ID, table_name, physical_table, cols_val.to_string()],
        )
        .map_err(|e| format!("Failed to register table '{table_name}' in module_tables: {e}"))?;
    }
    Ok(())
}

pub(super) fn table_is_empty(conn: &Connection, table: &str) -> Result<bool, String> {
    let sql = format!("SELECT NOT EXISTS(SELECT 1 FROM \"{table}\" LIMIT 1)");
    let empty: bool = conn
        .query_row(&sql, [], |r| r.get(0))
        .map_err(|e| format!("Exists query failed on {table}: {e}"))?;
    Ok(empty)
}

pub(super) fn save_metrics_conn(conn: &Connection, metrics: &FlowMetrics) -> Result<(), String> {
    let json = serde_json::to_string(metrics).map_err(|e| e.to_string())?;
    let total = i64::try_from(metrics.total_requests).unwrap_or(i64::MAX);
    let blocked = i64::try_from(metrics.blocked_requests).unwrap_or(i64::MAX);
    let saved = i64::try_from(metrics.bytes_saved).unwrap_or(i64::MAX);
    let upstream = i64::try_from(metrics.upstream_bytes_used).unwrap_or(i64::MAX);
    conn.execute(
        &format!(
            "INSERT INTO \"{TBL_METRICS}\"
             (id, total_requests, blocked_requests, saved_bytes, upstream_bytes, metrics_json, updated_at)
             VALUES ('global', ?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                total_requests = excluded.total_requests,
                blocked_requests = excluded.blocked_requests,
                saved_bytes = excluded.saved_bytes,
                upstream_bytes = excluded.upstream_bytes,
                metrics_json = excluded.metrics_json,
                updated_at = excluded.updated_at"
        ),
        params![total, blocked, saved, upstream, json, now_epoch_secs()],
    )
    .map_err(|e| format!("Failed to save metrics to gateway.db: {e}"))?;
    Ok(())
}

pub(super) fn load_metrics_conn(conn: &Connection) -> Option<FlowMetrics> {
    let json_str: Option<String> = conn
        .query_row(
            &format!("SELECT metrics_json FROM \"{TBL_METRICS}\" WHERE id = 'global'"),
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    json_str
        .and_then(|s| serde_json::from_str::<FlowMetrics>(&s).ok())
        .map(|mut m| {
            m.reconcile_upstream_counters();
            m
        })
}

pub(super) fn save_logs_conn(
    conn: &mut Connection,
    logs: &[RequestLogEntry],
) -> Result<(), String> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    tx.execute(&format!("DELETE FROM \"{TBL_LOGS}\""), [])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(&format!(
                "INSERT INTO \"{TBL_LOGS}\"
                 (id, timestamp, method, url, host, action, category, reason, bytes_saved, client_ip, upstream_proxy)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(id) DO UPDATE SET
                    timestamp = excluded.timestamp,
                    method = excluded.method,
                    url = excluded.url,
                    host = excluded.host,
                    action = excluded.action,
                    category = excluded.category,
                    reason = excluded.reason,
                    bytes_saved = excluded.bytes_saved,
                    client_ip = excluded.client_ip,
                    upstream_proxy = excluded.upstream_proxy"
            ))
            .map_err(|e| e.to_string())?;
        for (idx, entry) in logs.iter().enumerate() {
            let unique_id = format!("{}:{idx}", entry.id);
            let saved = i64::try_from(entry.bytes_saved).unwrap_or(i64::MAX);
            stmt.execute(params![
                unique_id,
                entry.timestamp,
                entry.method,
                entry.url,
                entry.host,
                entry.action,
                entry.category,
                entry.reason,
                saved,
                entry.client_ip,
                entry.upstream_proxy,
            ])
            .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub(super) fn load_logs_conn(conn: &Connection) -> Option<Vec<RequestLogEntry>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT id, timestamp, method, url, host, action, category, reason, bytes_saved, client_ip, upstream_proxy
             FROM \"{TBL_LOGS}\" ORDER BY rowid ASC"
        ))
        .ok()?;
    let rows = stmt
        .query_map([], |r| {
            let raw_id: String = r.get(0)?;
            let display_id = raw_id
                .rsplit_once(':')
                .map_or(raw_id.as_str(), |(base, _)| base)
                .to_string();
            let saved_raw: i64 = r.get(8)?;
            Ok(RequestLogEntry {
                id: display_id,
                timestamp: r.get(1)?,
                method: r.get(2)?,
                url: r.get(3)?,
                host: r.get(4)?,
                action: r.get(5)?,
                category: r.get(6)?,
                reason: r.get(7)?,
                bytes_saved: u64::try_from(saved_raw).unwrap_or(0),
                client_ip: r.get(9)?,
                upstream_proxy: r.get(10)?,
            })
        })
        .ok()?;
    let mut out = Vec::new();
    for item in rows.flatten() {
        out.push(item);
    }
    Some(out)
}

pub(super) fn save_proxies_conn(
    conn: &mut Connection,
    proxies: &[UpstreamProxy],
) -> Result<(), String> {
    for proxy in proxies {
        if proxy.id.trim().is_empty() || proxy.host.trim().is_empty() || proxy.port == 0 {
            return Err(format!(
                "Refusing to persist malformed proxy record (id='{}', host='{}', port={})",
                proxy.id, proxy.host, proxy.port
            ));
        }
    }
    let now = now_epoch_secs();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    tx.execute(&format!("DELETE FROM \"{TBL_PROXIES}\""), [])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(&format!(
                "INSERT INTO \"{TBL_PROXIES}\"
                 (id, name, host, port, country, weight, enabled, failure_count, success_count, proxy_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    host = excluded.host,
                    port = excluded.port,
                    country = excluded.country,
                    weight = excluded.weight,
                    enabled = excluded.enabled,
                    failure_count = excluded.failure_count,
                    success_count = excluded.success_count,
                    proxy_json = excluded.proxy_json,
                    updated_at = excluded.updated_at"
            ))
            .map_err(|e| e.to_string())?;
        for proxy in proxies {
            let proxy_json = serde_json::to_string(proxy).map_err(|e| e.to_string())?;
            stmt.execute(params![
                proxy.id,
                proxy.name,
                proxy.host,
                i64::from(proxy.port),
                proxy.country,
                i64::from(proxy.weight),
                i64::from(u8::from(proxy.enabled)),
                i64::from(proxy.failure_count),
                i64::try_from(proxy.success_count).unwrap_or(i64::MAX),
                proxy_json,
                now,
            ])
            .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub(super) fn upsert_proxy_conn(conn: &Connection, proxy: &UpstreamProxy) -> Result<(), String> {
    if proxy.id.trim().is_empty() || proxy.host.trim().is_empty() || proxy.port == 0 {
        return Err(format!(
            "Refusing to persist malformed proxy record (id='{}', host='{}', port={})",
            proxy.id, proxy.host, proxy.port
        ));
    }
    let now = now_epoch_secs();
    let proxy_json = serde_json::to_string(proxy).map_err(|e| e.to_string())?;
    conn.execute(
        &format!(
            "INSERT INTO \"{TBL_PROXIES}\"
             (id, name, host, port, country, weight, enabled, failure_count, success_count, proxy_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                host = excluded.host,
                port = excluded.port,
                country = excluded.country,
                weight = excluded.weight,
                enabled = excluded.enabled,
                failure_count = excluded.failure_count,
                success_count = excluded.success_count,
                proxy_json = excluded.proxy_json,
                updated_at = excluded.updated_at"
        ),
        params![
            proxy.id,
            proxy.name,
            proxy.host,
            i64::from(proxy.port),
            proxy.country,
            i64::from(proxy.weight),
            i64::from(u8::from(proxy.enabled)),
            i64::from(proxy.failure_count),
            i64::try_from(proxy.success_count).unwrap_or(i64::MAX),
            proxy_json,
            now,
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn delete_proxy_conn(conn: &Connection, id: &str) -> Result<(), String> {
    conn.execute(
        &format!("DELETE FROM \"{TBL_PROXIES}\" WHERE id = ?1"),
        params![id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn save_proxy_health_conn(
    conn: &mut Connection,
    proxies: &[UpstreamProxy],
) -> Result<(), String> {
    let now = now_epoch_secs();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(&format!(
                "UPDATE \"{TBL_PROXIES}\"
                 SET enabled = ?2,
                     failure_count = ?3,
                     success_count = ?4,
                     proxy_json = ?5,
                     updated_at = ?6
                 WHERE id = ?1
                   AND (enabled != ?2 OR failure_count != ?3 OR success_count != ?4 OR proxy_json != ?5)"
            ))
            .map_err(|e| e.to_string())?;
        for proxy in proxies {
            let proxy_json = serde_json::to_string(proxy).map_err(|e| e.to_string())?;
            stmt.execute(params![
                proxy.id,
                i64::from(u8::from(proxy.enabled)),
                i64::from(proxy.failure_count),
                i64::try_from(proxy.success_count).unwrap_or(i64::MAX),
                proxy_json,
                now,
            ])
            .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub(super) fn load_proxies_conn(conn: &Connection) -> Vec<UpstreamProxy> {
    let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT proxy_json FROM \"{TBL_PROXIES}\" ORDER BY rowid ASC"
    )) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw in rows.flatten() {
        if let Ok(mut proxy) = serde_json::from_str::<UpstreamProxy>(&raw) {
            if let Some(ref auth) = proxy.auth {
                let legacy_id = format!("{}:{}", proxy.host, proxy.port);
                if proxy.id == legacy_id {
                    proxy.id = format!("{}:{}:{}", proxy.host, proxy.port, auth.username);
                }
            }
            out.push(proxy);
        }
    }
    out
}

pub(super) fn save_rules_conn(conn: &mut Connection, rules: &[Rule]) -> Result<(), String> {
    let now = now_epoch_secs();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    tx.execute(&format!("DELETE FROM \"{TBL_RULES}\""), [])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(&format!(
                "INSERT INTO \"{TBL_RULES}\"
                 (id, pattern, action, category, enabled, rule_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                    pattern = excluded.pattern,
                    action = excluded.action,
                    category = excluded.category,
                    enabled = excluded.enabled,
                    rule_json = excluded.rule_json,
                    updated_at = excluded.updated_at"
            ))
            .map_err(|e| e.to_string())?;
        for rule in rules {
            let rule_json = serde_json::to_string(rule).map_err(|e| e.to_string())?;
            let cat_str = serde_json::to_string(&rule.category)
                .unwrap_or_else(|_| "\"Custom\"".to_string())
                .trim_matches('"')
                .to_string();
            stmt.execute(params![
                rule.id,
                rule.pattern,
                rule_action_label(&rule.action),
                cat_str,
                i64::from(u8::from(rule.enabled)),
                rule_json,
                now,
            ])
            .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub(super) fn load_rules_conn(conn: &Connection) -> Vec<Rule> {
    let tombstoned: std::collections::HashSet<String> =
        load_setting_conn::<Vec<String>>(conn, "tombstoned_builtin_rules")
            .unwrap_or_default()
            .into_iter()
            .collect();
    let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT rule_json FROM \"{TBL_RULES}\" ORDER BY rowid ASC"
    )) else {
        let mut out = Vec::new();
        super::super::merge_builtin_rules_with_tombstones(&mut out, &tombstoned);
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
        let mut out = Vec::new();
        super::super::merge_builtin_rules_with_tombstones(&mut out, &tombstoned);
        return out;
    };
    let mut out = Vec::new();
    for raw in rows.flatten() {
        if let Ok(rule) = serde_json::from_str::<Rule>(&raw) {
            out.push(rule);
        }
    }
    super::super::merge_builtin_rules_with_tombstones(&mut out, &tombstoned);
    out
}

pub(super) fn save_setting_conn<T: serde::Serialize>(
    conn: &Connection,
    key: &str,
    value: &T,
) -> Result<(), String> {
    let value_json = serde_json::to_string(value).map_err(|e| e.to_string())?;
    conn.execute(
        &format!(
            "INSERT INTO \"{TBL_SETTINGS}\" (key, value_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at = excluded.updated_at"
        ),
        params![key, value_json, now_epoch_secs()],
    )
    .map_err(|e| format!("Failed to save setting '{key}' to gateway.db: {e}"))?;
    Ok(())
}

pub(super) fn load_setting_conn<T: serde::de::DeserializeOwned>(
    conn: &Connection,
    key: &str,
) -> Option<T> {
    let raw: Option<String> = conn
        .query_row(
            &format!("SELECT value_json FROM \"{TBL_SETTINGS}\" WHERE key = ?1"),
            params![key],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    raw.and_then(|s| serde_json::from_str::<T>(&s).ok())
}

pub(super) fn load_default_route_setting(conn: &Connection) -> DefaultRoute {
    load_setting_conn(conn, "default_route").unwrap_or_default()
}

pub(super) fn load_cache_config_setting(conn: &Connection) -> HttpCacheConfig {
    load_setting_conn(conn, "http_cache_config").unwrap_or_default()
}

pub(super) fn bump_setting_epoch(conn: &Connection, key: &str) -> Result<(), String> {
    conn.execute(
        &format!(
            "INSERT INTO \"{TBL_SETTINGS}\" (key, value_json, updated_at)
             VALUES (?1, '1', ?2)
             ON CONFLICT(key) DO UPDATE SET
                value_json = CAST(COALESCE(CAST(value_json AS INTEGER), 0) + 1 AS TEXT),
                updated_at = excluded.updated_at"
        ),
        params![key, now_epoch_secs()],
    )
    .map_err(|e| format!("Failed to bump epoch '{key}': {e}"))?;
    Ok(())
}

pub(super) fn load_state_epochs_conn(conn: &Connection) -> (u64, u64) {
    let rules_epoch = conn
        .query_row(
            &format!("SELECT CAST(value_json AS INTEGER) FROM \"{TBL_SETTINGS}\" WHERE key = 'rules_epoch'"),
            [],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    let cache_epoch = conn
        .query_row(
            &format!("SELECT CAST(value_json AS INTEGER) FROM \"{TBL_SETTINGS}\" WHERE key = 'cache_epoch'"),
            [],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    (rules_epoch, cache_epoch)
}
