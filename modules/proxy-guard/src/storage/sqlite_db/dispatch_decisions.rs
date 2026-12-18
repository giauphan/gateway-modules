//! SQLite Persistence for Bounded Dispatch Decision Audit Logs (`mod_proxy_guard__dispatch_decisions`).
//!
//! Clean Architecture: Infrastructure / Persistence Layer (`storage::sqlite_db`).

use super::queries::now_epoch_secs;
use crate::domain::{DispatchDecisionEntry, MAX_DISPATCH_DECISIONS};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

pub(super) const TBL_DISPATCH_DECISIONS: &str = "mod_proxy_guard__dispatch_decisions";

pub(super) fn ensure_dispatch_decisions_table(conn: &Connection) -> Result<bool, String> {
    let exists = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            params![TBL_DISPATCH_DECISIONS],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        == 1;
    if exists {
        return Ok(false);
    }
    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS \"{TBL_DISPATCH_DECISIONS}\" (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_utc TEXT NOT NULL,
            provider TEXT NOT NULL,
            client_ip TEXT,
            session_id TEXT,
            requested_country TEXT NOT NULL,
            strategy TEXT NOT NULL,
            selected_proxy_id TEXT NOT NULL,
            selected_host TEXT NOT NULL,
            selected_country TEXT,
            product_tier TEXT NOT NULL,
            selection_tier TEXT NOT NULL,
            clean_score INTEGER NOT NULL,
            clean_static_available INTEGER NOT NULL,
            resi_avoided INTEGER NOT NULL,
            reason TEXT NOT NULL,
            decision_json TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pg_dispatch_decisions_provider_id
            ON \"{TBL_DISPATCH_DECISIONS}\" (provider, id DESC);"
    ))
    .map_err(|e| format!("Failed to create {TBL_DISPATCH_DECISIONS}: {e}"))?;
    Ok(true)
}

pub(super) fn dispatch_decisions_schema_json() -> Value {
    json!([
        {"name": "id", "type": "INTEGER", "primary_key": true, "not_null": true},
        {"name": "timestamp_utc", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "provider", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "client_ip", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "session_id", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "requested_country", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "strategy", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "selected_proxy_id", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "selected_host", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "selected_country", "type": "TEXT", "primary_key": false, "not_null": false},
        {"name": "product_tier", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "selection_tier", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "clean_score", "type": "INTEGER", "primary_key": false, "not_null": true},
        {"name": "clean_static_available", "type": "INTEGER", "primary_key": false, "not_null": true},
        {"name": "resi_avoided", "type": "INTEGER", "primary_key": false, "not_null": true},
        {"name": "reason", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "decision_json", "type": "TEXT", "primary_key": false, "not_null": true},
        {"name": "created_at", "type": "INTEGER", "primary_key": false, "not_null": true}
    ])
}

pub(super) fn append_dispatch_decision_conn(
    conn: &Connection,
    entry: &DispatchDecisionEntry,
) -> Result<(), String> {
    let decision_json = serde_json::to_string(entry).map_err(|e| e.to_string())?;
    conn.execute(
        &format!(
            "INSERT INTO \"{TBL_DISPATCH_DECISIONS}\" (
                timestamp_utc, provider, client_ip, session_id, requested_country,
                strategy, selected_proxy_id, selected_host, selected_country,
                product_tier, selection_tier, clean_score, clean_static_available,
                resi_avoided, reason, decision_json, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)"
        ),
        params![
            entry.timestamp_utc,
            entry.provider,
            entry.client_ip,
            entry.session_id,
            entry.requested_country,
            entry.strategy,
            entry.selected_proxy_id,
            entry.selected_host,
            entry.selected_country,
            entry.product_tier,
            entry.selection_tier,
            i64::from(entry.clean_score),
            i64::try_from(entry.clean_static_available).unwrap_or(i64::MAX),
            i64::from(u8::from(entry.resi_avoided)),
            entry.reason,
            decision_json,
            now_epoch_secs(),
        ],
    )
    .map_err(|e| format!("Failed to insert dispatch decision: {e}"))?;

    let retain_offset = i64::try_from(MAX_DISPATCH_DECISIONS).unwrap_or(200);
    conn.execute(
        &format!(
            "DELETE FROM \"{TBL_DISPATCH_DECISIONS}\"
             WHERE id <= COALESCE(
                 (SELECT id FROM \"{TBL_DISPATCH_DECISIONS}\" ORDER BY id DESC LIMIT 1 OFFSET ?1),
                 0
             )"
        ),
        params![retain_offset],
    )
    .map_err(|e| format!("Failed to prune dispatch decisions ring buffer: {e}"))?;
    Ok(())
}

pub(super) fn load_dispatch_decisions_conn(
    conn: &Connection,
    provider: Option<&str>,
    limit: usize,
) -> Vec<DispatchDecisionEntry> {
    let cap = i64::try_from(limit.clamp(1, MAX_DISPATCH_DECISIONS)).unwrap_or(200);
    let norm_prov = provider
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if let Some(prov) = norm_prov {
        let sql = format!(
            "SELECT decision_json FROM \"{TBL_DISPATCH_DECISIONS}\"
             WHERE LOWER(provider) = ?1
             ORDER BY id DESC LIMIT ?2"
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![prov, cap], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.flatten()
            .filter_map(|raw| serde_json::from_str::<DispatchDecisionEntry>(&raw).ok())
            .collect()
    } else {
        let sql = format!(
            "SELECT decision_json FROM \"{TBL_DISPATCH_DECISIONS}\"
             ORDER BY id DESC LIMIT ?1"
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![cap], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.flatten()
            .filter_map(|raw| serde_json::from_str::<DispatchDecisionEntry>(&raw).ok())
            .collect()
    }
}
