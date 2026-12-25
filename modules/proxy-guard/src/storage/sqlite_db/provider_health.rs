//! SQLite Persistence for Per-Provider Health & LRU Lease State (`mod_proxy_guard__provider_health`).
//!
//! Clean Architecture: Infrastructure / Persistence Layer (`storage::sqlite_db`).

use super::queries::TBL_PROVIDER_HEALTH;
use crate::domain::ProviderHealthRecord;
use rusqlite::{params, Connection, TransactionBehavior};

const MAX_LOADED_PROVIDER_HEALTH_ROWS: usize = 8192;
const EPHEMERAL_SESSION_RETENTION_SECS: i64 = 7200;

pub(super) fn load_provider_health_conn(conn: &Connection) -> Vec<ProviderHealthRecord> {
    let sql = format!(
        "SELECT proxy_id, provider, success_count, failure_count, cooldown_until, last_leased_seq, lease_count, updated_at
         FROM \"{TBL_PROVIDER_HEALTH}\"
         ORDER BY updated_at DESC
         LIMIT {MAX_LOADED_PROVIDER_HEALTH_ROWS}"
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| {
        let success_i: i64 = r.get(2)?;
        let failure_i: i64 = r.get(3)?;
        let cooldown_i: Option<i64> = r.get(4)?;
        let seq_i: i64 = r.get(5)?;
        let lease_i: i64 = r.get(6)?;
        let updated_i: i64 = r.get(7)?;
        Ok(ProviderHealthRecord {
            proxy_id: r.get(0)?,
            provider: r.get(1)?,
            success_count: u64::try_from(success_i.max(0)).unwrap_or(0),
            failure_count: u32::try_from(failure_i.max(0)).unwrap_or(u32::MAX),
            cooldown_until_epoch_secs: cooldown_i.and_then(|v| u64::try_from(v).ok()),
            last_leased_seq: u64::try_from(seq_i.max(0)).unwrap_or(0),
            lease_count: u64::try_from(lease_i.max(0)).unwrap_or(0),
            updated_at_epoch_secs: u64::try_from(updated_i.max(0)).unwrap_or(0),
        })
    }) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

pub(super) fn save_provider_health_conn(
    conn: &mut Connection,
    records: &[ProviderHealthRecord],
) -> Result<(), String> {
    if records.is_empty() {
        return Ok(());
    }
    let now_i = super::queries::now_epoch_secs();
    let stale_cutoff = now_i.saturating_sub(EPHEMERAL_SESSION_RETENTION_SECS);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("Failed to begin immediate provider_health tx: {e}"))?;
    {
        let sql = format!(
            "INSERT INTO \"{TBL_PROVIDER_HEALTH}\" (proxy_id, provider, success_count, failure_count, cooldown_until, last_leased_seq, lease_count, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(proxy_id, provider) DO UPDATE SET
                success_count = CASE WHEN excluded.updated_at >= \"{TBL_PROVIDER_HEALTH}\".updated_at THEN excluded.success_count ELSE \"{TBL_PROVIDER_HEALTH}\".success_count END,
                failure_count = CASE WHEN excluded.updated_at >= \"{TBL_PROVIDER_HEALTH}\".updated_at THEN excluded.failure_count ELSE \"{TBL_PROVIDER_HEALTH}\".failure_count END,
                cooldown_until = CASE WHEN excluded.updated_at >= \"{TBL_PROVIDER_HEALTH}\".updated_at THEN excluded.cooldown_until ELSE \"{TBL_PROVIDER_HEALTH}\".cooldown_until END,
                last_leased_seq = MAX(\"{TBL_PROVIDER_HEALTH}\".last_leased_seq, excluded.last_leased_seq),
                lease_count = MAX(\"{TBL_PROVIDER_HEALTH}\".lease_count, excluded.lease_count),
                updated_at = MAX(\"{TBL_PROVIDER_HEALTH}\".updated_at, excluded.updated_at)"
        );
        let mut stmt = tx
            .prepare(&sql)
            .map_err(|e| format!("Failed to prepare provider_health upsert: {e}"))?;
        for rec in records {
            let cooldown_i = rec
                .cooldown_until_epoch_secs
                .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
            stmt.execute(params![
                rec.proxy_id,
                rec.provider,
                i64::try_from(rec.success_count).unwrap_or(i64::MAX),
                i64::from(rec.failure_count),
                cooldown_i,
                i64::try_from(rec.last_leased_seq).unwrap_or(i64::MAX),
                i64::try_from(rec.lease_count).unwrap_or(i64::MAX),
                i64::try_from(rec.updated_at_epoch_secs).unwrap_or(i64::MAX),
            ])
            .map_err(|e| format!("Failed to upsert provider_health: {e}"))?;
        }
        let prune_sql = format!(
            "DELETE FROM \"{TBL_PROVIDER_HEALTH}\"
             WHERE updated_at < ?1
               AND (cooldown_until IS NULL OR cooldown_until < ?2)
               AND (proxy_id LIKE '%-session-%' OR proxy_id LIKE '%-sessid-%')"
        );
        let _ = tx.execute(&prune_sql, params![stale_cutoff, now_i]);
    }
    tx.commit()
        .map_err(|e| format!("Failed to commit provider_health tx: {e}"))
}

pub(super) fn clear_provider_cooldowns_conn(conn: &Connection) -> Result<(), String> {
    conn.execute(
        &format!(
            "UPDATE \"{TBL_PROVIDER_HEALTH}\" SET cooldown_until = NULL, failure_count = 0, updated_at = ?1"
        ),
        params![super::queries::now_epoch_secs()],
    )
    .map_err(|e| format!("Failed to clear provider_health cooldowns: {e}"))?;
    Ok(())
}
