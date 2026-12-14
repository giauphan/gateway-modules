//! `StoragePort` implementation for `SqliteStorageAdapter`.

use super::SqliteStorageAdapter;
use crate::domain::{IdempotencyRecord, ModuleConfig, NormalizedCandidate};
use crate::ports::StoragePort;
use crate::storage::merge::merge_candidate_entry;
use crate::storage::reservation::{compute_lease_expiry, current_epoch_seconds};
use rusqlite::{params, TransactionBehavior};
use std::collections::HashMap;

impl StoragePort for SqliteStorageAdapter {
    fn try_is_consumed(&self, candidate_id: &str) -> Result<bool, String> {
        SqliteStorageAdapter::try_is_consumed(self, candidate_id)
    }

    fn is_consumed(&self, candidate_id: &str) -> bool {
        match self.try_is_consumed(candidate_id) {
            Ok(consumed) => consumed,
            Err(e) => {
                eprintln!("[daily-news] Storage error: query failed in is_consumed for '{candidate_id}': {e}. Enforcing fail-closed publish safety.");
                true // Fail closed against duplicate publishing on database query error
            }
        }
    }

    fn register_idempotency_key(
        &self,
        key: &str,
        candidate_id: &str,
        action: &str,
    ) -> Result<bool, String> {
        SqliteStorageAdapter::register_idempotency_key(self, key, candidate_id, action)
    }

    fn check_idempotency_key(&self, key: &str) -> Result<Option<IdempotencyRecord>, String> {
        SqliteStorageAdapter::check_idempotency_key(self, key)
    }

    fn mark_consumed(&self, candidate_ids: &[String]) -> Result<usize, String> {
        let mut conn = self.conn.lock().map_err(|_| "Poisoned SQLite lock")?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("Failed to start transaction: {e}"))?;
        let now = (current_epoch_seconds().min(i64::MAX as u64)) as i64;

        let mut inserted = 0;
        for cid in candidate_ids {
            let rows = tx
                .execute(
                    "INSERT OR IGNORE INTO consumed (candidate_id, consumed_at) VALUES (?, ?)",
                    params![cid, now],
                )
                .map_err(|e| format!("Failed to mark consumed for candidate '{cid}': {e}"))?;
            inserted += rows;
        }
        tx.commit()
            .map_err(|e| format!("Failed to commit mark_consumed: {e}"))?;
        Ok(inserted)
    }

    fn consumed_count(&self) -> usize {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "[daily-news] Storage error: SQLite lock poisoned in consumed_count: {e}"
                );
                return 0;
            }
        };
        let count: Result<i64, _> = conn.query_row(
            "SELECT count(*) FROM (
                SELECT candidate_id FROM consumed
                UNION
                SELECT candidate_id FROM reservations WHERE status = 'PUBLISHED'
            )",
            [],
            |r| r.get(0),
        );
        match count {
            Ok(c) => usize::try_from(c).unwrap_or(0),
            Err(e) => {
                eprintln!("[daily-news] Storage error: query failed in consumed_count: {e}");
                0
            }
        }
    }

    fn load_config(&self) -> ModuleConfig {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return ModuleConfig::default(),
        };
        let json_res: Result<String, _> = conn.query_row(
            "SELECT json_val FROM config WHERE key = 'active'",
            [],
            |r| r.get(0),
        );
        if let Ok(json) = json_res {
            serde_json::from_str(&json).unwrap_or_default()
        } else {
            ModuleConfig::default()
        }
    }

    fn save_config(&self, config: &ModuleConfig) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "Poisoned SQLite lock")?;
        let json = serde_json::to_string_pretty(config)
            .map_err(|e| format!("Failed to serialize config: {e}"))?;
        conn.execute(
            "INSERT OR REPLACE INTO config (key, json_val) VALUES ('active', ?)",
            params![json],
        )
        .map_err(|e| format!("Failed to save config in SQLite: {e}"))?;
        Ok(())
    }

    fn cache_candidates(&self, candidates: &[NormalizedCandidate]) {
        if let Err(e) = self.save_candidates(candidates) {
            eprintln!("[daily-news] Error caching candidates in SQLite: {e}");
        }
    }

    fn get_cached_candidates(&self) -> Vec<NormalizedCandidate> {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let mut stmt =
            match conn.prepare("SELECT json_val FROM candidates ORDER BY updated_at DESC") {
                Ok(s) => s,
                Err(_) => return Vec::new(),
            };
        let rows = stmt.query_map([], |row| {
            let json: String = row.get(0)?;
            Ok(json)
        });
        let mut result = Vec::new();
        if let Ok(iter) = rows {
            for row in iter.flatten() {
                if let Ok(cand) = serde_json::from_str::<NormalizedCandidate>(&row) {
                    result.push(cand);
                }
            }
        }
        result
    }

    fn upsert_candidates(&self, candidates: &[NormalizedCandidate]) {
        if let Err(e) = self.save_candidates(candidates) {
            eprintln!("[daily-news] Error upserting candidates in SQLite: {e}");
        }
    }

    fn save_candidates(&self, candidates: &[NormalizedCandidate]) -> Result<usize, String> {
        if candidates.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.lock().map_err(|_| "Poisoned SQLite lock")?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("Failed to start save transaction: {e}"))?;
        let now = (current_epoch_seconds().min(i64::MAX as u64)) as i64;

        let mut existing_map: HashMap<String, NormalizedCandidate> =
            HashMap::with_capacity(candidates.len());
        for chunk in candidates.chunks(100) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT candidate_id, json_val FROM candidates WHERE candidate_id IN ({placeholders})"
            );
            let mut select_stmt = tx
                .prepare(&sql)
                .map_err(|e| format!("Failed to prepare batch candidate lookup: {e}"))?;
            let id_params: Vec<&dyn rusqlite::ToSql> = chunk
                .iter()
                .map(|c| &c.candidate_id as &dyn rusqlite::ToSql)
                .collect();
            let rows = select_stmt
                .query_map(id_params.as_slice(), |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| format!("Failed to batch-load candidates: {e}"))?;
            for row in rows.flatten() {
                if let Ok(parsed) = serde_json::from_str::<NormalizedCandidate>(&row.1) {
                    existing_map.insert(row.0, parsed);
                }
            }
        }

        let mut upsert_stmt = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO candidates (candidate_id, json_val, updated_at) VALUES (?, ?, ?)",
            )
            .map_err(|e| format!("Failed to prepare candidate upsert: {e}"))?;

        let mut saved = 0;
        for c in candidates {
            let merged = if let Some(mut ex) = existing_map.remove(&c.candidate_id) {
                merge_candidate_entry(&mut ex, c);
                existing_map.insert(c.candidate_id.clone(), ex.clone());
                ex
            } else {
                existing_map.insert(c.candidate_id.clone(), c.clone());
                c.clone()
            };

            let json = serde_json::to_string(&merged)
                .map_err(|e| format!("Failed to serialize candidate: {e}"))?;
            upsert_stmt
                .execute(params![merged.candidate_id, json, now])
                .map_err(|e| format!("Failed to upsert candidate {}: {e}", merged.candidate_id))?;
            saved += 1;
        }
        drop(upsert_stmt);

        tx.commit()
            .map_err(|e| format!("Failed to commit candidates: {e}"))?;
        Ok(saved)
    }

    fn get_candidate(&self, candidate_id: &str) -> Option<NormalizedCandidate> {
        let conn = self.conn.lock().ok()?;
        let json_res: Result<String, _> = conn.query_row(
            "SELECT json_val FROM candidates WHERE candidate_id = ?",
            params![candidate_id],
            |r| r.get(0),
        );
        let json = json_res.ok()?;
        serde_json::from_str(&json).ok()
    }

    fn reserve_handoff(
        &self,
        candidate_id: &str,
        lease_seconds: u64,
        worker_id: &str,
    ) -> Result<String, String> {
        let mut conn = self.conn.lock().map_err(|_| "Poisoned SQLite lock")?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("Failed to start reservation transaction: {e}"))?;

        // 1. Verify candidate exists
        let exists: i64 = tx
            .query_row(
                "SELECT count(*) FROM candidates WHERE candidate_id = ?",
                params![candidate_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed to query candidate existence: {e}"))?;
        if exists == 0 {
            return Err(format!("Candidate '{candidate_id}' does not exist"));
        }

        // 2. Verify candidate is not consumed
        let is_consumed: i64 = tx
            .query_row(
                "SELECT count(*) FROM consumed WHERE candidate_id = ?",
                params![candidate_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed to query consumed status: {e}"))?;
        if is_consumed > 0 {
            return Err(format!("Candidate '{candidate_id}' is already consumed"));
        }

        let now = current_epoch_seconds();

        // 3. Check existing reservation
        let existing: Result<(String, String, u64), _> = tx.query_row(
            "SELECT status, worker_id, expires_at FROM reservations WHERE candidate_id = ?",
            params![candidate_id],
            |r| {
                let raw_exp = r.get::<_, i64>(2)?;
                Ok((r.get(0)?, r.get(1)?, u64::try_from(raw_exp).unwrap_or(0)))
            },
        );

        if let Ok((status, owner, expires_at)) = existing {
            if status == "PUBLISHED" {
                return Err(format!("Candidate '{candidate_id}' is already PUBLISHED"));
            }
            if status == "RESERVED" && now < expires_at {
                return Err(format!(
                    "Candidate '{candidate_id}' is actively reserved by worker '{owner}' until {expires_at}"
                ));
            }
        }

        let token = format!("claim_{}_{}", uuid::Uuid::new_v4(), candidate_id);
        let token_hash = crate::url::compute_sha256(&token);
        let res_id = format!("res_{}", uuid::Uuid::new_v4());
        let created_at = crate::date::current_utc_timestamp();
        let expires_at = compute_lease_expiry(now, lease_seconds);

        tx.execute(
            "INSERT OR REPLACE INTO reservations (candidate_id, reservation_id, token_hash, worker_id, status, created_at, expires_at)
             VALUES (?, ?, ?, ?, 'RESERVED', ?, ?)",
            params![
                candidate_id,
                res_id,
                token_hash,
                worker_id,
                created_at,
                expires_at as i64,
            ],
        ).map_err(|e| format!("Failed to record reservation in SQLite: {e}"))?;

        tx.commit()
            .map_err(|e| format!("Failed to commit reservation: {e}"))?;
        Ok(token)
    }

    fn commit_consumed_with_idempotency(
        &self,
        candidate_id: &str,
        token: &str,
        idempotency_key: Option<&str>,
    ) -> Result<bool, String> {
        let normalized_key = match idempotency_key {
            Some(k) => {
                let tr = k.trim();
                if tr.is_empty() {
                    return Err("Idempotency key cannot be empty".to_string());
                }
                Some(tr)
            }
            None => None,
        };

        let mut conn = self.conn.lock().map_err(|_| "Poisoned SQLite lock")?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("Failed to start commit transaction: {e}"))?;

        let mut replay_matched = false;
        if let Some(key) = normalized_key {
            let existing: Result<(String, String), _> = tx.query_row(
                "SELECT candidate_id, action FROM idempotency_keys WHERE key = ?",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            );
            if let Ok((reg_cid, reg_action)) = existing {
                if reg_cid == candidate_id && reg_action == "commit_handoff" {
                    replay_matched = true;
                } else if reg_cid == candidate_id {
                    return Err(format!(
                        "Idempotency key '{key}' already registered for action '{reg_action}', cannot reuse for commit_handoff"
                    ));
                } else {
                    return Err(format!(
                        "Idempotency key '{key}' already registered for candidate '{reg_cid}', cannot reuse for '{candidate_id}'"
                    ));
                }
            }
        }

        let res_info: Result<(String, String, u64), _> = tx.query_row(
            "SELECT token_hash, status, expires_at FROM reservations WHERE candidate_id = ?",
            params![candidate_id],
            |r| {
                let raw_exp = r.get::<_, i64>(2)?;
                Ok((r.get(0)?, r.get(1)?, u64::try_from(raw_exp).unwrap_or(0)))
            },
        );

        let (stored_token_hash, status, expires_at) = match res_info {
            Ok(info) => info,
            Err(_) => {
                return Err(format!(
                    "No reservation found for candidate '{candidate_id}'"
                ))
            }
        };

        let token_hash = crate::url::compute_sha256(token);
        if stored_token_hash != token_hash {
            return Err(format!(
                "Invalid reservation token for candidate '{candidate_id}'"
            ));
        }

        if replay_matched && status == "PUBLISHED" {
            return Ok(true);
        }

        let now = current_epoch_seconds();
        let now_i64 = (now.min(i64::MAX as u64)) as i64;

        if status == "PUBLISHED" {
            if let Some(key) = normalized_key {
                tx.execute(
                    "INSERT OR IGNORE INTO idempotency_keys (key, candidate_id, action, created_at) VALUES (?, ?, 'commit_handoff', ?)",
                    params![key, candidate_id, now_i64],
                ).map_err(|e| format!("Failed to record idempotency key in SQLite: {e}"))?;
            }
            tx.commit()
                .map_err(|e| format!("Failed to commit idempotent transaction: {e}"))?;
            return Ok(true);
        }

        if now > expires_at {
            return Err(format!(
                "Reservation lease for candidate '{candidate_id}' has expired"
            ));
        }

        tx.execute(
            "UPDATE reservations SET status = 'PUBLISHED' WHERE candidate_id = ?",
            params![candidate_id],
        )
        .map_err(|e| format!("Failed to update reservation to PUBLISHED: {e}"))?;

        tx.execute(
            "INSERT OR IGNORE INTO consumed (candidate_id, consumed_at) VALUES (?, ?)",
            params![candidate_id, now_i64],
        )
        .map_err(|e| format!("Failed to mark candidate consumed in SQLite: {e}"))?;

        if let Some(key) = normalized_key {
            tx.execute(
                "INSERT OR REPLACE INTO idempotency_keys (key, candidate_id, action, created_at) VALUES (?, ?, 'commit_handoff', ?)",
                params![key, candidate_id, now_i64],
            ).map_err(|e| format!("Failed to record idempotency key in SQLite: {e}"))?;
        }

        tx.commit()
            .map_err(|e| format!("Failed to commit transaction: {e}"))?;
        Ok(true)
    }

    fn commit_consumed(&self, candidate_id: &str, token: &str) -> Result<bool, String> {
        self.commit_consumed_with_idempotency(candidate_id, token, None)
    }

    fn release_reservation(&self, candidate_id: &str, token: &str) -> Result<bool, String> {
        let mut conn = self.conn.lock().map_err(|_| "Poisoned SQLite lock")?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("Failed to start release transaction: {e}"))?;

        let res_info: Result<(String, String), _> = tx.query_row(
            "SELECT token_hash, status FROM reservations WHERE candidate_id = ?",
            params![candidate_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        );

        let (stored_token_hash, status) = match res_info {
            Ok(info) => info,
            Err(_) => {
                return Err(format!(
                    "No reservation found for candidate '{candidate_id}'"
                ))
            }
        };

        let token_hash = crate::url::compute_sha256(token);
        if stored_token_hash != token_hash {
            return Err(format!(
                "Invalid reservation token for candidate '{candidate_id}'"
            ));
        }

        if status == "PUBLISHED" {
            return Err(format!("Candidate '{candidate_id}' is already PUBLISHED"));
        }

        tx.execute(
            "DELETE FROM reservations WHERE candidate_id = ?",
            params![candidate_id],
        )
        .map_err(|e| format!("Failed to delete reservation in SQLite: {e}"))?;

        tx.execute(
            "DELETE FROM consumed WHERE candidate_id = ?",
            params![candidate_id],
        )
        .map_err(|e| format!("Failed to delete from consumed in SQLite: {e}"))?;

        tx.commit()
            .map_err(|e| format!("Failed to commit release: {e}"))?;
        Ok(true)
    }
}
