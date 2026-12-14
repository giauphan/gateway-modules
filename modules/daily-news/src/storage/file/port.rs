//! `StoragePort` implementation for `FileStorageAdapter`.

use super::{
    is_consumed_in_file, is_reserved_in_file, remove_from_consumed_file,
    validate_reservation_release, write_reservations_file, CommitJournalEntry, FileStorageAdapter,
};
use crate::domain::{IdempotencyRecord, ModuleConfig, NormalizedCandidate, ReservationStatus};
use crate::ports::StoragePort;
use crate::storage::merge::{merge_candidate_entry, trim_candidate_cache};
use crate::storage::reservation;
use std::collections::HashSet;
use std::fs;

impl StoragePort for FileStorageAdapter {
    fn is_consumed(&self, candidate_id: &str) -> bool {
        self.inner.is_consumed(candidate_id)
            || is_consumed_in_file(&self.state_dir.join("consumed.json"), candidate_id)
            || is_reserved_in_file(&self.state_dir.join("reservations.json"), candidate_id)
    }

    fn mark_consumed(&self, candidate_ids: &[String]) -> Result<usize, String> {
        self.with_lock(|| {
            let consumed_path = self.state_dir.join("consumed.json");
            let mut proposed = if consumed_path.is_file() {
                fs::read_to_string(&consumed_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
                    .map(|v| v.into_iter().collect::<HashSet<String>>())
                    .unwrap_or_else(|| {
                        self.inner
                            .consumed
                            .read()
                            .map(|g| g.clone())
                            .unwrap_or_default()
                    })
            } else {
                self.inner
                    .consumed
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default()
            };

            let mut count = 0;
            for id in candidate_ids {
                if proposed.insert(id.clone()) {
                    count += 1;
                }
            }

            if count == 0 {
                return Ok(0);
            }

            let unique_id = uuid::Uuid::new_v4();
            let tmp_path = self.state_dir.join(format!("consumed.{unique_id}.tmp"));
            let list: Vec<String> = proposed.iter().cloned().collect();
            let json = serde_json::to_string_pretty(&list)
                .map_err(|e| format!("Failed to serialize consumed IDs: {e}"))?;

            fs::write(&tmp_path, json).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("Failed to write consumed IDs to {tmp_path:?}: {e}")
            })?;

            fs::rename(&tmp_path, &consumed_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("Failed to finalize consumed state to {consumed_path:?}: {e}")
            })?;

            let mut guard = self
                .inner
                .consumed
                .write()
                .map_err(|e| format!("Lock error updating consumed IDs: {e}"))?;
            *guard = proposed;

            Ok(count)
        })
    }

    fn reserve_handoff(
        &self,
        candidate_id: &str,
        lease_seconds: u64,
        worker_id: &str,
    ) -> Result<String, String> {
        self.with_lock(|| {
            let consumed_path = self.state_dir.join("consumed.json");
            let consumed_set: HashSet<String> = if consumed_path.is_file() {
                fs::read_to_string(&consumed_path)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default()
            } else {
                self.inner
                    .consumed
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default()
            };

            let mut reservations = self.load_reservations_map();
            let now = reservation::current_epoch_seconds();
            let is_consumed = consumed_set.contains(candidate_id);

            reservation::check_reservation_claimable(
                reservations.get(candidate_id),
                candidate_id,
                is_consumed,
                now,
            )?;
            let (token, reservation) = reservation::create_handoff_reservation(
                candidate_id,
                worker_id,
                lease_seconds,
                now,
            );
            reservations.insert(candidate_id.to_string(), reservation);

            write_reservations_file(&self.state_dir, &reservations)?;

            if let Ok(mut guard) = self.inner.reservations.write() {
                *guard = reservations;
            }

            Ok(token)
        })
    }

    fn release_reservation(&self, candidate_id: &str, token: &str) -> Result<bool, String> {
        self.with_lock(|| {
            let mut reservations = self.load_reservations_map();
            let res = reservations
                .get(candidate_id)
                .ok_or_else(|| format!("No reservation found for candidate '{candidate_id}'"))?;

            validate_reservation_release(res, candidate_id, token)?;
            reservations.remove(candidate_id);

            write_reservations_file(&self.state_dir, &reservations)?;
            remove_from_consumed_file(&self.state_dir, candidate_id);

            if let Ok(mut guard) = self.inner.reservations.write() {
                *guard = reservations;
            }
            if let Ok(mut guard) = self.inner.consumed.write() {
                guard.remove(candidate_id);
            }

            Ok(true)
        })
    }

    fn commit_consumed_with_idempotency(
        &self,
        candidate_id: &str,
        token: &str,
        idempotency_key: Option<&str>,
    ) -> Result<bool, String> {
        let idempotency_key = match idempotency_key {
            Some(k) => Some(reservation::normalize_idempotency_key(k)?),
            None => None,
        };
        self.with_lock(|| {
            let mut idemp_records = self.load_idempotency_map()?;
            let mut replay_matched = false;
            if let Some(key) = idempotency_key {
                if let Some(record) = idemp_records.get(key) {
                    if record.candidate_id == candidate_id && record.action == "commit_handoff" {
                        replay_matched = true;
                    } else if record.candidate_id == candidate_id {
                        return Err(format!(
                            "Idempotency key '{key}' already registered for action '{}', cannot reuse for commit_handoff",
                            record.action
                        ));
                    } else {
                        return Err(format!(
                            "Idempotency key '{key}' already registered for candidate '{}', cannot reuse for '{candidate_id}'",
                            record.candidate_id
                        ));
                    }
                }
            }

            let mut reservations = self.load_reservations_map();
            let res = reservations
                .get_mut(candidate_id)
                .ok_or_else(|| format!("No reservation found for candidate '{candidate_id}'"))?;

            let now = reservation::current_epoch_seconds();
            if reservation::validate_reservation_commit(res, candidate_id, token, now)? {
                if replay_matched {
                    return Ok(true);
                }
                if let Some(key) = idempotency_key {
                    idemp_records.insert(
                        key.to_string(),
                        IdempotencyRecord {
                            candidate_id: candidate_id.to_string(),
                            action: "commit_handoff".to_string(),
                        },
                    );
                    let _ = self.write_idempotency_file(&idemp_records);
                }
                return Ok(true);
            }

            res.status = ReservationStatus::Published;

            // Step 1: Write journal entry atomically (Point of Commit)
            let journal_entry = CommitJournalEntry {
                candidate_id: candidate_id.to_string(),
                published_reservation: res.clone(),
                timestamp: now,
            };
            let unique_id = uuid::Uuid::new_v4();
            let journal_path = self.state_dir.join("commit_tx.journal");
            let tmp_journal = self.state_dir.join(format!("commit.{unique_id}.tmp"));
            let journal_json = serde_json::to_string_pretty(&journal_entry)
                .map_err(|e| format!("Failed to serialize commit journal: {e}"))?;
            fs::write(&tmp_journal, journal_json).map_err(|e| {
                let _ = fs::remove_file(&tmp_journal);
                format!("Failed to write commit journal: {e}")
            })?;
            fs::rename(&tmp_journal, &journal_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_journal);
                format!("Failed to finalize commit journal: {e}")
            })?;

            // Step 2: Write reservations.json
            write_reservations_file(&self.state_dir, &reservations)?;

            // Step 3: Write consumed.json
            let consumed_path = self.state_dir.join("consumed.json");
            let mut consumed_set: HashSet<String> = if consumed_path.is_file() {
                fs::read_to_string(&consumed_path)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default()
            } else {
                self.inner.consumed.read().map(|g| g.clone()).unwrap_or_default()
            };
            consumed_set.insert(candidate_id.to_string());

            let tmp_c = self.state_dir.join(format!("consumed.{}.tmp", uuid::Uuid::new_v4()));
            let cj = serde_json::to_string_pretty(&consumed_set)
                .map_err(|e| format!("Failed to serialize consumed set: {e}"))?;
            fs::write(&tmp_c, cj).map_err(|e| {
                let _ = fs::remove_file(&tmp_c);
                format!("Failed to write consumed set to {tmp_c:?}: {e}")
            })?;
            fs::rename(&tmp_c, &consumed_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_c);
                format!("Failed to finalize consumed set to {consumed_path:?}: {e}")
            })?;

            // Step 4: Write idempotency if key provided
            if let Some(key) = idempotency_key {
                idemp_records.insert(
                    key.to_string(),
                    IdempotencyRecord {
                        candidate_id: candidate_id.to_string(),
                        action: "commit_handoff".to_string(),
                    },
                );
                self.write_idempotency_file(&idemp_records)?;
            }

            // Step 5: Transaction completed; remove journal
            let _ = fs::remove_file(&journal_path);

            if let Ok(mut guard) = self.inner.reservations.write() {
                *guard = reservations;
            }
            if let Ok(mut guard) = self.inner.consumed.write() {
                guard.insert(candidate_id.to_string());
            }

            Ok(true)
        })
    }

    fn commit_consumed(&self, candidate_id: &str, token: &str) -> Result<bool, String> {
        self.commit_consumed_with_idempotency(candidate_id, token, None)
    }

    fn consumed_count(&self) -> usize {
        self.inner.consumed_count()
    }

    fn load_config(&self) -> ModuleConfig {
        self.inner.load_config()
    }

    fn save_config(&self, config: &ModuleConfig) -> Result<(), String> {
        self.with_lock(|| {
            let json = serde_json::to_string_pretty(config)
                .map_err(|e| format!("Failed to serialize config: {e}"))?;
            let unique_id = uuid::Uuid::new_v4();
            let tmp_path = self.state_dir.join(format!("config.{unique_id}.tmp"));

            fs::write(&tmp_path, json).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("Failed to write config state to {tmp_path:?}: {e}")
            })?;

            fs::rename(&tmp_path, &self.config_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!(
                    "Failed to finalize config state to {:?}: {e}",
                    self.config_path
                )
            })?;

            self.inner.save_config(config)?;
            Ok(())
        })
    }

    fn upsert_candidates(&self, candidates: &[NormalizedCandidate]) {
        let _ = self.save_candidates(candidates);
    }

    fn cache_candidates(&self, candidates: &[NormalizedCandidate]) {
        let _ = self.save_candidates(candidates);
    }

    fn save_candidates(&self, candidates: &[NormalizedCandidate]) -> Result<usize, String> {
        self.with_lock(|| {
            let candidates_path = self.state_dir.join("candidates.json");
            let mut proposed = if candidates_path.is_file() {
                fs::read_to_string(&candidates_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Vec<NormalizedCandidate>>(&s).ok())
                    .unwrap_or_else(|| self.inner.get_cached_candidates())
            } else {
                self.inner.get_cached_candidates()
            };

            for incoming in candidates {
                if let Some(pos) = proposed
                    .iter()
                    .position(|c| c.candidate_id == incoming.candidate_id)
                {
                    merge_candidate_entry(&mut proposed[pos], incoming);
                } else {
                    proposed.push(incoming.clone());
                }
            }
            trim_candidate_cache(&mut proposed, 300);

            let unique_id = uuid::Uuid::new_v4();
            let tmp_path = self.state_dir.join(format!("candidates.{unique_id}.tmp"));
            let json = serde_json::to_string_pretty(&proposed)
                .map_err(|e| format!("Failed to serialize candidates: {e}"))?;

            fs::write(&tmp_path, json).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("Failed to write candidate state to {tmp_path:?}: {e}")
            })?;

            fs::rename(&tmp_path, &candidates_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("Failed to finalize candidate state to {candidates_path:?}: {e}")
            })?;

            if let Ok(mut guard) = self.inner.cached_candidates.write() {
                *guard = proposed;
            }

            Ok(candidates.len())
        })
    }

    fn get_cached_candidates(&self) -> Vec<NormalizedCandidate> {
        let cached = self.inner.get_cached_candidates();
        if !cached.is_empty() {
            return cached;
        }
        let candidates_path = self.state_dir.join("candidates.json");
        if candidates_path.is_file() {
            if let Ok(content) = fs::read_to_string(&candidates_path) {
                if let Ok(list) = serde_json::from_str::<Vec<NormalizedCandidate>>(&content) {
                    if let Ok(mut guard) = self.inner.cached_candidates.write() {
                        *guard = list.clone();
                    }
                    return list;
                }
            }
        }
        cached
    }

    fn register_idempotency_key(
        &self,
        key: &str,
        candidate_id: &str,
        action: &str,
    ) -> Result<bool, String> {
        let key = reservation::normalize_idempotency_key(key)?;
        self.with_lock(|| {
            let mut records = self.load_idempotency_map()?;
            if records.contains_key(key) {
                return Ok(false);
            }
            records.insert(
                key.to_string(),
                IdempotencyRecord {
                    candidate_id: candidate_id.to_string(),
                    action: action.to_string(),
                },
            );
            self.write_idempotency_file(&records)?;
            Ok(true)
        })
    }

    fn check_idempotency_key(&self, key: &str) -> Result<Option<IdempotencyRecord>, String> {
        let key = reservation::normalize_idempotency_key(key)?;
        let records = self.load_idempotency_map()?;
        Ok(records.get(key).cloned())
    }
}
