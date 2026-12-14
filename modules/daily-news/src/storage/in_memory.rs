//! In-memory storage adapter implementing `StoragePort`.

use super::merge::{merge_candidate_entry, trim_candidate_cache};
use crate::domain::{
    HandoffReservation, IdempotencyRecord, ModuleConfig, NormalizedCandidate, ReservationStatus,
};
use crate::ports::StoragePort;
use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

#[derive(Default)]
pub struct InMemoryStorageAdapter {
    pub(crate) config: RwLock<ModuleConfig>,
    pub(crate) consumed: RwLock<HashSet<String>>,
    pub(crate) cached_candidates: RwLock<Vec<NormalizedCandidate>>,
    pub(crate) reservations: RwLock<HashMap<String, HandoffReservation>>,
    pub(crate) idempotency_keys: RwLock<HashMap<String, IdempotencyRecord>>,
}

impl InMemoryStorageAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: ModuleConfig) -> Self {
        Self {
            config: RwLock::new(config),
            consumed: RwLock::new(HashSet::new()),
            cached_candidates: RwLock::new(Vec::new()),
            reservations: RwLock::new(HashMap::new()),
            idempotency_keys: RwLock::new(HashMap::new()),
        }
    }
}

impl StoragePort for InMemoryStorageAdapter {
    fn is_consumed(&self, candidate_id: &str) -> bool {
        if self
            .consumed
            .read()
            .map(|g| g.contains(candidate_id))
            .unwrap_or(false)
        {
            return true;
        }
        if let Ok(guard) = self.reservations.read() {
            if let Some(res) = guard.get(candidate_id) {
                if res.status == ReservationStatus::Published {
                    return true;
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1793618000);
                if res.status == ReservationStatus::Reserved && now < res.expires_at {
                    return true;
                }
            }
        }
        false
    }

    fn mark_consumed(&self, candidate_ids: &[String]) -> Result<usize, String> {
        let mut count = 0;
        let mut guard = self
            .consumed
            .write()
            .map_err(|e| format!("Lock error: {e}"))?;
        for id in candidate_ids {
            if guard.insert(id.clone()) {
                count += 1;
            }
        }
        Ok(count)
    }

    fn consumed_count(&self) -> usize {
        self.consumed.read().map(|g| g.len()).unwrap_or(0)
    }

    fn load_config(&self) -> ModuleConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn save_config(&self, config: &ModuleConfig) -> Result<(), String> {
        let mut guard = self
            .config
            .write()
            .map_err(|e| format!("Lock error: {e}"))?;
        *guard = config.clone();
        Ok(())
    }

    fn upsert_candidates(&self, candidates: &[NormalizedCandidate]) {
        let Ok(mut guard) = self.cached_candidates.write() else {
            return;
        };

        for incoming in candidates {
            if let Some(pos) = guard
                .iter()
                .position(|c| c.candidate_id == incoming.candidate_id)
            {
                merge_candidate_entry(&mut guard[pos], incoming);
            } else {
                guard.push(incoming.clone());
            }
        }

        trim_candidate_cache(&mut guard, 300);
    }

    fn cache_candidates(&self, candidates: &[NormalizedCandidate]) {
        self.upsert_candidates(candidates);
    }

    fn get_cached_candidates(&self) -> Vec<NormalizedCandidate> {
        self.cached_candidates
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn reserve_handoff(
        &self,
        candidate_id: &str,
        lease_seconds: u64,
        worker_id: &str,
    ) -> Result<String, String> {
        let mut guard = self
            .reservations
            .write()
            .map_err(|e| format!("Lock error: {e}"))?;

        let now = super::reservation::current_epoch_seconds();
        let is_consumed = self
            .consumed
            .read()
            .map(|g| g.contains(candidate_id))
            .unwrap_or(false);

        super::reservation::check_reservation_claimable(
            guard.get(candidate_id),
            candidate_id,
            is_consumed,
            now,
        )?;
        let (token, reservation) = super::reservation::create_handoff_reservation(
            candidate_id,
            worker_id,
            lease_seconds,
            now,
        );
        guard.insert(candidate_id.to_string(), reservation);
        Ok(token)
    }

    fn release_reservation(&self, candidate_id: &str, token: &str) -> Result<bool, String> {
        let mut guard = self
            .reservations
            .write()
            .map_err(|e| format!("Lock error: {e}"))?;

        let res = guard
            .get(candidate_id)
            .ok_or_else(|| format!("No reservation found for candidate '{candidate_id}'"))?;

        if res.status == ReservationStatus::Published {
            return Err(format!(
                "Candidate '{candidate_id}' is PUBLISHED; published handoffs cannot be released"
            ));
        }

        let token_hash = crate::url::compute_sha256(token);
        if res.token_hash != token_hash {
            return Err(format!(
                "Invalid reservation token for candidate '{candidate_id}'"
            ));
        }

        guard.remove(candidate_id);
        if let Ok(mut c_guard) = self.consumed.write() {
            c_guard.remove(candidate_id);
        }
        Ok(true)
    }

    fn commit_consumed_with_idempotency(
        &self,
        candidate_id: &str,
        token: &str,
        idempotency_key: Option<&str>,
    ) -> Result<bool, String> {
        let idempotency_key = match idempotency_key {
            Some(k) => Some(super::reservation::normalize_idempotency_key(k)?),
            None => None,
        };
        let mut idemp_guard = self
            .idempotency_keys
            .write()
            .map_err(|e| format!("Lock error: {e}"))?;

        let mut replay_matched = false;
        if let Some(key) = idempotency_key {
            if let Some(record) = idemp_guard.get(key) {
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

        let mut guard = self
            .reservations
            .write()
            .map_err(|e| format!("Lock error: {e}"))?;

        let res = guard
            .get_mut(candidate_id)
            .ok_or_else(|| format!("No reservation found for candidate '{candidate_id}'"))?;

        let now = super::reservation::current_epoch_seconds();
        if super::reservation::validate_reservation_commit(res, candidate_id, token, now)? {
            if replay_matched {
                return Ok(true);
            }
            if let Some(key) = idempotency_key {
                idemp_guard.insert(
                    key.to_string(),
                    IdempotencyRecord {
                        candidate_id: candidate_id.to_string(),
                        action: "commit_handoff".to_string(),
                    },
                );
            }
            return Ok(true);
        }

        res.status = ReservationStatus::Published;
        if let Ok(mut c_guard) = self.consumed.write() {
            c_guard.insert(candidate_id.to_string());
        }
        if let Some(key) = idempotency_key {
            idemp_guard.insert(
                key.to_string(),
                IdempotencyRecord {
                    candidate_id: candidate_id.to_string(),
                    action: "commit_handoff".to_string(),
                },
            );
        }
        Ok(true)
    }

    fn commit_consumed(&self, candidate_id: &str, token: &str) -> Result<bool, String> {
        self.commit_consumed_with_idempotency(candidate_id, token, None)
    }

    fn register_idempotency_key(
        &self,
        key: &str,
        candidate_id: &str,
        action: &str,
    ) -> Result<bool, String> {
        let key = super::reservation::normalize_idempotency_key(key)?;
        let mut keys = self
            .idempotency_keys
            .write()
            .map_err(|e| format!("Lock error: {e}"))?;
        if keys.contains_key(key) {
            Ok(false)
        } else {
            keys.insert(
                key.to_string(),
                IdempotencyRecord {
                    candidate_id: candidate_id.to_string(),
                    action: action.to_string(),
                },
            );
            Ok(true)
        }
    }

    fn check_idempotency_key(&self, key: &str) -> Result<Option<IdempotencyRecord>, String> {
        let key = super::reservation::normalize_idempotency_key(key)?;
        let keys = self
            .idempotency_keys
            .read()
            .map_err(|e| format!("Lock error: {e}"))?;
        Ok(keys.get(key).cloned())
    }
}
