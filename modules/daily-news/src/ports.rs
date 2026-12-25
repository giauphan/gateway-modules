//! Outbound Port interfaces for Daily News.
//!
//! Follows Clean Architecture Dependency Inversion Principle (DIP):
//! Core application services depend on these traits, while external
//! HTTP fetchers and storage adapters implement them.

use crate::domain::{
    DiscussionThread, IdempotencyRecord, ModuleConfig, NormalizedCandidate, RawNewsItem,
};

pub trait DiscussionFetcherPort: Send + Sync {
    /// Inspect a discussion thread (Reddit or Hacker News) by URL or item ID.
    fn fetch_thread(
        &self,
        url_or_id: &str,
        limit: Option<usize>,
    ) -> Result<DiscussionThread, String>;
}

/// In-memory no-op discussion fetcher used for testing and decoupled service construction.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDiscussionFetcher;

impl DiscussionFetcherPort for NoopDiscussionFetcher {
    fn fetch_thread(
        &self,
        _url_or_id: &str,
        _limit: Option<usize>,
    ) -> Result<DiscussionThread, String> {
        Err("No discussion fetcher configured".to_string())
    }
}

pub trait FeedFetcherPort: Send + Sync {
    /// Ingest raw news items from external feeds (Hacker News, NewsNow, etc.).
    fn fetch_raw_items(&self, limit: usize) -> Result<Vec<RawNewsItem>, String>;

    /// Ingest items from specified sources (e.g. hackernews, redis, newsnow).
    fn fetch_sources(&self, _sources: &[String], limit: usize) -> Result<Vec<RawNewsItem>, String> {
        self.fetch_raw_items(limit)
    }
}

pub trait StoragePort: Send + Sync {
    /// Check if a candidate ID has already been consumed/processed.
    fn is_consumed(&self, candidate_id: &str) -> bool;

    /// Operationally verify consumed status with explicit error propagation.
    fn try_is_consumed(&self, candidate_id: &str) -> Result<bool, String> {
        Ok(self.is_consumed(candidate_id))
    }

    /// Record or check an idempotency key for an action (e.g. "publish_upload").
    /// Returns Ok(true) if newly registered, Ok(false) if previously recorded (duplicate),
    /// or Err(e) on database error or if unsupported.
    fn register_idempotency_key(
        &self,
        _key: &str,
        _candidate_id: &str,
        _action: &str,
    ) -> Result<bool, String> {
        Err("idempotency keys are not supported by this storage backend".to_string())
    }

    /// Check if an idempotency key was previously recorded for a candidate and action.
    /// Returns Ok(Some(record)) on match, Ok(None) if not recorded, or Err(e) if unsupported or on storage failure.
    fn check_idempotency_key(&self, _key: &str) -> Result<Option<IdempotencyRecord>, String> {
        Err("idempotency keys are not supported by this storage backend".to_string())
    }

    /// Mark a batch of candidate IDs as consumed.
    fn mark_consumed(&self, candidate_ids: &[String]) -> Result<usize, String>;

    /// Count how many items have been marked consumed.
    fn consumed_count(&self) -> usize;

    /// Load the active module configuration.
    fn load_config(&self) -> ModuleConfig;

    /// Save updated module configuration.
    fn save_config(&self, config: &ModuleConfig) -> Result<(), String>;

    /// Cache normalized candidates for quick access.
    fn cache_candidates(&self, candidates: &[NormalizedCandidate]);

    /// Retrieve cached candidates.
    fn get_cached_candidates(&self) -> Vec<NormalizedCandidate>;

    /// Upsert normalized candidates into cache and persistent storage by candidate_id.
    fn upsert_candidates(&self, candidates: &[NormalizedCandidate]) {
        self.cache_candidates(candidates);
    }

    /// Save normalized candidates into persistent storage, returning count of saved items or error.
    fn save_candidates(&self, candidates: &[NormalizedCandidate]) -> Result<usize, String> {
        self.upsert_candidates(candidates);
        Ok(candidates.len())
    }

    /// Retrieve a single cached candidate by candidate_id.
    fn get_candidate(&self, candidate_id: &str) -> Option<NormalizedCandidate> {
        self.get_cached_candidates()
            .into_iter()
            .find(|c| c.candidate_id == candidate_id)
    }

    /// Reserve candidate for production handoff with lease duration in seconds and worker identifier.
    fn reserve_handoff(
        &self,
        candidate_id: &str,
        lease_seconds: u64,
        worker_id: &str,
    ) -> Result<String, String>;

    /// Commit consumption of a reserved candidate using the reservation token, transitioning to PUBLISHED.
    fn commit_consumed(&self, candidate_id: &str, token: &str) -> Result<bool, String>;

    /// Commit consumption with atomic idempotency key registration and validation.
    fn commit_consumed_with_idempotency(
        &self,
        candidate_id: &str,
        token: &str,
        idempotency_key: Option<&str>,
    ) -> Result<bool, String> {
        if let Some(key) = idempotency_key {
            if let Some(record) = self.check_idempotency_key(key)? {
                if record.candidate_id == candidate_id && record.action == "commit_handoff" {
                    return Ok(true);
                }
                if record.candidate_id == candidate_id {
                    return Err(format!(
                        "Idempotency key '{key}' already registered for action '{}', cannot reuse for commit_handoff",
                        record.action
                    ));
                }
                return Err(format!(
                    "Idempotency key '{key}' already registered for candidate '{}', cannot reuse for '{candidate_id}'",
                    record.candidate_id
                ));
            }
            let committed = self.commit_consumed(candidate_id, token)?;
            if committed {
                self.register_idempotency_key(key, candidate_id, "commit_handoff")?;
            }
            Ok(committed)
        } else {
            self.commit_consumed(candidate_id, token)
        }
    }

    /// Release a reservation if rendering or downstream handoff fails, restoring candidate to AVAILABLE.
    fn release_reservation(&self, candidate_id: &str, token: &str) -> Result<bool, String>;
}

pub trait SourceCapturePort: Send + Sync {
    /// Capture an external primary source URL into an immutable, hashed snapshot.
    fn capture_source(&self, url: &str) -> Result<crate::domain::PrimarySourceEvidence, String>;

    /// Read raw text of a stored snapshot by reference or hash.
    fn read_snapshot_text(&self, _snapshot_ref: &str) -> Option<String> {
        None
    }

    /// Read raw bytes of a stored snapshot by SHA-256 reference or hash.
    /// Used by the visual asset byte-verification gate.
    fn read_snapshot_bytes(&self, _snapshot_ref: &str) -> Option<Vec<u8>> {
        // Default: convert text to bytes; concrete adapters may override with direct I/O
        self.read_snapshot_text(_snapshot_ref)
            .map(String::into_bytes)
    }
}
