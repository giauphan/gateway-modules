//! Per-Provider Consecutive HTTP 403 Fail-Fast Circuit Breaker (`LEAK-6`).
//!
//! Clean Architecture: Application Layer Submodule (`service`).
//! Distinguishes HTTP 429 (IP rate-limit: rotate IP + retry) from consecutive HTTP 403
//! across 2+ Exit IPs (TLS/JS fingerprint or flagged payload: fail fast instead of burning
//! 5x RESI bandwidth on doomed retries).

use crate::domain::evict_oldest_by_key;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Fail-fast threshold for consecutive HTTP 403 responses in the same provider flow (`LEAK-6`).
pub const MAX_CONSECUTIVE_403_BEFORE_FAIL_FAST: u32 = 2;
const CIRCUIT_BREAKER_TTL_SECS: u64 = 300;
const MAX_TRACKER_ENTRIES: usize = 4096;

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn norm_key(provider: Option<&str>, caller_scope: Option<&str>) -> (String, String) {
    let prov = provider
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "default".to_string());
    let scope = caller_scope
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "global".to_string());
    (prov, scope)
}

#[derive(Debug, Clone)]
struct Consecutive403State {
    consecutive_count: u32,
    distinct_proxy_ids: Vec<String>,
    updated_at_epoch_secs: u64,
}

/// Tracks `consecutive_403_by_provider` scoped by `(provider, caller_scope)` with bounded TTL.
pub struct Provider403CircuitBreaker {
    by_provider: Mutex<HashMap<(String, String), Consecutive403State>>,
}

impl Default for Provider403CircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider403CircuitBreaker {
    pub fn new() -> Self {
        Self {
            by_provider: Mutex::new(HashMap::new()),
        }
    }

    /// Records an HTTP 403 response for `(provider, caller_scope)` and returns
    /// `(consecutive_403_count, fail_fast_triggered)`.
    pub fn record_403(
        &self,
        provider: Option<&str>,
        caller_scope: Option<&str>,
        proxy_id: Option<&str>,
    ) -> (u32, bool) {
        let key = norm_key(provider, caller_scope);
        let now = now_epoch_secs();
        let Ok(mut map) = self.by_provider.lock() else {
            return (1, false);
        };
        if map.len() >= MAX_TRACKER_ENTRIES && !map.contains_key(&key) {
            map.retain(|_, v| {
                now.saturating_sub(v.updated_at_epoch_secs) <= CIRCUIT_BREAKER_TTL_SECS
            });
            if map.len() >= MAX_TRACKER_ENTRIES {
                evict_oldest_by_key(&mut map, MAX_TRACKER_ENTRIES, |_, v| {
                    v.updated_at_epoch_secs
                });
            }
        }
        let entry = map.entry(key).or_insert_with(|| Consecutive403State {
            consecutive_count: 0,
            distinct_proxy_ids: Vec::with_capacity(4),
            updated_at_epoch_secs: now,
        });
        if now.saturating_sub(entry.updated_at_epoch_secs) > CIRCUIT_BREAKER_TTL_SECS {
            entry.consecutive_count = 0;
            entry.distinct_proxy_ids.clear();
        }
        entry.consecutive_count = entry.consecutive_count.saturating_add(1);
        if let Some(pid) = proxy_id.map(str::trim).filter(|s| !s.is_empty()) {
            if entry.distinct_proxy_ids.len() < 8
                && !entry
                    .distinct_proxy_ids
                    .iter()
                    .any(|existing| existing == pid)
            {
                entry.distinct_proxy_ids.push(pid.to_string());
            }
        }
        entry.updated_at_epoch_secs = now;
        let count = entry.consecutive_count;
        let distinct_ips = if entry.distinct_proxy_ids.is_empty() {
            count
        } else {
            u32::try_from(entry.distinct_proxy_ids.len()).unwrap_or(u32::MAX)
        };
        (count, distinct_ips >= MAX_CONSECUTIVE_403_BEFORE_FAIL_FAST)
    }

    /// Resets the consecutive 403 streak after a clean/successful response.
    pub fn record_success(&self, provider: Option<&str>, caller_scope: Option<&str>) {
        let key = norm_key(provider, caller_scope);
        if let Ok(mut map) = self.by_provider.lock() {
            map.remove(&key);
        }
    }

    /// Returns the active consecutive HTTP 403 count for `(provider, caller_scope)`.
    pub fn consecutive_count(&self, provider: Option<&str>, caller_scope: Option<&str>) -> u32 {
        let key = norm_key(provider, caller_scope);
        let now = now_epoch_secs();
        let Ok(map) = self.by_provider.lock() else {
            return 0;
        };
        map.get(&key)
            .filter(|st| now.saturating_sub(st.updated_at_epoch_secs) <= CIRCUIT_BREAKER_TTL_SECS)
            .map_or(0, |st| st.consecutive_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_consecutive_403_fail_fast_triggers_on_second_403_and_resets_on_success() {
        let cb = Provider403CircuitBreaker::new();
        assert_eq!(
            cb.record_403(Some("sheerid"), Some("w1"), Some("ip1")),
            (1, false)
        );
        assert_eq!(
            cb.record_403(Some("sheerid"), Some("w1"), Some("ip2")),
            (2, true)
        );
        assert_eq!(cb.consecutive_count(Some("sheerid"), Some("w1")), 2);
        // Independent worker/provider is unaffected
        assert_eq!(cb.consecutive_count(Some("sheerid"), Some("w2")), 0);
        assert_eq!(cb.consecutive_count(Some("meta"), Some("w1")), 0);

        cb.record_success(Some("sheerid"), Some("w1"));
        assert_eq!(cb.consecutive_count(Some("sheerid"), Some("w1")), 0);
    }
}
