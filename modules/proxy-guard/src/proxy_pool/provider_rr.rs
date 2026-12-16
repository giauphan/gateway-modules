//! Provider-Scoped Round-Robin In-Flight Reservations and Tie-Break Cursors.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Prevents concurrent workers targeting the same `provider` from colliding on the
//! same concrete static IP within a short `15s` in-flight window while letting a single
//! caller rotate smoothly through all clean IPs without self-blocking.

use crate::domain::{evict_oldest_by_key, GenerationalMap};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, RwLock};

/// Short-TTL in-flight reservation window (seconds) for provider-aware round-robin leases.
pub(super) const ROUND_ROBIN_INFLIGHT_TTL_SECS: u64 = 15;
const MAX_INFLIGHT_RESERVATIONS: usize = 4096;
const MAX_PROVIDER_RR_CURSORS: usize = 2048;

/// Tracks short-lived `(concrete_proxy_id, provider) -> (holder_key, expires_at_epoch_secs)`
/// reservations and per-provider tie-break cursors for `select_provider_aware_round_robin`.
pub(super) struct InflightReservationStore {
    reservations: RwLock<HashMap<(String, String), (String, u64)>>,
    provider_cursors: Mutex<GenerationalMap<String, usize>>,
}

impl InflightReservationStore {
    pub(super) fn new() -> Self {
        Self {
            reservations: RwLock::new(HashMap::new()),
            provider_cursors: Mutex::new(GenerationalMap::new(MAX_PROVIDER_RR_CURSORS)),
        }
    }

    /// Marks `(proxy_id, provider)` as actively held by `holder_key` for `ROUND_ROBIN_INFLIGHT_TTL_SECS`.
    pub(super) fn reserve(&self, proxy_id: &str, provider: &str, holder_key: &str, now: u64) {
        let pid = proxy_id.trim();
        let prov = provider.trim();
        if pid.is_empty() || prov.is_empty() {
            return;
        }
        let key = (pid.to_string(), prov.to_string());
        let expires_at = now.saturating_add(ROUND_ROBIN_INFLIGHT_TTL_SECS);
        if let Ok(mut map) = self.reservations.write() {
            if map.len() >= MAX_INFLIGHT_RESERVATIONS && !map.contains_key(&key) {
                map.retain(|_, (_, exp)| *exp > now);
                if map.len() >= MAX_INFLIGHT_RESERVATIONS {
                    evict_oldest_by_key(&mut map, MAX_INFLIGHT_RESERVATIONS, |_, (_, exp)| *exp);
                }
            }
            map.insert(key, (holder_key.to_string(), expires_at));
        }
    }

    /// Inserts all concrete proxy IDs currently within the `15s` in-flight window on `provider`
    /// into `out`, so round-robin prefers unreserved IPs first and falls back to strict LRU
    /// (`last_leased_seq`) once every clean IP in the pool has been used within the window.
    pub(super) fn collect_active_reservations(
        &self,
        provider: &str,
        now: u64,
        out: &mut HashSet<String>,
    ) {
        if provider.is_empty() {
            return;
        }
        if let Ok(map) = self.reservations.read() {
            for ((pid, prov), (_, exp)) in map.iter() {
                if prov == provider && *exp > now {
                    out.insert(pid.clone());
                }
            }
        }
    }

    /// Inserts all concrete proxy IDs currently reserved on `provider` by a *different* worker
    /// into `out`, used for cross-worker anti-collision scoring.
    pub(super) fn collect_other_holders(
        &self,
        provider: &str,
        caller_key: &str,
        now: u64,
        out: &mut HashSet<String>,
    ) {
        if provider.is_empty() {
            return;
        }
        if let Ok(map) = self.reservations.read() {
            for ((pid, prov), (holder, exp)) in map.iter() {
                if prov == provider
                    && *exp > now
                    && !holder.is_empty()
                    && (caller_key.is_empty() || holder != caller_key)
                {
                    out.insert(pid.clone());
                }
            }
        }
    }

    /// Returns and increments a monotonic tie-break cursor dedicated to `provider`.
    pub(super) fn next_provider_cursor(&self, provider: &str) -> usize {
        let prov = provider.trim();
        if prov.is_empty() {
            return 0;
        }
        let Ok(mut map) = self.provider_cursors.lock() else {
            return 0;
        };
        let entry = map.get_mut_or_insert_with(prov.to_string(), || 0);
        let current = *entry;
        *entry = current.wrapping_add(1);
        current
    }

    pub(super) fn invalidate_for_proxies(&self, proxy_ids: &[String]) {
        if proxy_ids.is_empty() {
            return;
        }
        if let Ok(mut map) = self.reservations.write() {
            map.retain(|(pid, _), _| !proxy_ids.contains(pid));
        }
    }

    pub(super) fn clear(&self) {
        if let Ok(mut map) = self.reservations.write() {
            map.clear();
        }
    }
}

/// For multi-host Group Proxies, returns the best provider-only `CleanScore` across concrete hosts.
pub(super) fn best_provider_clean_score(
    snap: &super::provider_distribution::ProviderDistributionSnapshot,
    proxy: &crate::domain::UpstreamProxy,
) -> u8 {
    if proxy.group_size() <= 1 || !snap.has_provider_stats() {
        return snap.provider_clean_score(proxy);
    }
    proxy
        .concrete_hosts()
        .iter()
        .map(|h| {
            let concrete = proxy.materialize_host(h).with_concrete_lease_id();
            snap.provider_clean_score(&concrete)
        })
        .max()
        .unwrap_or_else(|| snap.provider_clean_score(proxy))
}

/// For multi-host Group Proxies, returns `true` only when every concrete host is degraded on this provider.
pub(super) fn is_candidate_provider_degraded(
    snap: &super::provider_distribution::ProviderDistributionSnapshot,
    proxy: &crate::domain::UpstreamProxy,
) -> bool {
    if proxy.group_size() <= 1 {
        return snap.is_provider_degraded(proxy);
    }
    if !snap.has_provider_stats() {
        return false;
    }
    proxy.concrete_hosts().iter().all(|h| {
        let concrete = proxy.materialize_host(h).with_concrete_lease_id();
        snap.is_provider_degraded(&concrete)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inflight_reservation_isolates_distinct_workers_without_self_blocking() {
        let store = InflightReservationStore::new();
        let now = 1_700_000_000;
        store.reserve("198.51.100.1:8080", "muse", "127.0.0.1#w1", now);

        let mut for_w1 = HashSet::new();
        store.collect_other_holders("muse", "127.0.0.1#w1", now + 1, &mut for_w1);
        assert!(for_w1.is_empty(), "worker must not block itself");

        let mut for_w2 = HashSet::new();
        store.collect_other_holders("muse", "127.0.0.1#w2", now + 1, &mut for_w2);
        assert!(for_w2.contains("198.51.100.1:8080"));

        let mut for_other_provider = HashSet::new();
        store.collect_other_holders("sheerid", "127.0.0.1#w2", now + 1, &mut for_other_provider);
        assert!(for_other_provider.is_empty());

        let mut after_ttl = HashSet::new();
        store.collect_other_holders(
            "muse",
            "127.0.0.1#w2",
            now + ROUND_ROBIN_INFLIGHT_TTL_SECS,
            &mut after_ttl,
        );
        assert!(after_ttl.is_empty(), "expired reservation must be ignored");
    }
}
