//! Per-Provider Cleanliness Scoring, Provider-Scoped Cooldowns, and Anti-Collision Distribution.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Tracks `(proxy_id, provider)` health, cooldowns, and monotonic lease sequences so:
//! - Rate-limits (HTTP 429/403) reported for one `provider` (e.g. `"muse"`) only cool down
//!   that proxy for that `provider`, leaving other providers (e.g. `"sheerid"`) unaffected.
//! - Distinct `(client_ip, provider)` callers use dedicated round-robin cursors + LRU
//!   anti-collision spread so clean proxies are evenly distributed across client IPs and providers.

use super::identity::{now_epoch_secs, same_proxy_identity};
use crate::domain::UpstreamProxy;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

const MAX_PROVIDER_STATS: usize = 8192;
const MAX_CLIENT_CURSORS: usize = 4096;
const PROVIDER_COOLDOWN_TTL_SECS: u64 = 60;

fn norm_opt(val: Option<&str>) -> String {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

#[derive(Default, Clone, Copy)]
struct ProviderProxyStats {
    success_count: u64,
    failure_count: u32,
    cooldown_until_epoch_secs: Option<u64>,
    last_leased_seq: u64,
    lease_count: u64,
}

pub(super) struct ProviderDistributionStore {
    stats: RwLock<HashMap<(String, String), ProviderProxyStats>>,
    cursors: Mutex<HashMap<(String, String), usize>>,
    lease_seq: AtomicU64,
}

impl ProviderDistributionStore {
    pub(super) fn new() -> Self {
        Self {
            stats: RwLock::new(HashMap::new()),
            cursors: Mutex::new(HashMap::new()),
            lease_seq: AtomicU64::new(1),
        }
    }

    pub(super) fn record_outcome(
        &self,
        proxy_id: &str,
        provider: Option<&str>,
        success: bool,
        cooldown_ttl_secs: Option<u64>,
    ) {
        let pid = proxy_id.trim();
        let prov = norm_opt(provider);
        if pid.is_empty() || prov.is_empty() {
            return;
        }
        let now = now_epoch_secs();
        if let Ok(mut map) = self.stats.write() {
            if map.len() >= MAX_PROVIDER_STATS
                && !map.contains_key(&(pid.to_string(), prov.clone()))
            {
                map.retain(|_, v| {
                    v.cooldown_until_epoch_secs.is_some_and(|t| t > now) || v.lease_count > 0
                });
                if map.len() >= MAX_PROVIDER_STATS {
                    map.clear();
                }
            }
            let entry = map.entry((pid.to_string(), prov)).or_default();
            if success {
                entry.success_count = entry.success_count.saturating_add(1);
                entry.failure_count = 0;
                entry.cooldown_until_epoch_secs = None;
            } else {
                entry.failure_count = entry.failure_count.saturating_add(1);
                if let Some(ttl) = cooldown_ttl_secs {
                    entry.cooldown_until_epoch_secs = Some(now.saturating_add(ttl));
                }
            }
        }
    }

    pub(super) fn record_rate_limit_cooldown(&self, proxy_id: &str, provider: Option<&str>) {
        self.record_outcome(proxy_id, provider, false, Some(PROVIDER_COOLDOWN_TTL_SECS));
    }

    pub(super) fn record_lease(&self, proxy_id: &str, provider: Option<&str>) {
        let pid = proxy_id.trim();
        if pid.is_empty() {
            return;
        }
        let prov = norm_opt(provider);
        let seq = self.lease_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.stats.write() {
            if map.len() >= MAX_PROVIDER_STATS
                && !map.contains_key(&(pid.to_string(), prov.clone()))
            {
                map.clear();
            }
            let entry = map.entry((pid.to_string(), prov)).or_default();
            entry.last_leased_seq = seq;
            entry.lease_count = entry.lease_count.saturating_add(1);
        }
    }

    pub(super) fn clear_cooldowns(&self) {
        if let Ok(mut map) = self.stats.write() {
            for entry in map.values_mut() {
                entry.cooldown_until_epoch_secs = None;
                entry.failure_count = 0;
            }
        }
    }

    pub(super) fn next_cursor(
        &self,
        client_ip: Option<&str>,
        provider: Option<&str>,
    ) -> Option<usize> {
        let cip = norm_opt(client_ip);
        let prov = norm_opt(provider);
        if cip.is_empty() && prov.is_empty() {
            return None;
        }
        let Ok(mut map) = self.cursors.lock() else {
            return None;
        };
        if map.len() >= MAX_CLIENT_CURSORS && !map.contains_key(&(cip.clone(), prov.clone())) {
            map.clear();
        }
        let entry = map.entry((cip, prov)).or_insert(0);
        let current = *entry;
        *entry = current.wrapping_add(1);
        Some(current)
    }

    pub(super) fn snapshot_for_provider(
        &self,
        provider: Option<&str>,
    ) -> ProviderDistributionSnapshot {
        let prov = norm_opt(provider);
        let now = now_epoch_secs();
        let Ok(map) = self.stats.read() else {
            return ProviderDistributionSnapshot::default();
        };
        let mut by_proxy = HashMap::new();
        for ((pid, p), st) in map.iter() {
            if *p == prov {
                by_proxy.insert(
                    pid.clone(),
                    ProviderProxySnap {
                        success_count: st.success_count,
                        failure_count: st.failure_count,
                        in_cooldown: st.cooldown_until_epoch_secs.is_some_and(|exp| exp > now),
                        last_leased_seq: st.last_leased_seq,
                    },
                );
            }
        }
        ProviderDistributionSnapshot {
            has_provider: !prov.is_empty(),
            by_proxy,
        }
    }
}

#[derive(Clone, Copy)]
struct ProviderProxySnap {
    success_count: u64,
    failure_count: u32,
    in_cooldown: bool,
    last_leased_seq: u64,
}

#[derive(Default)]
pub(super) struct ProviderDistributionSnapshot {
    has_provider: bool,
    by_proxy: HashMap<String, ProviderProxySnap>,
}

impl ProviderDistributionSnapshot {
    fn find(&self, proxy: &UpstreamProxy) -> Option<&ProviderProxySnap> {
        self.by_proxy.get(&proxy.id).or_else(|| {
            self.by_proxy
                .iter()
                .find(|(id, _)| same_proxy_identity(proxy, id))
                .map(|(_, v)| v)
        })
    }

    pub(super) fn is_in_provider_cooldown(&self, proxy: &UpstreamProxy) -> bool {
        self.has_provider && self.find(proxy).is_some_and(|s| s.in_cooldown)
    }

    /// Returns provider-specific success rate in basis points (`0..=10_000`) when provider
    /// outcomes exist, otherwise falls back to the proxy's global `success_rate_bps()`.
    pub(super) fn effective_success_rate_bps(&self, proxy: &UpstreamProxy) -> u32 {
        if self.has_provider {
            if let Some(st) = self.find(proxy) {
                let total = st.success_count.saturating_add(u64::from(st.failure_count));
                if let Some(bps) = st.success_count.saturating_mul(10_000).checked_div(total) {
                    return u32::try_from(bps.min(10_000)).unwrap_or(10_000);
                }
            }
        }
        proxy.success_rate_bps()
    }

    pub(super) fn last_leased_seq(&self, proxy: &UpstreamProxy) -> u64 {
        self.find(proxy).map_or(0, |s| s.last_leased_seq)
    }
}
