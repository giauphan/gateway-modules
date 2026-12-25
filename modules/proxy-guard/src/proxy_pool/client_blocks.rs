//! Per-`(client_ip, provider)` Failure Isolation Store.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Isolates client-reported failures to the reporting `(client_ip, provider)` pair so:
//! - Other client IPs can continue using the proxy normally;
//! - The same client IP requesting for a DIFFERENT provider can still round-robin the proxy;
//! - Per-session failures on a rotating residential gateway block only that concrete session ID,
//!   never locking out the base rotating residential gateway from minting fresh sessions.

use super::identity::{is_distinct_sticky_session_instance, now_epoch_secs, same_proxy_identity};
use crate::domain::{evict_oldest_by_key, UpstreamProxy};
use std::collections::HashMap;
use std::sync::RwLock;

/// Default TTL (5 minutes) for per-`(client_ip, provider)` proxy failure isolation.
pub(super) const CLIENT_IP_FAILURE_TTL_SECS: u64 = 300;
const MAX_CLIENT_BLOCK_ENTRIES: usize = 4096;

fn normalize_provider(provider: Option<&str>) -> String {
    provider
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

pub(super) struct ClientIpBlockStore {
    /// Key: `(client_ip, normalized_provider, proxy_id)` -> `expires_at_epoch_secs`.
    entries: RwLock<HashMap<(String, String, String), u64>>,
}

impl ClientIpBlockStore {
    pub(super) fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub(super) fn record_block(&self, client_ip: &str, provider: Option<&str>, proxy_id: &str) {
        let cip = client_ip.trim();
        let pid = proxy_id.trim();
        if cip.is_empty() || pid.is_empty() {
            return;
        }
        let prov = normalize_provider(provider);
        let now = now_epoch_secs();
        let expires = now.saturating_add(CLIENT_IP_FAILURE_TTL_SECS);
        if let Ok(mut map) = self.entries.write() {
            if map.len() >= MAX_CLIENT_BLOCK_ENTRIES {
                map.retain(|_, exp| *exp > now);
                if map.len() >= MAX_CLIENT_BLOCK_ENTRIES {
                    evict_oldest_by_key(&mut map, MAX_CLIENT_BLOCK_ENTRIES, |_, exp| *exp);
                }
            }
            map.insert((cip.to_string(), prov, pid.to_string()), expires);
        }
    }

    pub(super) fn clear_block(&self, client_ip: &str, provider: Option<&str>, proxy_id: &str) {
        let cip = client_ip.trim();
        let pid = proxy_id.trim();
        if cip.is_empty() || pid.is_empty() {
            return;
        }
        let prov = normalize_provider(provider);
        if let Ok(mut map) = self.entries.write() {
            map.remove(&(cip.to_string(), prov, pid.to_string()));
        }
    }

    pub(super) fn clear_all(&self) {
        if let Ok(mut map) = self.entries.write() {
            map.clear();
        }
    }

    pub(super) fn blocked_ids_for_client(
        &self,
        client_ip: Option<&str>,
        provider: Option<&str>,
    ) -> Vec<String> {
        let Some(cip) = client_ip.map(str::trim).filter(|s| !s.is_empty()) else {
            return Vec::new();
        };
        let prov = normalize_provider(provider);
        let now = now_epoch_secs();
        let Ok(map) = self.entries.read() else {
            return Vec::new();
        };
        map.iter()
            .filter(|((ip, p, _), exp)| ip == cip && *p == prov && **exp > now)
            .map(|((_, _, pid), _)| pid.clone())
            .collect()
    }

    pub(super) fn is_blocked(
        &self,
        client_ip: &str,
        provider: Option<&str>,
        proxy_id: &str,
    ) -> bool {
        let cip = client_ip.trim();
        let pid = proxy_id.trim();
        if cip.is_empty() || pid.is_empty() {
            return false;
        }
        let prov = normalize_provider(provider);
        let now = now_epoch_secs();
        self.entries
            .read()
            .ok()
            .and_then(|map| map.get(&(cip.to_string(), prov, pid.to_string())).copied())
            .is_some_and(|exp| exp > now)
    }
}

pub(super) fn is_proxy_blocked_for_client_ids(
    proxy: &UpstreamProxy,
    blocked_ids: &[String],
) -> bool {
    blocked_ids.iter().any(|blocked_id| {
        proxy.id.eq_ignore_ascii_case(blocked_id)
            || (same_proxy_identity(proxy, blocked_id)
                && !is_distinct_sticky_session_instance(proxy, blocked_id))
    })
}
