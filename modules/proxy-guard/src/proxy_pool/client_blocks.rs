//! Per-Client-IP Failure Isolation Store.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Isolates client-reported failures to the reporting `client_ip` so other client IPs
//! can continue using the proxy without triggering global `Recovering` / `Failing` status.

use super::identity::{now_epoch_secs, same_proxy_identity};
use crate::domain::UpstreamProxy;
use std::collections::HashMap;
use std::sync::RwLock;

/// Default TTL (5 minutes) for per-client-IP proxy failure isolation.
pub(super) const CLIENT_IP_FAILURE_TTL_SECS: u64 = 300;
const MAX_CLIENT_BLOCK_ENTRIES: usize = 4096;

pub(super) struct ClientIpBlockStore {
    entries: RwLock<HashMap<(String, String), u64>>,
}

impl ClientIpBlockStore {
    pub(super) fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub(super) fn record_block(&self, client_ip: &str, proxy_id: &str) {
        let cip = client_ip.trim();
        let pid = proxy_id.trim();
        if cip.is_empty() || pid.is_empty() {
            return;
        }
        let now = now_epoch_secs();
        let expires = now.saturating_add(CLIENT_IP_FAILURE_TTL_SECS);
        if let Ok(mut map) = self.entries.write() {
            if map.len() >= MAX_CLIENT_BLOCK_ENTRIES {
                map.retain(|_, exp| *exp > now);
                if map.len() >= MAX_CLIENT_BLOCK_ENTRIES {
                    map.clear();
                }
            }
            map.insert((cip.to_string(), pid.to_string()), expires);
        }
    }

    pub(super) fn clear_block(&self, client_ip: &str, proxy_id: &str) {
        let cip = client_ip.trim();
        let pid = proxy_id.trim();
        if cip.is_empty() || pid.is_empty() {
            return;
        }
        if let Ok(mut map) = self.entries.write() {
            map.remove(&(cip.to_string(), pid.to_string()));
        }
    }

    pub(super) fn clear_all(&self) {
        if let Ok(mut map) = self.entries.write() {
            map.clear();
        }
    }

    pub(super) fn blocked_ids_for_client(&self, client_ip: Option<&str>) -> Vec<String> {
        let Some(cip) = client_ip.map(str::trim).filter(|s| !s.is_empty()) else {
            return Vec::new();
        };
        let now = now_epoch_secs();
        let Ok(map) = self.entries.read() else {
            return Vec::new();
        };
        map.iter()
            .filter(|((ip, _), exp)| ip == cip && **exp > now)
            .map(|((_, pid), _)| pid.clone())
            .collect()
    }

    pub(super) fn is_blocked(&self, client_ip: &str, proxy_id: &str) -> bool {
        let cip = client_ip.trim();
        let pid = proxy_id.trim();
        if cip.is_empty() || pid.is_empty() {
            return false;
        }
        let now = now_epoch_secs();
        self.entries
            .read()
            .ok()
            .and_then(|map| map.get(&(cip.to_string(), pid.to_string())).copied())
            .is_some_and(|exp| exp > now)
    }
}

pub(super) fn is_proxy_blocked_for_client_ids(
    proxy: &UpstreamProxy,
    blocked_ids: &[String],
) -> bool {
    blocked_ids
        .iter()
        .any(|blocked_id| same_proxy_identity(proxy, blocked_id))
}
