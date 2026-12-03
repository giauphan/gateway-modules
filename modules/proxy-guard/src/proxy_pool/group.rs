//! Group / Range Proxy Host Materialization Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Resolves a single stored Group Proxy record (e.g. `jp-tok-v150-159.prod.surfshark.com:443`)
//! into a concrete node hostname per selection turn (`round_robin` / `sticky_session` / failover).

use super::sticky::{
    sticky_session_key, StickyAssignment, DEFAULT_STICKY_TTL_SECS, MAX_STICKY_SESSIONS,
};
use super::ProxyPool;
use crate::domain::{ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const MAX_GROUP_RR_COUNTERS: usize = 4096;

impl ProxyPool {
    /// Removes cursor entries for groups no longer present in `live_proxies`.
    pub(super) fn reconcile_group_rr_counters(&self, live_proxies: &[UpstreamProxy]) {
        let live_ids: HashSet<&str> = live_proxies
            .iter()
            .filter(|p| p.group_size() > 1)
            .map(|p| p.id.as_str())
            .collect();
        if let Ok(mut map) = self.group_rr_counters.lock() {
            map.retain(|id, _| live_ids.contains(id.as_str()));
        }
    }

    /// Returns the next host index for `group_id` using a dedicated per-group cursor
    /// only while `group_id` remains a live group in the pool, preventing unbounded growth.
    pub(super) fn next_group_host_index(&self, group_id: &str, count: usize) -> usize {
        if count <= 1 {
            return 0;
        }
        let is_live = self
            .proxies
            .read()
            .map(|guard| guard.iter().any(|p| p.id == group_id))
            .unwrap_or(false);
        if !is_live {
            return 0;
        }
        if let Ok(mut map) = self.group_rr_counters.lock() {
            if !map.contains_key(group_id) && map.len() >= MAX_GROUP_RR_COUNTERS {
                return self.rr_counter.fetch_add(1, Ordering::Relaxed) % count;
            }
            let entry = map.entry(group_id.to_string()).or_insert(0);
            let cur = *entry;
            *entry = cur.wrapping_add(1);
            return cur % count;
        }
        self.rr_counter.fetch_add(1, Ordering::Relaxed) % count
    }

    /// Ensures a live sticky-session assignment exists when a group/proxy is explicitly targeted via `preferred_id`.
    pub(super) fn ensure_sticky_preferred_assignment(
        &self,
        selected: &UpstreamProxy,
        query: &ProxySelectionQuery,
    ) {
        let sticky_key = sticky_session_key(query);
        let now = Instant::now();
        if let Ok(sessions) = self.sticky_sessions.read() {
            if let Some(existing) = sessions.get(&sticky_key) {
                if existing.proxy_id == selected.id && now < existing.expires_at {
                    return;
                }
            }
        }
        let ttl_secs = selected
            .sticky_session
            .as_ref()
            .filter(|s| s.enabled)
            .map(|s| s.ttl_secs.max(1))
            .unwrap_or(DEFAULT_STICKY_TTL_SECS);
        let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
        let token = if epoch == 1 {
            sticky_key.clone()
        } else {
            format!("{sticky_key}:{epoch}")
        };
        if let Ok(mut sessions) = self.sticky_sessions.write() {
            if let Some(existing) = sessions.get(&sticky_key) {
                if existing.proxy_id == selected.id && now < existing.expires_at {
                    return;
                }
            }
            if sessions.len() >= MAX_STICKY_SESSIONS {
                sessions.retain(|_, v| now < v.expires_at);
                if sessions.len() >= MAX_STICKY_SESSIONS {
                    sessions.clear();
                }
            }
            sessions.insert(
                sticky_key,
                StickyAssignment {
                    proxy_id: selected.id.clone(),
                    pinned_host: None,
                    session_token: token,
                    expires_at: now + Duration::from_secs(ttl_secs),
                },
            );
        }
    }

    /// Materializes a Group/Range Proxy into a concrete node [`UpstreamProxy`] for the active turn,
    /// leaving single-host proxies untouched.
    pub(super) fn materialize_selected_proxy(
        &self,
        selected: UpstreamProxy,
        query: &ProxySelectionQuery,
        strategy: ProxyRotationStrategy,
    ) -> UpstreamProxy {
        let hosts = selected.concrete_hosts();
        if hosts.len() <= 1 {
            return selected;
        }

        if strategy == ProxyRotationStrategy::StickySession {
            let key = sticky_session_key(query);
            let now = Instant::now();
            if let Ok(sessions) = self.sticky_sessions.read() {
                if let Some(existing) = sessions.get(&key) {
                    if existing.proxy_id == selected.id && now < existing.expires_at {
                        if let Some(ref pinned) = existing.pinned_host {
                            if hosts.iter().any(|h| h == pinned) {
                                return selected.materialize_host(pinned);
                            }
                        }
                    }
                }
            }

            let idx = self.next_group_host_index(&selected.id, hosts.len());
            let mut chosen = hosts[idx].clone();
            if let Ok(mut sessions) = self.sticky_sessions.write() {
                if let Some(existing) = sessions.get_mut(&key) {
                    let write_now = Instant::now();
                    if existing.proxy_id == selected.id && write_now < existing.expires_at {
                        if let Some(ref existing_pin) = existing.pinned_host {
                            if hosts.iter().any(|h| h == existing_pin) {
                                // Another concurrent request published a valid pin first; reuse it instead of overwriting.
                                return selected.materialize_host(existing_pin);
                            }
                        }
                        if existing.pinned_host.as_deref() == Some(chosen.as_str())
                            && hosts.len() > 1
                        {
                            let alt_idx = (idx + 1) % hosts.len();
                            chosen = hosts[alt_idx].clone();
                        }
                        existing.pinned_host = Some(chosen.clone());
                    }
                }
            }
            return selected.materialize_host(&chosen);
        }

        let idx = self.next_group_host_index(&selected.id, hosts.len());
        selected.materialize_host(&hosts[idx])
    }
}
