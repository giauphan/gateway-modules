//! Group / Range Proxy Host Materialization Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Resolves a single stored Group Proxy record (e.g. `jp-tok-v150-159.prod.surfshark.com:443`)
//! into a concrete node hostname per selection turn (`round_robin` / `sticky_session` / failover).

use super::identity::{now_epoch_secs, same_proxy_identity};
use super::provider_distribution::ProviderDistributionSnapshot;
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
        if let Ok(mut unhealthy) = self.group_unhealthy_hosts.write() {
            unhealthy.retain(|id, _| live_ids.contains(id.as_str()));
        }
    }

    /// Records per-host health for a multi-host group proxy.
    /// Healthy hosts are cleared from quarantine; failed hosts are quarantined until `now + ttl_secs`.
    pub(super) fn record_group_host_health_impl(
        &self,
        group_id: &str,
        outcomes: &[(String, bool, u64)],
    ) {
        if outcomes.is_empty() {
            return;
        }
        let now = now_epoch_secs();
        if let Ok(mut map) = self.group_unhealthy_hosts.write() {
            let entry = map.entry(group_id.to_string()).or_default();
            for (host, healthy, ttl_secs) in outcomes {
                let key = host.trim().to_ascii_lowercase();
                if key.is_empty() {
                    continue;
                }
                if *healthy {
                    entry.remove(&key);
                } else {
                    entry.insert(key, now.saturating_add((*ttl_secs).max(60)));
                }
            }
            entry.retain(|_, until| *until > now);
            if entry.is_empty() {
                map.remove(group_id);
            }
        }
    }

    /// Returns the concrete hosts for `group`, filtering out any hosts currently quarantined,
    /// explicitly excluded (`exclude_ids`), in provider cooldown, or blocked for `(client_ip, provider)`
    /// (falling back to all hosts only if every host is excluded).
    pub(super) fn healthy_hosts_for_group(
        &self,
        group: &UpstreamProxy,
        query: &ProxySelectionQuery,
        provider_snap: Option<&ProviderDistributionSnapshot>,
    ) -> Vec<String> {
        let all_hosts = group.concrete_hosts();
        if all_hosts.len() <= 1 {
            return all_hosts;
        }
        let now = now_epoch_secs();
        let client_ip = query
            .client_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let provider = query.provider.as_deref();
        let blocked_guard = self.group_unhealthy_hosts.read().ok();
        let blocked_map = blocked_guard.as_ref().and_then(|m| m.get(&group.id));

        let healthy: Vec<String> = all_hosts
            .iter()
            .filter(|h| {
                let key = h.trim().to_ascii_lowercase();
                let is_quarantined = blocked_map
                    .and_then(|b| b.get(&key))
                    .is_some_and(|&until| until > now);
                if is_quarantined {
                    return false;
                }
                let needs_concrete_check =
                    client_ip.is_some() || !query.exclude_ids.is_empty() || provider_snap.is_some();
                if needs_concrete_check {
                    let concrete = group.materialize_host(h).with_concrete_lease_id();
                    if query.exclude_ids.iter().any(|ex| {
                        concrete.id.eq_ignore_ascii_case(ex.trim())
                            || same_proxy_identity(&concrete, ex)
                    }) {
                        return false;
                    }
                    if let Some(ip) = client_ip {
                        if self.client_ip_blocks.is_blocked(ip, provider, &concrete.id) {
                            return false;
                        }
                    }
                    if provider_snap.is_some_and(|snap| snap.is_in_provider_cooldown(&concrete)) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        if healthy.is_empty() {
            all_hosts
        } else {
            healthy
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
        self.next_group_host_index_with_live(group_id, count, is_live)
    }

    /// Lock-free (with respect to `self.proxies`) variant for callers already holding
    /// a `self.proxies.read()` guard, preventing reentrant `RwLock` deadlocks.
    pub(super) fn next_group_host_index_with_live(
        &self,
        group_id: &str,
        count: usize,
        is_live: bool,
    ) -> usize {
        if count <= 1 || !is_live {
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
                    crate::domain::evict_oldest_by_key(
                        &mut sessions,
                        MAX_STICKY_SESSIONS,
                        |_, v| v.expires_at,
                    );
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
        provider_snap: Option<&ProviderDistributionSnapshot>,
    ) -> UpstreamProxy {
        self.materialize_selected_proxy_with_proxies(selected, query, strategy, None, provider_snap)
    }

    /// Materializes a Group/Range Proxy without re-acquiring `self.proxies.read()` when the caller
    /// already holds a read guard snapshot (`locked_proxies = Some(slice)`).
    pub(super) fn materialize_selected_proxy_with_proxies(
        &self,
        selected: UpstreamProxy,
        query: &ProxySelectionQuery,
        strategy: ProxyRotationStrategy,
        locked_proxies: Option<&[UpstreamProxy]>,
        provider_snap: Option<&ProviderDistributionSnapshot>,
    ) -> UpstreamProxy {
        let hosts = self.healthy_hosts_for_group(&selected, query, provider_snap);
        if hosts.len() <= 1 {
            if let Some(only) = hosts.first() {
                if selected.group_size() > 1 {
                    return selected.materialize_host(only);
                }
            }
            return selected;
        }

        let next_idx = |group_id: &str, count: usize| -> usize {
            match locked_proxies {
                Some(slice) => {
                    let is_live = slice.iter().any(|p| p.id == group_id);
                    self.next_group_host_index_with_live(group_id, count, is_live)
                }
                None => self.next_group_host_index(group_id, count),
            }
        };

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

            let idx = next_idx(&selected.id, hosts.len());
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

        if query.provider.is_some() {
            if let Some(snap) = provider_snap {
                let scored: Vec<_> = hosts
                    .iter()
                    .map(|h| {
                        let concrete = selected.materialize_host(h).with_concrete_lease_id();
                        let in_use = if query.round_robin {
                            snap.in_inflight_by_other_worker(&concrete)
                        } else {
                            snap.in_use_by_same_provider_other_client(&concrete)
                        };
                        let rank = (
                            in_use,
                            snap.is_provider_degraded(&concrete),
                            snap.signal_penalty(&concrete),
                            snap.provider_only_failure_count(&concrete),
                            snap.last_leased_seq(&concrete),
                        );
                        (h, rank)
                    })
                    .collect();
                if let Some(min_rank) = scored.iter().map(|(_, r)| *r).min() {
                    let tied: Vec<&String> = scored
                        .into_iter()
                        .filter(|(_, r)| *r == min_rank)
                        .map(|(h, _)| h)
                        .collect();
                    if tied.len() == 1 {
                        return selected.materialize_host(tied[0]);
                    }
                    let idx = next_idx(&selected.id, tied.len());
                    return selected.materialize_host(tied[idx]);
                }
            }
        }

        let idx = next_idx(&selected.id, hosts.len());
        selected.materialize_host(&hosts[idx])
    }
}
