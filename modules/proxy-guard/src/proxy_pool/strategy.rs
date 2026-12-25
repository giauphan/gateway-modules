//! Rotation Strategy Dispatching for `ProxyPool`.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::identity::{is_healthy_or_half_open, now_epoch_secs};
use super::provider_distribution::ProviderDistributionSnapshot;
use super::selection::{
    pick_least_recently_used_with_cursor, select_dynamic_clean_candidate,
    select_provider_aware_round_robin,
};
use super::sticky::{sticky_session_key, DEFAULT_STICKY_TTL_SECS};
use super::{ProxyPool, DAEMON_HEALTH_PERSIST_BATCH};
use crate::domain::{ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

impl ProxyPool {
    pub(super) fn persist_rr_counter_if_due(&self, next: usize) {
        if self.batch_daemon_mode.load(Ordering::Relaxed) {
            let count = self.dirty_rr_count.fetch_add(1, Ordering::Relaxed) + 1;
            if count < DAEMON_HEALTH_PERSIST_BATCH {
                return;
            }
        }
        self.dirty_rr_count.store(0, Ordering::Relaxed);
        if let Err(e) = self.storage.save_rr_counter(next) {
            eprintln!("[proxy-guard] Warning: Failed to persist round-robin counter: {e}");
        }
    }

    pub(super) fn apply_strategy(
        &self,
        strategy: ProxyRotationStrategy,
        candidates: &[Cow<'_, UpstreamProxy>],
        query: &ProxySelectionQuery,
        active_slots: &HashMap<String, usize>,
        provider_snap: &ProviderDistributionSnapshot,
        client_cursor: Option<usize>,
    ) -> Option<UpstreamProxy> {
        if candidates.is_empty() {
            return None;
        }
        let now_secs = now_epoch_secs();
        let healthy: Vec<&UpstreamProxy> = candidates
            .iter()
            .map(Cow::as_ref)
            .filter(|p| is_healthy_or_half_open(p, now_secs))
            .collect();
        let active: Vec<&UpstreamProxy> = if !healthy.is_empty() {
            healthy
        } else {
            candidates.iter().map(Cow::as_ref).collect()
        };

        match strategy {
            ProxyRotationStrategy::StickySession => {
                let sticky_key = sticky_session_key(query);
                let now = Instant::now();
                let mut expired_proxy_id: Option<String> = None;
                if let Ok(sessions) = self.sticky_sessions.read() {
                    if let Some(assignment) = sessions.get(&sticky_key) {
                        if now < assignment.expires_at {
                            if let Some(p) = active.iter().find(|p| p.id == assignment.proxy_id) {
                                return Some((*p).clone());
                            }
                        } else {
                            expired_proxy_id = Some(assignment.proxy_id.clone());
                        }
                    }
                }
                // After the 10-minute window expires, prefer a DIFFERENT proxy IP when available.
                let rotation_pool: Vec<&UpstreamProxy> = if let Some(ref prev_id) = expired_proxy_id
                {
                    let others: Vec<&UpstreamProxy> = active
                        .iter()
                        .copied()
                        .filter(|p| p.id != *prev_id)
                        .collect();
                    if others.is_empty() {
                        active
                    } else {
                        others
                    }
                } else {
                    active
                };
                let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % rotation_pool.len();
                let selected = rotation_pool[idx].clone();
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
                self.record_sticky_assignment(
                    sticky_key,
                    selected.id.clone(),
                    token,
                    Duration::from_secs(ttl_secs),
                    now,
                );
                Some(selected)
            }
            ProxyRotationStrategy::LowestFailures => {
                let prov = query.provider.as_deref();
                let key_for = |p: &UpstreamProxy| {
                    (
                        p.failure_count,
                        self.bandit_ewma.decayed_failure_tenths(p, prov),
                        self.bandit_ewma.latency_10ms_bucket(p),
                    )
                };
                let min_key = candidates.iter().map(|p| key_for(p)).min()?;
                let tied: Vec<&UpstreamProxy> = candidates
                    .iter()
                    .map(Cow::as_ref)
                    .filter(|p| key_for(p) == min_key)
                    .collect();
                if tied.len() == 1 {
                    return Some(tied[0].clone());
                }
                if let Some(cursor) = client_cursor {
                    return pick_least_recently_used_with_cursor(
                        tied,
                        active_slots,
                        provider_snap,
                        cursor,
                    );
                }
                let current = self.rr_counter.fetch_add(1, Ordering::Relaxed);
                let next = current.wrapping_add(1);
                self.persist_rr_counter_if_due(next);
                let idx = current % tied.len();
                Some(tied[idx].clone())
            }
            ProxyRotationStrategy::Random => {
                if active.len() <= 1 {
                    return active.first().map(|p| (*p).clone());
                }
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as usize)
                    .unwrap_or(0);
                let count = self.rr_counter.fetch_add(1, Ordering::Relaxed);
                let mixed = (nanos.rotate_left(17) ^ count).wrapping_mul(0x9e3779b97f4a7c15);
                let idx = mixed % active.len();
                Some(active[idx].clone())
            }
            ProxyRotationStrategy::RoundRobin => {
                if query.round_robin && query.provider.is_some() {
                    let rr_cursor = self
                        .provider_dist
                        .next_provider_rr_cursor(query.provider.as_deref());
                    return select_provider_aware_round_robin(
                        &active,
                        provider_snap,
                        active_slots,
                        rr_cursor,
                        query.clean_tier(),
                    );
                }
                if !query.round_robin {
                    if let Some(cursor) = client_cursor {
                        return pick_least_recently_used_with_cursor(
                            active,
                            active_slots,
                            provider_snap,
                            cursor,
                        );
                    }
                }
                let current = self.rr_counter.fetch_add(1, Ordering::Relaxed);
                let next = current.wrapping_add(1);
                self.persist_rr_counter_if_due(next);
                let idx = current % active.len();
                Some(active[idx].clone())
            }
            ProxyRotationStrategy::DynamicClean | ProxyRotationStrategy::CleanStrict => {
                select_dynamic_clean_candidate(
                    &active,
                    active_slots,
                    &self.rr_counter,
                    &self.resi_rr_counter,
                    provider_snap,
                    client_cursor,
                    Some((&self.bandit_ewma, query.provider.as_deref())),
                )
            }
            ProxyRotationStrategy::CostBandit => self.bandit_ewma.select_cost_bandit(
                &active,
                active_slots,
                query.provider.as_deref(),
                provider_snap,
            ),
            ProxyRotationStrategy::P2cPeakEwma => self.bandit_ewma.select_p2c_peak_ewma(
                &active,
                active_slots,
                query.provider.as_deref(),
                provider_snap,
            ),
        }
    }
}
