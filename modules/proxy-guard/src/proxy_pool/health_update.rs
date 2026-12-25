//! Health & Quarantine State Updates for `ProxyPool`.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::identity::{
    is_distinct_sticky_session_instance, now_epoch_secs, same_proxy_identity,
    LOOPBACK_CIRCUIT_BREAKER_COOLDOWN_SECS, LOOPBACK_UNHEALTHY_FAILURE_THRESHOLD,
};
use super::{ProxyPool, DAEMON_HEALTH_PERSIST_BATCH};
use crate::domain::{
    is_dirty_ip_rotatable_error, is_proxy_ingress_unreachable_error, is_timeout_or_congestion_error,
};
use std::sync::atomic::Ordering;

impl ProxyPool {
    pub(super) fn apply_health_update(
        &self,
        id: &str,
        success: bool,
        failure_weight: u32,
        quarantine_ttl_secs: Option<u64>,
        cooldown_ttl_secs: Option<u64>,
        error_reason: Option<&str>,
    ) {
        self.bandit_ewma
            .record_outcome(id, None, success, f64::from(failure_weight.max(1)));
        self.persist_bandit_ewma_if_due(!success);

        let mut flush_now = !success
            || quarantine_ttl_secs.is_some()
            || cooldown_ttl_secs.is_some()
            || !self.batch_daemon_mode.load(Ordering::Relaxed);

        let updated_snapshot = if let Ok(mut list) = self.proxies.write() {
            let target_pos = list
                .iter()
                .position(|p| p.id == id)
                .or_else(|| list.iter().position(|p| same_proxy_identity(p, id)))
                .or_else(|| {
                    let mut parts = id.splitn(3, ':');
                    let host = parts.next()?;
                    let port = parts.next()?.parse::<u16>().ok()?;
                    list.iter()
                        .position(|p| p.host == host && p.port == port)
                        .or_else(|| {
                            list.iter().position(|p| {
                                p.port == port
                                    && p.group_size() > 1
                                    && p.concrete_hosts()
                                        .iter()
                                        .any(|h| h.eq_ignore_ascii_case(host))
                            })
                        })
                });

            if let Some(pos) = target_pos {
                let p = &mut list[pos];
                // 3-way health attribution for leased sticky sessions on rotating RESI gateways:
                // 1. `ingress_unreachable`: proxy POP TCP/DNS failed -> uncapped failure (`-> Failing`).
                // 2. `per_session_exit_stall`: single sticky exit router timed out / dirty IP while
                //    gateway ingress is live -> rotate session + EWMA only, keeping base gateway at
                //    `failure_count == 0` (`Healthy`, no false yellow `Recovering` badge).
                // 3. Generic bare `success: false` (no reason) -> soft tie-breaker (`< threshold`)
                //    for `lowest_failures` routing without locking out a sole rotating gateway.
                let ingress_unreachable = is_proxy_ingress_unreachable_error(error_reason);
                let is_sticky_instance_non_auth_failure = !success
                    && quarantine_ttl_secs.is_none()
                    && !ingress_unreachable
                    && is_distinct_sticky_session_instance(p, id);
                let is_per_session_exit_stall = is_sticky_instance_non_auth_failure
                    && (is_timeout_or_congestion_error(error_reason)
                        || is_dirty_ip_rotatable_error(error_reason));
                // If this update targets a single materialized host within a multi-host group
                // (e.g. `uk-gla-v103.prod.surfshark.com:443:user` != group id), isolate only that
                // host instead of quarantining or failing the entire healthy group.
                if p.group_size() > 1 && id != p.id {
                    if let Some(host_part) = id.split(':').next().filter(|h| !h.trim().is_empty()) {
                        let ttl = quarantine_ttl_secs.or(cooldown_ttl_secs).unwrap_or(900);
                        self.record_group_host_health_impl(
                            &p.id,
                            &[(host_part.to_string(), success, ttl)],
                        );
                        if success {
                            p.success_count = p.success_count.saturating_add(1);
                            if !flush_now {
                                let dirty =
                                    self.dirty_health_count.fetch_add(1, Ordering::Relaxed) + 1;
                                if dirty >= DAEMON_HEALTH_PERSIST_BATCH {
                                    flush_now = true;
                                }
                            }
                            if flush_now {
                                self.dirty_health_count.store(0, Ordering::Relaxed);
                                let snapshot = list.clone();
                                drop(list);
                                if let Err(e) = self.storage.save_proxy_health(&snapshot) {
                                    eprintln!(
                                        "[proxy-guard] Warning: Failed to persist proxy health result: {e}"
                                    );
                                }
                            }
                        }
                        return;
                    }
                }
                if success {
                    if p.failure_count > 0
                        || p.quarantined_until_epoch_secs.is_some()
                        || p.cooldown_until_epoch_secs.is_some()
                        || p.last_error.is_some()
                    {
                        flush_now = true;
                    }
                    p.success_count = p.success_count.saturating_add(1);
                    p.failure_count = 0;
                    p.quarantined_until_epoch_secs = None;
                    p.cooldown_until_epoch_secs = None;
                    p.last_error = None;
                    p.last_error_at = None;
                } else {
                    if is_per_session_exit_stall {
                        // Keep base rotating gateway failure_count untouched.
                    } else if is_sticky_instance_non_auth_failure {
                        let max_soft_failures = p.unhealthy_failure_threshold().saturating_sub(1);
                        p.failure_count = p
                            .failure_count
                            .saturating_add(failure_weight)
                            .min(max_soft_failures);
                    } else {
                        p.failure_count = p.failure_count.saturating_add(failure_weight);
                    }
                    if let Some(ttl) = quarantine_ttl_secs {
                        p.quarantined_until_epoch_secs = Some(now_epoch_secs().saturating_add(ttl));
                    }
                    let effective_cooldown = if is_sticky_instance_non_auth_failure {
                        None
                    } else {
                        cooldown_ttl_secs.or_else(|| {
                            (p.is_loopback_host()
                                && quarantine_ttl_secs.is_none()
                                && p.failure_count >= LOOPBACK_UNHEALTHY_FAILURE_THRESHOLD)
                                .then_some(LOOPBACK_CIRCUIT_BREAKER_COOLDOWN_SECS)
                        })
                    };
                    if let Some(ttl) = effective_cooldown {
                        let until = now_epoch_secs().saturating_add(ttl);
                        p.cooldown_until_epoch_secs = Some(
                            p.cooldown_until_epoch_secs
                                .map_or(until, |existing| existing.max(until)),
                        );
                    }
                    if !is_per_session_exit_stall {
                        if let Some(reason) = error_reason.map(str::trim).filter(|s| !s.is_empty())
                        {
                            let truncated: String = reason.chars().take(240).collect();
                            p.last_error = Some(truncated);
                            p.last_error_at = Some(crate::service::current_utc_time_str());
                        }
                    }
                }
                if !flush_now {
                    let dirty = self.dirty_health_count.fetch_add(1, Ordering::Relaxed) + 1;
                    if dirty >= DAEMON_HEALTH_PERSIST_BATCH {
                        flush_now = true;
                    }
                }
                if flush_now {
                    self.dirty_health_count.store(0, Ordering::Relaxed);
                    Some(list.clone())
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some(snapshot) = updated_snapshot {
            if let Err(e) = self.storage.save_proxy_health(&snapshot) {
                eprintln!("[proxy-guard] Warning: Failed to persist proxy health result: {e}");
            }
        }
    }
}
