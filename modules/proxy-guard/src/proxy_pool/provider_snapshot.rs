//! Read-only Provider Distribution Snapshot and Per-Provider Cleanliness Scoring (`proxy_pool`).

use super::identity::{is_distinct_sticky_session_instance, same_proxy_identity};
use crate::domain::{CleanProxyTier, UpstreamProxy};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy)]
pub(super) struct ProviderProxySnap {
    pub(super) success_count: u64,
    pub(super) failure_count: u32,
    pub(super) ewma_rate_bps: u32,
    pub(super) signal_penalty: u8,
    pub(super) in_cooldown: bool,
    pub(super) cooldown_until_epoch_secs: Option<u64>,
    pub(super) last_leased_seq: u64,
    pub(super) lease_count: u64,
}

#[derive(Default)]
pub(super) struct ProviderDistributionSnapshot {
    pub(super) has_provider: bool,
    pub(super) by_proxy: HashMap<String, ProviderProxySnap>,
    pub(super) other_active_proxies: HashSet<String>,
    pub(super) other_inflight_proxies: HashSet<String>,
}

impl ProviderDistributionSnapshot {
    pub(super) fn find(&self, proxy: &UpstreamProxy) -> Option<&ProviderProxySnap> {
        self.by_proxy.get(&proxy.id).or_else(|| {
            self.by_proxy
                .iter()
                .find(|(id, _)| {
                    same_proxy_identity(proxy, id)
                        && !is_distinct_sticky_session_instance(proxy, id)
                })
                .map(|(_, v)| v)
        })
    }

    pub(super) fn is_exact_id_in_cooldown(&self, concrete_id: &str) -> bool {
        self.by_proxy
            .get(concrete_id)
            .is_some_and(|s| s.in_cooldown)
    }

    pub(super) fn is_in_provider_cooldown(&self, proxy: &UpstreamProxy) -> bool {
        self.find(proxy).is_some_and(|s| s.in_cooldown)
    }

    pub(super) fn signal_penalty(&self, proxy: &UpstreamProxy) -> u8 {
        self.find(proxy).map_or(0, |s| s.signal_penalty)
    }

    pub(super) fn clean_score(&self, proxy: &UpstreamProxy) -> u8 {
        if self.is_in_provider_cooldown(proxy) {
            return 15;
        }
        let asn_part = u32::from(proxy.asn_lineage_score()) * 35;
        let ewma_bps = self.find(proxy).map_or_else(
            || self.effective_success_rate_bps(proxy),
            |s| {
                let hist = self.effective_success_rate_bps(proxy);
                if s.success_count == 0 && s.failure_count == 0 && s.signal_penalty == 0 {
                    hist
                } else {
                    (s.ewma_rate_bps + hist) / 2
                }
            },
        );
        let health_part = (ewma_bps / 100) * 45;
        let fails = self.effective_failure_count(proxy);
        let freshness_part: u32 = if fails == 0 && !self.in_use_by_same_provider_other_client(proxy)
        {
            2000
        } else if fails == 0 {
            1200
        } else {
            0
        };
        let penalty = u32::from(self.signal_penalty(proxy))
            .saturating_mul(100)
            .saturating_add(fails.saturating_mul(1600));
        let raw = asn_part
            .saturating_add(health_part)
            .saturating_add(freshness_part)
            .saturating_sub(penalty);
        u8::try_from((raw / 100).min(100)).unwrap_or(100)
    }

    pub(super) fn satisfies_clean_tier(&self, proxy: &UpstreamProxy, tier: CleanProxyTier) -> bool {
        match tier {
            CleanProxyTier::Standard | CleanProxyTier::CleanPrefer => true,
            CleanProxyTier::CleanStrict => {
                !proxy.is_datacenter_product()
                    && !self.is_in_provider_cooldown(proxy)
                    && self.signal_penalty(proxy) == 0
                    && self.effective_failure_count(proxy) == 0
                    && self.clean_score(proxy) >= 85
            }
        }
    }

    pub(super) fn in_use_by_same_provider_other_client(&self, proxy: &UpstreamProxy) -> bool {
        self.has_provider
            && (self.other_active_proxies.contains(&proxy.id)
                || self.other_active_proxies.iter().any(|id| {
                    same_proxy_identity(proxy, id)
                        && !is_distinct_sticky_session_instance(proxy, id)
                }))
    }

    pub(super) fn in_inflight_by_other_worker(&self, proxy: &UpstreamProxy) -> bool {
        self.has_provider
            && (self.other_inflight_proxies.contains(&proxy.id)
                || self.other_inflight_proxies.iter().any(|id| {
                    same_proxy_identity(proxy, id)
                        && !is_distinct_sticky_session_instance(proxy, id)
                }))
    }

    pub(super) fn effective_failure_count(&self, proxy: &UpstreamProxy) -> u32 {
        if self.has_provider {
            if let Some(st) = self.find(proxy) {
                return st.failure_count;
            }
        }
        proxy.failure_count
    }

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

    pub(super) fn provider_only_failure_count(&self, proxy: &UpstreamProxy) -> u32 {
        self.find(proxy).map_or(0, |s| s.failure_count)
    }

    pub(super) fn is_provider_degraded(&self, proxy: &UpstreamProxy) -> bool {
        self.is_in_provider_cooldown(proxy)
            || self.signal_penalty(proxy) > 0
            || self
                .find(proxy)
                .is_some_and(|s| s.failure_count > 0 && s.ewma_rate_bps < 7_000)
    }

    pub(super) fn provider_clean_score(&self, proxy: &UpstreamProxy) -> u8 {
        if self.is_in_provider_cooldown(proxy) {
            return 15;
        }
        let asn_part = u32::from(proxy.asn_lineage_score()) * 35;
        let ewma_bps = self.find(proxy).map_or(9_500, |s| s.ewma_rate_bps);
        let health_part = (ewma_bps / 100) * 45;
        let fails = self.provider_only_failure_count(proxy);
        let freshness_part: u32 = if fails == 0 && !self.in_use_by_same_provider_other_client(proxy)
        {
            2000
        } else if fails == 0 {
            1200
        } else {
            0
        };
        let penalty = u32::from(self.signal_penalty(proxy))
            .saturating_mul(100)
            .saturating_add(fails.saturating_mul(1600));
        let raw = asn_part
            .saturating_add(health_part)
            .saturating_add(freshness_part)
            .saturating_sub(penalty);
        u8::try_from((raw / 100).min(100)).unwrap_or(100)
    }

    pub(super) fn has_provider_stats(&self) -> bool {
        !self.by_proxy.is_empty()
    }

    pub(super) fn last_leased_seq(&self, proxy: &UpstreamProxy) -> u64 {
        self.find(proxy).map_or(0, |s| s.last_leased_seq)
    }
}
