//! Short-TTL Lease Affinity Helpers for Data-Plane `:3128` Connections.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::client_blocks::is_proxy_blocked_for_client_ids;
use super::identity::{now_epoch_secs, same_proxy_identity};
use super::provider_distribution::ProviderDistributionSnapshot;
use super::selection::is_proxy_saturated;
use super::ProxyPool;
use crate::domain::{
    countries_match, is_proxy_allowed_for_resi_policy, ProxyRotationStrategy, ProxySelectionQuery,
    UpstreamProxy,
};
use std::collections::HashMap;

fn lease_geo_scope(query: &ProxySelectionQuery, preferred_countries: &[String]) -> Option<String> {
    let base = query
        .effective_target_country()
        .or_else(|| query.normalized_region().map(|r| format!("region:{r}")))
        .or_else(|| {
            (!preferred_countries.is_empty())
                .then(|| format!("pref:{}", preferred_countries.join(",")))
        });
    let excl = query.normalized_excluded_countries();
    match (base, excl.is_empty()) {
        (b, true) => b,
        (Some(b), false) => Some(format!("{b}:excl={}", excl.join(","))),
        (None, false) => Some(format!("excl:{}", excl.join(","))),
    }
}

impl ProxyPool {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_resolve_active_lease(
        &self,
        guard: &[UpstreamProxy],
        query: &ProxySelectionQuery,
        strategy: ProxyRotationStrategy,
        caller_key: &str,
        slots: &HashMap<String, usize>,
        max_concurrent: usize,
        blocked_for_client: &[String],
        provider_snap: &ProviderDistributionSnapshot,
        resi_allowed_providers: &[String],
        preferred_countries: &[String],
    ) -> Option<UpstreamProxy> {
        let strategy_supports_affinity = !matches!(
            strategy,
            ProxyRotationStrategy::RoundRobin
                | ProxyRotationStrategy::Random
                | ProxyRotationStrategy::P2cPeakEwma
        );
        let should_reuse = query.lease_affinity
            && !query.round_robin
            && (strategy_supports_affinity || query.session_id.is_some())
            && query.preferred_id.is_none()
            && query.exclude_ids.is_empty();
        if !should_reuse {
            return None;
        }
        let target_ccs = match query.effective_target_countries() {
            Some(ccs) if ccs.is_empty() => return None,
            Some(ccs) => ccs,
            None => Vec::new(),
        };
        let target_cc = target_ccs.first().cloned();
        let geo_scope = lease_geo_scope(query, preferred_countries);
        let leased_id = self.provider_dist.get_active_lease(
            caller_key,
            query.provider.as_deref(),
            geo_scope.as_deref(),
            query.pool.as_deref(),
        )?;
        let now_secs = now_epoch_secs();
        let target_reg = query.normalized_region();
        if let Some(base_proxy) = guard.iter().find_map(|p| {
            let base_ok = (p.id == leased_id || same_proxy_identity(p, &leased_id))
                && !(target_cc.is_some() && p.is_region_only())
                && !query.is_proxy_country_excluded(p)
                && target_reg
                    .as_deref()
                    .is_none_or(|reg| p.matches_region(reg))
                && p.enabled
                && !p.has_malformed_auth_username()
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !provider_snap.is_in_provider_cooldown(p)
                && provider_snap.satisfies_clean_tier(p, query.clean_tier())
                && !is_proxy_saturated(&p.id, slots, max_concurrent)
                && !is_proxy_blocked_for_client_ids(p, blocked_for_client)
                && is_proxy_allowed_for_resi_policy(
                    p,
                    query.provider.as_deref(),
                    resi_allowed_providers,
                )
                && query
                    .pool
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none_or(|pool| p.matches_pool(pool));
            if !base_ok {
                return None;
            }
            if target_ccs.is_empty() {
                return Some(p.clone());
            }
            if let Some(matched_cc) = p.country.as_deref().and_then(|pc| {
                target_ccs
                    .iter()
                    .find(|tc| countries_match(pc, tc))
                    .map(String::as_str)
            }) {
                p.ensure_auth_matches_country(matched_cc)
            } else {
                target_cc.as_deref().and_then(|cc| p.adapt_country(cc))
            }
        }) {
            let leased_proxy = if base_proxy.group_size() > 1 {
                base_proxy
                    .concrete_hosts()
                    .into_iter()
                    .find_map(|h| {
                        let mat = base_proxy.materialize_host(&h);
                        (mat.id == leased_id || mat.concrete_id() == leased_id).then_some(mat)
                    })
                    .unwrap_or_else(|| {
                        self.materialize_selected_proxy_with_proxies(
                            base_proxy,
                            query,
                            strategy,
                            Some(guard),
                            Some(provider_snap),
                        )
                    })
            } else {
                base_proxy
            };
            self.record_active_lease_for_proxy(
                caller_key,
                query,
                &leased_proxy,
                preferred_countries,
            );
            return Some(leased_proxy);
        }

        self.provider_dist.invalidate_active_lease(
            caller_key,
            query.provider.as_deref(),
            geo_scope.as_deref(),
            query.pool.as_deref(),
        );
        None
    }

    pub(super) fn record_active_lease_for_proxy(
        &self,
        caller_key: &str,
        query: &ProxySelectionQuery,
        proxy: &UpstreamProxy,
        preferred_countries: &[String],
    ) {
        if query.round_robin
            || caller_key.is_empty()
            || !query
                .provider
                .as_deref()
                .is_some_and(|p| !p.trim().is_empty())
        {
            return;
        }
        let geo_scope = lease_geo_scope(query, preferred_countries);
        let ttl_secs = proxy
            .sticky_session
            .as_ref()
            .filter(|s| s.enabled)
            .map(|s| s.ttl_secs);
        self.provider_dist.record_active_lease(
            caller_key,
            query.provider.as_deref(),
            geo_scope.as_deref(),
            query.pool.as_deref(),
            &proxy.id,
            ttl_secs,
        );
    }
}
