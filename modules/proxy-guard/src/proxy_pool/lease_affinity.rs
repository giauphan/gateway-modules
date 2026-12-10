//! Short-TTL Lease Affinity Helpers for Data-Plane `:3128` Connections.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::client_blocks::is_proxy_blocked_for_client_ids;
use super::identity::{now_epoch_secs, same_proxy_identity};
use super::provider_distribution::ProviderDistributionSnapshot;
use super::selection::is_proxy_saturated;
use super::ProxyPool;
use crate::domain::{countries_match, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use std::collections::HashMap;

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
    ) -> Option<UpstreamProxy> {
        let should_reuse = query.lease_affinity
            && (strategy == ProxyRotationStrategy::DynamicClean || query.session_id.is_some())
            && query.preferred_id.is_none()
            && query.exclude_ids.is_empty();
        if !should_reuse {
            return None;
        }
        let leased_id = self.provider_dist.get_active_lease(
            caller_key,
            query.provider.as_deref(),
            query.country.as_deref(),
            query.pool.as_deref(),
        )?;
        let now_secs = now_epoch_secs();
        if let Some(found) = guard.iter().find(|p| {
            (p.id == leased_id || same_proxy_identity(p, &leased_id))
                && p.enabled
                && !p.has_malformed_auth_username()
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !provider_snap.is_in_provider_cooldown(p)
                && !is_proxy_saturated(&p.id, slots, max_concurrent)
                && !is_proxy_blocked_for_client_ids(p, blocked_for_client)
                && query
                    .pool
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none_or(|pool| p.matches_pool(pool))
                && query.country.as_deref().is_none_or(|c| {
                    p.country
                        .as_deref()
                        .is_some_and(|pc| countries_match(pc, c))
                })
        }) {
            let leased_proxy = if found.group_size() > 1 {
                found
                    .concrete_hosts()
                    .into_iter()
                    .find_map(|h| {
                        let mat = found.materialize_host(&h);
                        (mat.id == leased_id || mat.concrete_id() == leased_id).then_some(mat)
                    })
                    .unwrap_or_else(|| {
                        self.materialize_selected_proxy(found.clone(), query, strategy)
                    })
            } else {
                found.clone()
            };
            self.record_active_lease_for_proxy(caller_key, query, &leased_proxy);
            return Some(leased_proxy);
        }

        self.provider_dist.invalidate_active_lease(
            caller_key,
            query.provider.as_deref(),
            query.country.as_deref(),
            query.pool.as_deref(),
        );
        None
    }

    pub(super) fn record_active_lease_for_proxy(
        &self,
        caller_key: &str,
        query: &ProxySelectionQuery,
        proxy: &UpstreamProxy,
    ) {
        if caller_key.is_empty()
            || !query
                .provider
                .as_deref()
                .is_some_and(|p| !p.trim().is_empty())
        {
            return;
        }
        let ttl_secs = proxy
            .sticky_session
            .as_ref()
            .filter(|s| s.enabled)
            .map(|s| s.ttl_secs);
        self.provider_dist.record_active_lease(
            caller_key,
            query.provider.as_deref(),
            query.country.as_deref(),
            query.pool.as_deref(),
            &proxy.id,
            ttl_secs,
        );
    }
}
