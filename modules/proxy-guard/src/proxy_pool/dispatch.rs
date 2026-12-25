//! Proxy Pool Selection, Failover, and Feedback Dispatching.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::client_blocks::is_proxy_blocked_for_client_ids;
use super::identity::{is_proxy_ingress_excluded, now_epoch_secs, same_proxy_identity};
use super::provider_distribution::{effective_client_key, ProviderDistributionSnapshot};
use super::selection::{
    filter_candidates, is_proxy_saturated, narrow_candidates_by_preferred_countries,
    CandidateFilterContext,
};
use super::selection_fallback::{select_fallback_candidate, FallbackContext};
use super::ProxyPool;
use crate::domain::{
    countries_match, extract_country_from_username, extract_inline_session_token_from_id,
    is_proxy_allowed_for_resi_policy, ProxyFeedbackSignal, ProxyRotationStrategy,
    ProxySelectionQuery, UpstreamProxy,
};
use crate::ports::ProxyPoolManagementPort;
use std::collections::HashMap;
use std::sync::atomic::Ordering;

impl ProxyPool {
    fn resolve_effective_strategy(&self, query: &ProxySelectionQuery) -> ProxyRotationStrategy {
        if query.strategy == Some(ProxyRotationStrategy::CleanStrict) {
            ProxyRotationStrategy::CleanStrict
        } else if query.round_robin {
            ProxyRotationStrategy::RoundRobin
        } else if query.dynamic_clean {
            ProxyRotationStrategy::DynamicClean
        } else {
            query.strategy.unwrap_or_else(|| {
                self.strategy
                    .read()
                    .map(|s| *s)
                    .unwrap_or(ProxyRotationStrategy::RoundRobin)
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_preferred_proxy(
        guard: &[UpstreamProxy],
        query: &ProxySelectionQuery,
        now_secs: u64,
        slots: &HashMap<String, usize>,
        max_concurrent: usize,
        blocked_for_client: &[String],
        provider_snap: &ProviderDistributionSnapshot,
        resi_allowed_providers: &[String],
    ) -> Option<UpstreamProxy> {
        let pref_id = query
            .preferred_id
            .as_deref()
            .filter(|_| !query.round_robin)?;
        let req_ccs = match query.effective_target_countries() {
            Some(ccs) if ccs.is_empty() => return None,
            Some(ccs) => ccs,
            None => Vec::new(),
        };
        let req_cc = req_ccs.first().cloned();
        let req_reg = query.normalized_region();
        if query
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && !matches!(
                        s.to_ascii_lowercase().as_str(),
                        "*" | "any" | "all" | "auto" | "none" | "-"
                    )
            })
            .is_some()
            && req_reg.is_none()
        {
            return None;
        }
        guard.iter().find_map(|p| {
            let eligible = (p.id == pref_id || same_proxy_identity(p, pref_id))
                && !(req_cc.is_some() && p.is_region_only())
                && !query.is_proxy_country_excluded(p)
                && req_reg
                    .as_deref()
                    .is_none_or(|target_reg| p.matches_region(target_reg))
                && query
                    .pool
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none_or(|pool| p.matches_pool(pool))
                && query
                    .tag
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none_or(|tag| {
                        matches!(
                            tag.to_ascii_lowercase().as_str(),
                            "allow_heavy" | "allowheavy" | "allow-heavy" | "unmetered"
                        ) || p.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
                    })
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
                && !query
                    .exclude_ids
                    .iter()
                    .any(|ex| same_proxy_identity(p, ex));
            if !eligible {
                return None;
            }
            if !req_ccs.is_empty() && !p.is_region_only() {
                if let Some(matched_cc) = p.country.as_deref().and_then(|pc| {
                    req_ccs
                        .iter()
                        .find(|tc| countries_match(pc, tc))
                        .map(String::as_str)
                }) {
                    return p.ensure_auth_matches_country(matched_cc);
                }
            }
            let pref_cc = if req_cc.is_none() && !p.is_region_only() {
                pref_id
                    .splitn(3, ':')
                    .nth(2)
                    .and_then(extract_country_from_username)
                    .filter(|cc| !query.is_country_excluded(cc))
            } else {
                None
            };
            let eff_cc = req_cc.as_deref().or(pref_cc.as_deref());
            match eff_cc {
                None => Some(p.clone()),
                Some(c)
                    if !p.is_region_only()
                        && p.country
                            .as_deref()
                            .is_some_and(|pc| countries_match(pc, c)) =>
                {
                    p.ensure_auth_matches_country(c)
                }
                Some(c) if !p.is_region_only() => p
                    .adapt_country(c)
                    .or_else(|| req_cc.is_none().then(|| p.clone())),
                Some(_) => None,
            }
        })
    }

    pub(super) fn select_proxy_impl(&self, query: &ProxySelectionQuery) -> Option<UpstreamProxy> {
        let guard = self.proxies.read().ok()?;
        if guard.is_empty() {
            return None;
        }

        let now_secs = now_epoch_secs();
        let strategy = self.resolve_effective_strategy(query);
        let max_concurrent = self.max_concurrent_per_proxy.load(Ordering::Relaxed);
        let caller_key =
            effective_client_key(query.client_ip.as_deref(), query.session_id.as_deref());
        let slots = self.slots_for_strategy_and_caller(max_concurrent, strategy, &caller_key);
        let blocked_for_client = self
            .client_ip_blocks
            .blocked_ids_for_client(query.client_ip.as_deref(), query.provider.as_deref());
        let provider_snap = self
            .provider_dist
            .snapshot_for_provider(query.provider.as_deref(), &caller_key);
        let resi_allowed_providers = self.get_resi_allowed_providers();
        let preferred_ccs = self.resolve_preferred_countries_for_query(query);
        let req_cc = query.effective_target_country();

        if let Some(leased_proxy) = self.try_resolve_active_lease(
            &guard,
            query,
            strategy,
            &caller_key,
            &slots,
            max_concurrent,
            &blocked_for_client,
            &provider_snap,
            &resi_allowed_providers,
            &preferred_ccs,
        ) {
            drop(guard);
            let target_cc = leased_proxy
                .country
                .clone()
                .or_else(|| req_cc.clone())
                .or_else(|| preferred_ccs.first().cloned());
            let effective_session =
                self.resolve_effective_session_token(&leased_proxy, query, strategy);
            return if let Some(token) = effective_session {
                Some(leased_proxy.with_sticky_session_for(&token, target_cc.as_deref()))
            } else {
                Some(leased_proxy)
            };
        }

        let client_cursor = self
            .provider_dist
            .next_cursor(&caller_key, query.provider.as_deref());
        let filter_ctx = CandidateFilterContext {
            strategy,
            active_slots: &slots,
            max_concurrent,
            blocked_for_client: &blocked_for_client,
            provider_snap: &provider_snap,
            resi_allowed_providers: &resi_allowed_providers,
        };

        let preferred = Self::resolve_preferred_proxy(
            &guard,
            query,
            now_secs,
            &slots,
            max_concurrent,
            &blocked_for_client,
            &provider_snap,
            &resi_allowed_providers,
        );

        let selected = if let Some(preferred) = preferred {
            drop(guard);
            if strategy == ProxyRotationStrategy::StickySession {
                self.ensure_sticky_preferred_assignment(&preferred, query);
            }
            preferred
        } else {
            let mut scoped_query;
            let effective_query = if !query.round_robin
                && query.preferred_id.is_some()
                && (query.country.is_none() || query.pool.is_none())
            {
                let pref_id = query.preferred_id.as_deref().unwrap_or("");
                if let Some(pref_px) = guard
                    .iter()
                    .find(|p| p.id == pref_id || same_proxy_identity(p, pref_id))
                {
                    scoped_query = query.clone();
                    if scoped_query.country.is_none()
                        && !pref_px.is_region_only()
                        && !query.is_proxy_country_excluded(pref_px)
                    {
                        scoped_query.country = pref_px.country.clone();
                    }
                    if scoped_query.pool.is_none() && pref_px.is_subscription_bridge_resi() {
                        scoped_query.pool = Some("bridge_resi".to_string());
                    }
                    &scoped_query
                } else {
                    query
                }
            } else {
                query
            };
            let mut candidates = filter_candidates(&guard, effective_query, &filter_ctx);
            if !preferred_ccs.is_empty() {
                candidates = narrow_candidates_by_preferred_countries(
                    candidates,
                    &preferred_ccs,
                    &provider_snap,
                );
            }
            if candidates.is_empty() {
                return None;
            }
            let sel = self.apply_strategy(
                strategy,
                &candidates,
                query,
                &slots,
                &provider_snap,
                client_cursor,
            )?;
            drop(guard);
            sel
        };

        let materialized =
            self.materialize_selected_proxy(selected, query, strategy, Some(&provider_snap));
        let lease_target_id = materialized.concrete_id();
        self.provider_dist
            .record_lease(&lease_target_id, query.provider.as_deref());
        if query.round_robin && query.provider.is_some() {
            self.provider_dist.reserve_round_robin_inflight(
                &lease_target_id,
                query.provider.as_deref(),
                &caller_key,
            );
        }
        self.record_active_lease_for_proxy(&caller_key, query, &materialized, &preferred_ccs);
        let pref_pinned_tok = (!query.round_robin
            && strategy != ProxyRotationStrategy::RoundRobin
            && query.session_id.is_none())
        .then(|| {
            query
                .preferred_id
                .as_deref()
                .and_then(extract_inline_session_token_from_id)
                .filter(|tok| !self.resi_quarantine.is_token_quarantined(tok))
        })
        .flatten();
        let mat_cc = materialized
            .country
            .clone()
            .or_else(|| req_cc.clone())
            .or_else(|| preferred_ccs.first().cloned());
        if let Some(pin_tok) = pref_pinned_tok {
            return Some(materialized.with_pinned_session_token(pin_tok, mat_cc.as_deref()));
        }
        let effective_session =
            self.resolve_effective_session_token(&materialized, query, strategy);
        if let Some(token) = effective_session {
            Some(materialized.with_sticky_session_for(&token, mat_cc.as_deref()))
        } else {
            Some(materialized)
        }
    }

    pub(super) fn select_fallback_impl(
        &self,
        failed_id: &str,
        query: &ProxySelectionQuery,
    ) -> Option<UpstreamProxy> {
        let guard = self.proxies.read().ok()?;
        let strategy = self.resolve_effective_strategy(query);
        let max_concurrent = self.max_concurrent_per_proxy.load(Ordering::Relaxed);
        let caller_key =
            effective_client_key(query.client_ip.as_deref(), query.session_id.as_deref());
        let slots = self.slots_for_strategy_and_caller(max_concurrent, strategy, &caller_key);
        let blocked_for_client = self
            .client_ip_blocks
            .blocked_ids_for_client(query.client_ip.as_deref(), query.provider.as_deref());
        let provider_snap = self
            .provider_dist
            .snapshot_for_provider(query.provider.as_deref(), &caller_key);

        let resi_allowed_providers = self.get_resi_allowed_providers();
        let preferred_ccs = self.resolve_preferred_countries_for_query(query);
        let client_cursor = self
            .provider_dist
            .next_cursor(&caller_key, query.provider.as_deref());
        let fallback_ctx = FallbackContext {
            active_slots: &slots,
            max_concurrent,
            strategy,
            rr_counter: &self.rr_counter,
            resi_rr_counter: &self.resi_rr_counter,
            blocked_for_client: &blocked_for_client,
            provider_snap: &provider_snap,
            client_cursor,
            resi_allowed_providers: &resi_allowed_providers,
            preferred_countries: &preferred_ccs,
        };
        let req_cc = query.effective_target_country();
        let req_reg = query.normalized_region();
        let mut fb_scoped_query;
        let effective_fb_query = if query.pool.is_none()
            && guard
                .iter()
                .find(|p| p.id == failed_id || same_proxy_identity(p, failed_id))
                .is_some_and(UpstreamProxy::is_subscription_bridge_resi)
        {
            fb_scoped_query = query.clone();
            fb_scoped_query.pool = Some("bridge_resi".to_string());
            &fb_scoped_query
        } else {
            query
        };
        if let Some(fallback) =
            select_fallback_candidate(&guard, failed_id, effective_fb_query, &fallback_ctx)
        {
            drop(guard);
            let mat =
                self.materialize_selected_proxy(fallback, query, strategy, Some(&provider_snap));
            let lease_target_id = mat.concrete_id();
            self.provider_dist
                .record_lease(&lease_target_id, query.provider.as_deref());
            if query.round_robin && query.provider.is_some() {
                self.provider_dist.reserve_round_robin_inflight(
                    &lease_target_id,
                    query.provider.as_deref(),
                    &caller_key,
                );
            }
            self.record_active_lease_for_proxy(&caller_key, query, &mat, &preferred_ccs);
            let mat_cc = mat
                .country
                .clone()
                .or_else(|| req_cc.clone())
                .or_else(|| preferred_ccs.first().cloned());
            let effective_session = self.resolve_effective_session_token(&mat, query, strategy);
            return if let Some(token) = effective_session {
                Some(mat.with_sticky_session_for(&token, mat_cc.as_deref()))
            } else {
                Some(mat)
            };
        }
        let now_secs = now_epoch_secs();
        let req_ccs = match query.effective_target_countries() {
            Some(ccs) if ccs.is_empty() => return None,
            Some(ccs) => ccs,
            None => Vec::new(),
        };
        let group_match = guard.iter().find_map(|p| {
            let rotatable_single_gateway =
                p.can_rotate_exit_session() && !is_proxy_ingress_excluded(p, &query.exclude_ids);
            let eligible = same_proxy_identity(p, failed_id)
                && (p.group_size() > 1 || rotatable_single_gateway)
                && Self::proxy_matches_query_scope(p, query, req_cc.as_deref(), req_reg.as_deref())
                && p.enabled
                && !p.has_malformed_auth_username()
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !provider_snap.is_in_provider_cooldown(p)
                && (rotatable_single_gateway
                    || provider_snap.satisfies_clean_tier(p, query.clean_tier()))
                && !is_proxy_saturated(&p.id, &slots, max_concurrent)
                && (rotatable_single_gateway
                    || !is_proxy_blocked_for_client_ids(p, &blocked_for_client))
                && is_proxy_allowed_for_resi_policy(
                    p,
                    query.provider.as_deref(),
                    &resi_allowed_providers,
                );
            if !eligible {
                return None;
            }
            if req_ccs.is_empty() {
                return Some(p.clone());
            }
            if let Some(matched_cc) = p.country.as_deref().and_then(|pc| {
                req_ccs
                    .iter()
                    .find(|tc| countries_match(pc, tc))
                    .map(String::as_str)
            }) {
                p.ensure_auth_matches_country(matched_cc)
            } else {
                req_cc.as_deref().and_then(|cc| p.adapt_country(cc))
            }
        })?;
        drop(guard);
        let mat = self.materialize_selected_proxy(
            group_match,
            query,
            ProxyRotationStrategy::RoundRobin,
            Some(&provider_snap),
        );
        let lease_target_id = mat.concrete_id();
        self.provider_dist
            .record_lease(&lease_target_id, query.provider.as_deref());
        if query.round_robin && query.provider.is_some() {
            self.provider_dist.reserve_round_robin_inflight(
                &lease_target_id,
                query.provider.as_deref(),
                &caller_key,
            );
        }
        let mat_cc = mat
            .country
            .clone()
            .or_else(|| req_cc.clone())
            .or_else(|| preferred_ccs.first().cloned());
        let mut rotated_query = query.clone();
        if !rotated_query.exclude_ids.iter().any(|e| e == failed_id) {
            rotated_query.exclude_ids.push(failed_id.to_string());
        }
        let effective_session =
            self.resolve_effective_session_token(&mat, &rotated_query, strategy);
        if let Some(token) = effective_session {
            Some(mat.with_sticky_session_for(&token, mat_cc.as_deref()))
        } else {
            Some(mat)
        }
    }

    fn proxy_matches_query_scope(
        p: &UpstreamProxy,
        query: &ProxySelectionQuery,
        req_cc: Option<&str>,
        req_reg: Option<&str>,
    ) -> bool {
        if query.is_proxy_country_excluded(p) {
            return false;
        }
        let req_ccs = match query.effective_target_countries() {
            Some(ccs) if ccs.is_empty() => return false,
            Some(ccs) => ccs,
            None => Vec::new(),
        };
        query
            .pool
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none_or(|pool| p.matches_pool(pool))
            && !(!req_ccs.is_empty() && p.is_region_only())
            && (req_ccs.is_empty()
                || p.country
                    .as_deref()
                    .and_then(|pc| {
                        req_ccs
                            .iter()
                            .find(|tc| countries_match(pc, tc))
                            .map(String::as_str)
                    })
                    .is_some_and(|matched_cc| {
                        !p.has_auth_country_mismatch(matched_cc)
                            || p.adapt_country(matched_cc).is_some()
                    })
                || req_cc.is_some_and(|cc| p.adapt_country(cc).is_some()))
            && req_reg.is_none_or(|target_reg| p.matches_region(target_reg))
    }

    fn slots_for_strategy_and_caller(
        &self,
        max_concurrent: usize,
        strategy: ProxyRotationStrategy,
        caller_key: &str,
    ) -> std::collections::HashMap<String, usize> {
        let needs_slots = !caller_key.is_empty()
            || matches!(
                strategy,
                ProxyRotationStrategy::DynamicClean
                    | ProxyRotationStrategy::CostBandit
                    | ProxyRotationStrategy::P2cPeakEwma
            );
        self.active_slots_snapshot(max_concurrent, needs_slots)
    }

    pub(super) fn is_single_rotating_session_gateway_impl(
        &self,
        proxy: &UpstreamProxy,
        query: &ProxySelectionQuery,
    ) -> bool {
        if !proxy.can_rotate_exit_session() {
            return false;
        }
        let Ok(guard) = self.proxies.read() else {
            return false;
        };
        let req_cc = query.effective_target_country();
        let req_reg = query.normalized_region();
        let matching_gateways = guard
            .iter()
            .filter(|p| {
                p.enabled
                    && Self::proxy_matches_query_scope(
                        p,
                        query,
                        req_cc.as_deref(),
                        req_reg.as_deref(),
                    )
            })
            .count();
        matching_gateways <= 1
    }

    pub(super) fn record_proxy_feedback_signal_impl(
        &self,
        id: &str,
        provider: Option<&str>,
        signal: ProxyFeedbackSignal,
        client_ip: Option<&str>,
        session_id: Option<&str>,
    ) -> u8 {
        self.provider_dist
            .record_feedback_signal(id, provider, signal);
        let (delta, cd) = signal.penalty_and_cooldown();
        let fb_weight = if delta > 0 {
            (f64::from(delta) / 20.0).clamp(1.0, 4.0)
        } else {
            1.0
        };
        self.bandit_ewma
            .record_outcome(id, provider, delta <= 0, fb_weight);
        self.persist_bandit_ewma_if_due(delta > 0);
        if delta > 0 {
            if let Some(cip) = client_ip.filter(|s| !s.trim().is_empty()) {
                self.client_ip_blocks.record_block(cip, provider, id);
            }
            if let Some(prov) = provider.filter(|s| !s.trim().is_empty()) {
                self.provider_dist
                    .invalidate_client_provider_leases(client_ip, session_id, prov);
            }
            if cd.is_some() && provider.is_none_or(|p| p.trim().is_empty()) {
                self.record_rate_limit_cooldown_impl(
                    id,
                    429,
                    Some("Client clean-proxy feedback penalty"),
                );
            }
            let can_rotate = extract_inline_session_token_from_id(id).is_some()
                || self.proxies.read().ok().is_some_and(|g| {
                    g.iter().any(|p| {
                        (p.id == id || same_proxy_identity(p, id)) && p.can_rotate_exit_session()
                    })
                });
            if can_rotate {
                let _ = self.rotate_dirty_resi_session_impl(session_id, Some(id), None);
            }
        } else if let Some(cip) = client_ip.filter(|s| !s.trim().is_empty()) {
            self.client_ip_blocks.clear_block(cip, provider, id);
        }
        self.persist_provider_health_if_due(delta > 0);
        if let Ok(guard) = self.proxies.read() {
            let snap = self.provider_dist.snapshot_for_provider(provider, "");
            if let Some(p) = guard
                .iter()
                .find(|p| p.id == id || same_proxy_identity(p, id))
            {
                return snap.clean_score(p);
            }
            for p in guard.iter().filter(|p| p.group_size() > 1) {
                for host in p.concrete_hosts() {
                    let concrete = p.materialize_host(&host).with_concrete_lease_id();
                    if concrete.id.eq_ignore_ascii_case(id) || same_proxy_identity(&concrete, id) {
                        return snap.clean_score(&concrete);
                    }
                }
            }
        }
        if delta > 0 {
            35
        } else {
            90
        }
    }
}
