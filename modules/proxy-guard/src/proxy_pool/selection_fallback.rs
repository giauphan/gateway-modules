//! Failover Candidate Selection Helpers (`proxy_pool::selection_fallback`).
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Extracted from `selection.rs` to enforce the strict `< 800` LOC ceiling while ensuring
//! failover prefers flat-rate subscription `bridge_resi` nodes before metered pay-per-GB RESI.

use super::client_blocks::is_proxy_blocked_for_client_ids;
use super::identity::{is_healthy_or_half_open, now_epoch_secs, same_proxy_identity};
use super::provider_distribution::ProviderDistributionSnapshot;
use super::selection::{
    is_proxy_saturated, prefer_bridge_resi_over_metered_slice, query_has_explicit_metered_resi_tag,
    select_dynamic_clean_candidate,
};
use crate::domain::{
    countries_match, is_proxy_allowed_for_resi_policy, CleanProxyTier, ProxyRotationStrategy,
    ProxySelectionQuery, UpstreamProxy,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;

pub(super) struct FallbackContext<'a> {
    pub active_slots: &'a HashMap<String, usize>,
    pub max_concurrent: usize,
    pub strategy: ProxyRotationStrategy,
    pub rr_counter: &'a AtomicUsize,
    pub resi_rr_counter: &'a AtomicUsize,
    pub blocked_for_client: &'a [String],
    pub provider_snap: &'a ProviderDistributionSnapshot,
    pub client_cursor: Option<usize>,
    pub resi_allowed_providers: &'a [String],
    pub preferred_countries: &'a [String],
}

fn pick_best_from_fallback_slice(
    candidates: &[&UpstreamProxy],
    use_dynamic_clean: bool,
    explicit_metered_tag: bool,
    ctx: &FallbackContext<'_>,
) -> Option<UpstreamProxy> {
    let scoped = if explicit_metered_tag {
        candidates.to_vec()
    } else {
        prefer_bridge_resi_over_metered_slice(candidates, ctx.provider_snap)
    };
    if use_dynamic_clean {
        select_dynamic_clean_candidate(
            &scoped,
            ctx.active_slots,
            ctx.rr_counter,
            ctx.resi_rr_counter,
            ctx.provider_snap,
            ctx.client_cursor,
            None,
        )
    } else {
        scoped.into_iter().min_by_key(|p| p.failure_count).cloned()
    }
}

fn select_country_scoped_fallback(
    mut fallback_candidates: Vec<&UpstreamProxy>,
    target_countries: &[String],
    use_dynamic_clean: bool,
    explicit_metered_tag: bool,
    ctx: &FallbackContext<'_>,
) -> Option<UpstreamProxy> {
    fallback_candidates.retain(|p| !p.is_region_only());
    if fallback_candidates.is_empty() {
        return None;
    }
    let exact: Vec<Cow<'_, UpstreamProxy>> = fallback_candidates
        .iter()
        .copied()
        .filter_map(|p| {
            let matched_cc = p.country.as_deref().and_then(|pc| {
                target_countries
                    .iter()
                    .find(|tc| countries_match(pc, tc))
                    .map(String::as_str)
            })?;
            if p.has_auth_country_mismatch(matched_cc) {
                p.adapt_country(matched_cc).map(Cow::Owned)
            } else {
                Some(Cow::Borrowed(p))
            }
        })
        .collect();
    if !exact.is_empty() {
        let refs: Vec<&UpstreamProxy> = exact.iter().map(Cow::as_ref).collect();
        return pick_best_from_fallback_slice(&refs, use_dynamic_clean, explicit_metered_tag, ctx);
    }
    let primary_cc = &target_countries[0];
    let adapted: Vec<UpstreamProxy> = fallback_candidates
        .iter()
        .filter_map(|p| p.adapt_country(primary_cc))
        .collect();
    if adapted.is_empty() {
        return None;
    }
    let refs: Vec<&UpstreamProxy> = adapted.iter().collect();
    pick_best_from_fallback_slice(&refs, use_dynamic_clean, explicit_metered_tag, ctx)
}

fn narrow_fallback_by_preferred_countries<'a>(
    mut fallback_candidates: Vec<&'a UpstreamProxy>,
    preferred_countries: &[String],
) -> Vec<Cow<'a, UpstreamProxy>> {
    fallback_candidates.retain(|p| {
        !p.is_region_only()
            && (p.country.is_some()
                || preferred_countries
                    .iter()
                    .any(|cc| p.adapt_country(cc).is_some()))
    });
    for pref_cc in preferred_countries {
        let pref_exact: Vec<Cow<'a, UpstreamProxy>> = fallback_candidates
            .iter()
            .copied()
            .filter(|p| {
                p.country
                    .as_deref()
                    .is_some_and(|pc| countries_match(pc, pref_cc))
            })
            .filter_map(|p| {
                if p.has_auth_country_mismatch(pref_cc) {
                    p.adapt_country(pref_cc).map(Cow::Owned)
                } else {
                    Some(Cow::Borrowed(p))
                }
            })
            .collect();
        if !pref_exact.is_empty() {
            return pref_exact;
        }
    }
    fallback_candidates.into_iter().map(Cow::Borrowed).collect()
}

pub(super) fn select_fallback_candidate(
    all_proxies: &[UpstreamProxy],
    failed_id: &str,
    query: &ProxySelectionQuery,
    ctx: &FallbackContext<'_>,
) -> Option<UpstreamProxy> {
    let now_secs = now_epoch_secs();
    let mut fallback_candidates: Vec<&UpstreamProxy> = all_proxies
        .iter()
        .filter(|p| {
            p.enabled
                && !p.has_malformed_auth_username()
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !ctx.provider_snap.is_in_provider_cooldown(p)
                && !is_proxy_saturated(&p.id, ctx.active_slots, ctx.max_concurrent)
                && !is_proxy_blocked_for_client_ids(p, ctx.blocked_for_client)
                && !query.is_proxy_country_excluded(p)
                && is_proxy_allowed_for_resi_policy(
                    p,
                    query.provider.as_deref(),
                    ctx.resi_allowed_providers,
                )
                && !same_proxy_identity(p, failed_id)
                && provider_snap_satisfies(ctx.provider_snap, p, query.clean_tier())
                && !query
                    .exclude_ids
                    .iter()
                    .any(|ex| same_proxy_identity(p, ex))
        })
        .collect();

    if let Some(pool) = query
        .pool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let direct_pool: Vec<&UpstreamProxy> = fallback_candidates
            .iter()
            .copied()
            .filter(|p| p.matches_pool(pool))
            .collect();
        if !direct_pool.is_empty() {
            fallback_candidates = direct_pool;
        } else if crate::domain::is_bridge_resi_pool(pool) {
            fallback_candidates.retain(|p| p.is_static_or_unmetered_product());
        } else {
            fallback_candidates.clear();
        }
    }

    if let Some(reg_trimmed) = query.region.as_deref().map(str::trim).filter(|s| {
        !s.is_empty()
            && !matches!(
                s.to_ascii_lowercase().as_str(),
                "*" | "any" | "all" | "auto" | "none" | "-"
            )
    }) {
        let _ = reg_trimmed;
        let target_region = query.normalized_region()?;
        fallback_candidates.retain(|p| p.matches_region(&target_region));
    }

    if fallback_candidates.is_empty() {
        return None;
    }

    let healthy: Vec<&UpstreamProxy> = fallback_candidates
        .iter()
        .copied()
        .filter(|p| is_healthy_or_half_open(p, now_secs))
        .collect();
    if !healthy.is_empty() {
        fallback_candidates = healthy;
    }

    let use_dynamic_clean = !query.round_robin
        && (ctx.strategy == ProxyRotationStrategy::DynamicClean || query.dynamic_clean);
    let explicit_metered_tag = query_has_explicit_metered_resi_tag(query);

    if let Some(target_countries) = query.effective_target_countries() {
        if target_countries.is_empty() {
            return None;
        }
        return select_country_scoped_fallback(
            fallback_candidates,
            &target_countries,
            use_dynamic_clean,
            explicit_metered_tag,
            ctx,
        );
    }

    if !ctx.preferred_countries.is_empty() {
        let narrowed =
            narrow_fallback_by_preferred_countries(fallback_candidates, ctx.preferred_countries);
        if narrowed.is_empty() {
            return None;
        }
        let refs: Vec<&UpstreamProxy> = narrowed.iter().map(Cow::as_ref).collect();
        let picked =
            pick_best_from_fallback_slice(&refs, use_dynamic_clean, explicit_metered_tag, ctx)?;
        if picked.country.is_none() {
            if let Some(pref_cc) = ctx.preferred_countries.first() {
                if let Some(adapted) = picked.adapt_country(pref_cc) {
                    return Some(adapted);
                }
            }
        }
        return Some(picked);
    }

    pick_best_from_fallback_slice(
        &fallback_candidates,
        use_dynamic_clean,
        explicit_metered_tag,
        ctx,
    )
}

fn provider_snap_satisfies(
    snap: &ProviderDistributionSnapshot,
    proxy: &UpstreamProxy,
    tier: CleanProxyTier,
) -> bool {
    snap.satisfies_clean_tier(proxy, tier)
}
