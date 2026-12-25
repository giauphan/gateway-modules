//! Candidate Filtering and Dynamic Clean Selection Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::client_blocks::is_proxy_blocked_for_client_ids;
use super::identity::{
    is_healthy_or_half_open, is_proxy_ingress_excluded, now_epoch_secs, same_proxy_identity,
};
use super::provider_distribution::ProviderDistributionSnapshot;
use super::provider_rr::{best_provider_clean_score, is_candidate_provider_degraded};
use crate::domain::{
    countries_match, is_proxy_allowed_for_resi_policy, CleanProxyTier, ProxyProductTier,
    ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) fn is_proxy_saturated(
    proxy_id: &str,
    active_slots: &HashMap<String, usize>,
    max_concurrent: usize,
) -> bool {
    max_concurrent > 0 && active_slots.get(proxy_id).copied().unwrap_or(0) >= max_concurrent
}

pub(super) struct CandidateFilterContext<'a> {
    pub strategy: ProxyRotationStrategy,
    pub active_slots: &'a HashMap<String, usize>,
    pub max_concurrent: usize,
    pub blocked_for_client: &'a [String],
    pub provider_snap: &'a ProviderDistributionSnapshot,
    pub resi_allowed_providers: &'a [String],
}

fn is_usable_candidate(
    p: &UpstreamProxy,
    provider_snap: &ProviderDistributionSnapshot,
    now_secs: u64,
) -> bool {
    is_healthy_or_half_open(p, now_secs) && !is_candidate_provider_degraded(provider_snap, p)
}

pub(super) fn query_has_explicit_metered_resi_tag(query: &ProxySelectionQuery) -> bool {
    query.tag.as_deref().is_some_and(|t| {
        let low = t.trim().to_ascii_lowercase();
        matches!(
            low.as_str(),
            "bifrost"
                | "bifrostnetwork"
                | "oxylabs"
                | "dataimpulse"
                | "brightdata"
                | "smartproxy"
                | "decodo"
                | "soax"
                | "netnut"
                | "evomi"
                | "iproyal"
                | "metered_resi"
                | "paid_resi"
        )
    })
}

/// Filters a candidate slice so flat-rate subscription `bridge_resi` nodes are preferred over
/// pay-per-GB metered RESI nodes whenever at least one healthy, non-degraded `bridge_resi`
/// candidate is present (while preserving all non-residential `static_ip` candidates).
pub(super) fn prefer_bridge_resi_over_metered_slice<'a>(
    candidates: &[&'a UpstreamProxy],
    provider_snap: &ProviderDistributionSnapshot,
) -> Vec<&'a UpstreamProxy> {
    let now_secs = now_epoch_secs();
    let has_usable_bridge_resi = candidates.iter().any(|p| {
        p.is_subscription_bridge_resi() && is_usable_candidate(p, provider_snap, now_secs)
    });
    let has_metered_resi = candidates
        .iter()
        .any(|p| p.is_residential_product() && !p.is_subscription_bridge_resi());
    if has_usable_bridge_resi && has_metered_resi {
        candidates
            .iter()
            .copied()
            .filter(|p| !p.is_residential_product() || p.is_subscription_bridge_resi())
            .collect()
    } else {
        candidates.to_vec()
    }
}

fn resolve_matching_country_candidate<'a>(
    proxy: &Cow<'a, UpstreamProxy>,
    target_cc: &str,
) -> Option<Cow<'a, UpstreamProxy>> {
    if proxy.has_auth_country_mismatch(target_cc) {
        proxy.adapt_country(target_cc).map(Cow::Owned)
    } else {
        Some(proxy.clone())
    }
}

fn collect_native_country_matches<'a>(
    candidates: &[Cow<'a, UpstreamProxy>],
    pref_cc: &str,
) -> Vec<Cow<'a, UpstreamProxy>> {
    candidates
        .iter()
        .filter(|p| {
            !p.is_region_only()
                && p.country
                    .as_deref()
                    .is_some_and(|pc| countries_match(pc, pref_cc))
        })
        .filter_map(|p| resolve_matching_country_candidate(p, pref_cc))
        .collect()
}

fn prefer_non_residential_matches<'a>(
    native_matches: Vec<Cow<'a, UpstreamProxy>>,
    all_residential: bool,
    any_usable_in_pool: bool,
    provider_snap: &ProviderDistributionSnapshot,
    now_secs: u64,
) -> Vec<Cow<'a, UpstreamProxy>> {
    if all_residential || !native_matches.iter().any(|p| !p.is_residential_product()) {
        return native_matches;
    }
    let static_only: Vec<Cow<'a, UpstreamProxy>> = native_matches
        .iter()
        .filter(|p| !p.is_residential_product())
        .cloned()
        .collect();
    if static_only
        .iter()
        .any(|p| is_usable_candidate(p.as_ref(), provider_snap, now_secs))
        || !any_usable_in_pool
    {
        static_only
    } else {
        native_matches
    }
}

/// Narrows an already-filtered wildcard-country candidate list to the first configured
/// preferred country (`client_preferred_countries` / `provider_preferred_countries`) that
/// has usable healthy candidates, while strictly excluding unadaptable `country == None`
/// rotating ports (such as `127.0.0.1:7890`) so unknown-country exits never leak.
pub(super) fn narrow_candidates_by_preferred_countries<'a>(
    candidates: Vec<Cow<'a, UpstreamProxy>>,
    preferred_countries: &[String],
    provider_snap: &ProviderDistributionSnapshot,
) -> Vec<Cow<'a, UpstreamProxy>> {
    if candidates.is_empty() || preferred_countries.is_empty() {
        return candidates;
    }
    let now_secs = now_epoch_secs();
    let candidates: Vec<Cow<'a, UpstreamProxy>> = candidates
        .into_iter()
        .filter(|p| {
            !p.is_region_only()
                && (p.country.is_some()
                    || preferred_countries
                        .iter()
                        .any(|cc| p.adapt_country(cc).is_some()))
        })
        .collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    let any_usable_in_pool = candidates
        .iter()
        .any(|p| is_usable_candidate(p.as_ref(), provider_snap, now_secs));
    let all_residential = candidates.iter().all(|p| p.is_residential_product());

    for pref_cc in preferred_countries {
        let native_matches = collect_native_country_matches(&candidates, pref_cc);
        if !native_matches.is_empty() {
            let scoped = prefer_non_residential_matches(
                native_matches,
                all_residential,
                any_usable_in_pool,
                provider_snap,
                now_secs,
            );
            if scoped
                .iter()
                .any(|p| is_usable_candidate(p.as_ref(), provider_snap, now_secs))
                || !any_usable_in_pool
            {
                return scoped;
            }
        } else if all_residential {
            let adapted: Vec<Cow<'a, UpstreamProxy>> = candidates
                .iter()
                .filter_map(|p| p.adapt_country(pref_cc).map(Cow::Owned))
                .collect();
            if !adapted.is_empty() {
                return adapted;
            }
        }
    }

    candidates
}

pub(super) fn filter_candidates<'a>(
    all_proxies: &'a [UpstreamProxy],
    query: &ProxySelectionQuery,
    ctx: &CandidateFilterContext<'_>,
) -> Vec<Cow<'a, UpstreamProxy>> {
    let now_secs = now_epoch_secs();
    let strict_base: Vec<Cow<'a, UpstreamProxy>> = all_proxies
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
                && !query
                    .exclude_ids
                    .iter()
                    .any(|ex| same_proxy_identity(p, ex))
        })
        .map(Cow::Borrowed)
        .collect();

    let mut strict_matches = apply_pool_country_tag_filters(strict_base, query, now_secs);
    if query.clean_tier() == CleanProxyTier::CleanStrict {
        strict_matches.retain(|p| {
            ctx.provider_snap
                .satisfies_clean_tier(p, CleanProxyTier::CleanStrict)
        });
    } else if query.clean_tier() == CleanProxyTier::CleanPrefer {
        let preferred_80: Vec<Cow<'a, UpstreamProxy>> = strict_matches
            .iter()
            .filter(|p| ctx.provider_snap.clean_score(p) >= 80)
            .cloned()
            .collect();
        if !preferred_80.is_empty() {
            strict_matches = preferred_80;
        } else {
            let overflow_55: Vec<Cow<'a, UpstreamProxy>> = strict_matches
                .iter()
                .filter(|p| ctx.provider_snap.clean_score(p) >= 55)
                .cloned()
                .collect();
            if !overflow_55.is_empty() {
                strict_matches = overflow_55;
            }
        }
    }
    if !strict_matches.is_empty() || query.exclude_ids.is_empty() {
        return strict_matches;
    }

    let single_pool_base: Vec<Cow<'a, UpstreamProxy>> = all_proxies
        .iter()
        .filter(|p| {
            p.enabled
                && !p.has_malformed_auth_username()
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !is_proxy_saturated(&p.id, ctx.active_slots, ctx.max_concurrent)
                && !is_proxy_blocked_for_client_ids(p, ctx.blocked_for_client)
                && !ctx.provider_snap.is_in_provider_cooldown(p)
                && !query.is_proxy_country_excluded(p)
                && (query.clean_tier() != CleanProxyTier::CleanStrict
                    || ctx
                        .provider_snap
                        .satisfies_clean_tier(p, CleanProxyTier::CleanStrict))
                && is_proxy_allowed_for_resi_policy(
                    p,
                    query.provider.as_deref(),
                    ctx.resi_allowed_providers,
                )
        })
        .map(Cow::Borrowed)
        .collect();
    let eligible = apply_pool_country_tag_filters(single_pool_base, query, now_secs);
    let rotatable_only: Vec<Cow<'a, UpstreamProxy>> = eligible
        .iter()
        .filter(|p| {
            p.can_rotate_exit_session() && !is_proxy_ingress_excluded(p, &query.exclude_ids)
        })
        .cloned()
        .collect();
    if !rotatable_only.is_empty() {
        return rotatable_only;
    }
    if eligible.len() == 1
        && !is_proxy_ingress_excluded(&eligible[0], &query.exclude_ids)
        && is_healthy_or_half_open(&eligible[0], now_secs)
        && matches!(
            ctx.strategy,
            ProxyRotationStrategy::RoundRobin
                | ProxyRotationStrategy::DynamicClean
                | ProxyRotationStrategy::LowestFailures
                | ProxyRotationStrategy::Random
                | ProxyRotationStrategy::CostBandit
                | ProxyRotationStrategy::P2cPeakEwma
        )
    {
        return eligible;
    }

    Vec::new()
}

fn apply_pool_country_tag_filters<'a>(
    mut candidates: Vec<Cow<'a, UpstreamProxy>>,
    query: &ProxySelectionQuery,
    now_secs: u64,
) -> Vec<Cow<'a, UpstreamProxy>> {
    if let Some(ref pool) = query.pool {
        let trimmed = pool.trim();
        if !trimmed.is_empty() {
            let direct_pool: Vec<Cow<'a, UpstreamProxy>> = candidates
                .iter()
                .filter(|p| p.matches_pool(trimmed))
                .cloned()
                .collect();
            if !direct_pool.is_empty() {
                candidates = direct_pool;
            } else if crate::domain::is_bridge_resi_pool(trimmed) {
                let static_fallback: Vec<Cow<'a, UpstreamProxy>> = candidates
                    .iter()
                    .filter(|p| p.is_static_or_unmetered_product())
                    .cloned()
                    .collect();
                if !static_fallback.is_empty() {
                    candidates = static_fallback;
                } else {
                    return Vec::new();
                }
            } else {
                return Vec::new();
            }
        }
    }

    let pool_unspecified = query
        .pool
        .as_deref()
        .map(str::trim)
        .is_none_or(|p| p.is_empty() || p.eq_ignore_ascii_case("default"));
    let explicit_metered_tag = query_has_explicit_metered_resi_tag(query);

    if let Some(target_countries) = query.effective_target_countries() {
        if target_countries.is_empty() {
            return Vec::new();
        }
        let primary_cc = &target_countries[0];
        candidates.retain(|p| !p.is_region_only());
        if candidates.is_empty() {
            return Vec::new();
        }
        let has_native_non_metered = candidates.iter().any(|p| {
            (!p.is_residential_product() || p.is_subscription_bridge_resi())
                && p.country
                    .as_deref()
                    .is_some_and(|pc| target_countries.iter().any(|tc| countries_match(pc, tc)))
        });
        let mut matched: Vec<Cow<'a, UpstreamProxy>> = Vec::with_capacity(candidates.len());
        for p in &candidates {
            let matched_cc = p.country.as_deref().and_then(|pc| {
                target_countries
                    .iter()
                    .find(|tc| countries_match(pc, tc))
                    .map(String::as_str)
            });
            if let Some(eff_cc) = matched_cc {
                if let Some(resolved) = resolve_matching_country_candidate(p, eff_cc) {
                    matched.push(resolved);
                }
            } else if p.country.is_none() {
                let skip_template_metered = pool_unspecified
                    && !explicit_metered_tag
                    && has_native_non_metered
                    && p.is_residential_product()
                    && !p.is_subscription_bridge_resi();
                if !skip_template_metered {
                    if let Some(adapted) = p.adapt_country(primary_cc) {
                        matched.push(Cow::Owned(adapted));
                    }
                }
            }
        }
        if !matched.is_empty() {
            candidates = matched;
        } else {
            let adapted: Vec<Cow<'a, UpstreamProxy>> = candidates
                .iter()
                .filter_map(|p| p.adapt_country(primary_cc).map(Cow::Owned))
                .collect();
            if !adapted.is_empty() {
                candidates = adapted;
            } else {
                return Vec::new();
            }
        }
    }

    if let Some(ref raw_reg) = query.region {
        let reg_trimmed = raw_reg.trim();
        if !reg_trimmed.is_empty()
            && !matches!(
                reg_trimmed.to_ascii_lowercase().as_str(),
                "*" | "any" | "all" | "auto" | "none" | "-"
            )
        {
            let Some(target_region) = query.normalized_region() else {
                return Vec::new();
            };
            candidates.retain(|p| p.matches_region(&target_region));
            if candidates.is_empty() {
                return Vec::new();
            }
        }
    }

    if let Some(ref tag) = query.tag {
        let tag_matches: Vec<Cow<'a, UpstreamProxy>> = candidates
            .iter()
            .filter(|p| p.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)))
            .cloned()
            .collect();
        if !tag_matches.is_empty() {
            let tag_has_healthy = tag_matches
                .iter()
                .any(|p| is_healthy_or_half_open(p, now_secs));
            let any_other_healthy = candidates
                .iter()
                .any(|p| is_healthy_or_half_open(p, now_secs));
            if tag_has_healthy || !any_other_healthy {
                candidates = tag_matches;
            }
        }
    }

    let pool_is_generic_or_default = query.pool.as_deref().is_none_or(|raw| {
        let trimmed = raw.trim();
        trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("default")
            || crate::domain::is_metered_residential_pool_or_tag(trimmed)
    });
    if pool_is_generic_or_default && !explicit_metered_tag {
        let has_healthy_bridge_resi = candidates
            .iter()
            .any(|p| p.is_subscription_bridge_resi() && is_healthy_or_half_open(p, now_secs));
        let has_metered_resi = candidates
            .iter()
            .any(|p| p.is_residential_product() && !p.is_subscription_bridge_resi());
        if has_healthy_bridge_resi && has_metered_resi {
            candidates.retain(|p| !p.is_residential_product() || p.is_subscription_bridge_resi());
        }
    }

    candidates
}

const HIGH_SUCCESS_RATE_BAND_BPS: u32 = 500;

fn filter_high_success_rate_band<'a>(
    tier: Vec<&'a UpstreamProxy>,
    provider_snap: &ProviderDistributionSnapshot,
) -> Vec<&'a UpstreamProxy> {
    let Some(best_rate) = tier
        .iter()
        .map(|p| provider_snap.effective_success_rate_bps(p))
        .max()
    else {
        return tier;
    };
    let floor = best_rate.saturating_sub(HIGH_SUCCESS_RATE_BAND_BPS);
    tier.into_iter()
        .filter(|p| provider_snap.effective_success_rate_bps(p) >= floor)
        .collect()
}

pub(super) fn pick_least_recently_used_with_cursor(
    candidates: Vec<&UpstreamProxy>,
    active_slots: &HashMap<String, usize>,
    provider_snap: &ProviderDistributionSnapshot,
    cursor: usize,
) -> Option<UpstreamProxy> {
    let key_for = |p: &UpstreamProxy| {
        (
            provider_snap.in_use_by_same_provider_other_client(p),
            provider_snap.effective_failure_count(p),
            active_slots.get(&p.id).copied().unwrap_or(0),
            provider_snap.last_leased_seq(p),
        )
    };
    let min_key = candidates.iter().map(|p| key_for(p)).min()?;
    let tied: Vec<&UpstreamProxy> = candidates
        .into_iter()
        .filter(|p| key_for(p) == min_key)
        .collect();
    Some(tied[cursor % tied.len()].clone())
}

const PROVIDER_RR_CLEAN_BAND_DELTA: u8 = 12;

pub(super) fn select_provider_aware_round_robin(
    active: &[&UpstreamProxy],
    provider_snap: &ProviderDistributionSnapshot,
    active_slots: &HashMap<String, usize>,
    rr_cursor: usize,
    clean_tier: CleanProxyTier,
) -> Option<UpstreamProxy> {
    if active.is_empty() {
        return None;
    }

    let mut pool: Vec<&UpstreamProxy> = active
        .iter()
        .copied()
        .filter(|p| !is_candidate_provider_degraded(provider_snap, p))
        .collect();
    if pool.is_empty() {
        pool = active.to_vec();
    }

    if clean_tier == CleanProxyTier::CleanPrefer {
        if let Some(best_score) = pool
            .iter()
            .map(|p| best_provider_clean_score(provider_snap, p))
            .max()
        {
            let floor = best_score.saturating_sub(PROVIDER_RR_CLEAN_BAND_DELTA);
            let band: Vec<&UpstreamProxy> = pool
                .iter()
                .copied()
                .filter(|p| best_provider_clean_score(provider_snap, p) >= floor)
                .collect();
            if !band.is_empty() {
                pool = band;
            }
        }
    }

    let idle_pool: Vec<&UpstreamProxy> = pool
        .iter()
        .copied()
        .filter(|p| {
            !provider_snap.in_inflight_by_other_worker(p)
                && active_slots.get(&p.id).copied().unwrap_or(0) == 0
        })
        .collect();
    if !idle_pool.is_empty() {
        pool = idle_pool;
    }

    let key_for = |p: &UpstreamProxy| {
        (
            provider_snap.in_inflight_by_other_worker(p),
            provider_snap.signal_penalty(p),
            provider_snap.provider_only_failure_count(p),
            active_slots.get(&p.id).copied().unwrap_or(0),
            provider_snap.last_leased_seq(p),
        )
    };
    let min_key = pool.iter().map(|p| key_for(p)).min()?;
    let tied: Vec<&UpstreamProxy> = pool.into_iter().filter(|p| key_for(p) == min_key).collect();
    Some(tied[rr_cursor % tied.len()].clone())
}

pub(super) fn select_dynamic_clean_candidate(
    active: &[&UpstreamProxy],
    active_slots: &HashMap<String, usize>,
    rr_counter: &AtomicUsize,
    resi_rr_counter: &AtomicUsize,
    provider_snap: &ProviderDistributionSnapshot,
    client_cursor: Option<usize>,
    bandit_ewma: Option<(&super::bandit_ewma::BanditEwmaEngine, Option<&str>)>,
) -> Option<UpstreamProxy> {
    if active.is_empty() {
        return None;
    }

    let mut static_tier: Vec<&UpstreamProxy> = Vec::with_capacity(active.len());
    let mut resi_tier: Vec<&UpstreamProxy> = Vec::with_capacity(active.len());
    let mut other_tier: Vec<&UpstreamProxy> = Vec::with_capacity(active.len());

    for &p in active {
        match p.product_tier() {
            ProxyProductTier::StaticIp => static_tier.push(p),
            ProxyProductTier::Residential => resi_tier.push(p),
            ProxyProductTier::Other => other_tier.push(p),
        }
    }

    if !static_tier.is_empty() {
        let non_degraded: Vec<&UpstreamProxy> = static_tier
            .iter()
            .copied()
            .filter(|p| !provider_snap.is_provider_degraded(p))
            .collect();
        if non_degraded.is_empty() && !resi_tier.is_empty() {
            let preferred_resi = prefer_bridge_resi_over_metered_slice(&resi_tier, provider_snap);
            let top_resi = filter_high_success_rate_band(preferred_resi, provider_snap);
            let cursor =
                client_cursor.unwrap_or_else(|| resi_rr_counter.fetch_add(1, Ordering::Relaxed));
            return pick_least_recently_used_with_cursor(
                top_resi,
                active_slots,
                provider_snap,
                cursor,
            );
        }
        let pool = if non_degraded.is_empty() {
            static_tier
        } else {
            non_degraded
        };
        let best_score = pool
            .iter()
            .map(|p| provider_snap.clean_score(p))
            .max()
            .unwrap_or(0);
        let band_floor = best_score.saturating_sub(PROVIDER_RR_CLEAN_BAND_DELTA);
        let clean_band: Vec<&UpstreamProxy> = pool
            .iter()
            .copied()
            .filter(|p| provider_snap.clean_score(p) >= band_floor)
            .collect();
        let candidates = if clean_band.is_empty() {
            pool
        } else {
            clean_band
        };
        let key_for = |p: &UpstreamProxy| {
            let load = active_slots.get(&p.id).copied().unwrap_or(0);
            let decayed_fail = bandit_ewma.map_or(0, |(b, prov)| b.decayed_failure_tenths(p, prov));
            (
                provider_snap.in_use_by_same_provider_other_client(p),
                provider_snap.in_inflight_by_other_worker(p),
                provider_snap.effective_failure_count(p),
                decayed_fail,
                load,
                provider_snap.last_leased_seq(p),
            )
        };
        let best_key = candidates.iter().map(|p| key_for(p)).min()?;
        let tied: Vec<&UpstreamProxy> = candidates
            .into_iter()
            .filter(|p| key_for(p) == best_key)
            .collect();
        let idx = client_cursor.unwrap_or_else(|| rr_counter.fetch_add(1, Ordering::Relaxed))
            % tied.len();
        return Some(tied[idx].clone());
    }

    if !resi_tier.is_empty() {
        let preferred_resi = prefer_bridge_resi_over_metered_slice(&resi_tier, provider_snap);
        let top_resi = filter_high_success_rate_band(preferred_resi, provider_snap);
        let cursor =
            client_cursor.unwrap_or_else(|| resi_rr_counter.fetch_add(1, Ordering::Relaxed));
        return pick_least_recently_used_with_cursor(top_resi, active_slots, provider_snap, cursor);
    }

    let top_other = filter_high_success_rate_band(other_tier, provider_snap);
    let cursor = client_cursor.unwrap_or_else(|| rr_counter.fetch_add(1, Ordering::Relaxed));
    pick_least_recently_used_with_cursor(top_other, active_slots, provider_snap, cursor)
}
