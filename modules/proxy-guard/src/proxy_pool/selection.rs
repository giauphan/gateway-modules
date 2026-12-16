//! Candidate Filtering and Failover Selection Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::client_blocks::is_proxy_blocked_for_client_ids;
use super::identity::{now_epoch_secs, same_proxy_identity, UNHEALTHY_FAILURE_THRESHOLD};
use super::provider_distribution::ProviderDistributionSnapshot;
use super::provider_rr::{best_provider_clean_score, is_candidate_provider_degraded};
use crate::domain::{
    countries_match, extract_country_from_username, is_proxy_allowed_for_resi_policy,
    normalize_iso_country, CleanProxyTier, ProxyProductTier, ProxyRotationStrategy,
    ProxySelectionQuery, UpstreamProxy,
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

    let mut strict_matches = apply_pool_country_tag_filters(strict_base, query);
    if query.clean_tier() == CleanProxyTier::CleanStrict {
        strict_matches.retain(|p| {
            ctx.provider_snap
                .satisfies_clean_tier(p, CleanProxyTier::CleanStrict)
        });
        return strict_matches;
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

    // Single-proxy / single-gateway allowance: when `exclude_ids` eliminated the ONLY proxy
    // matching `(pool, country, tag)` (and it is not 407-quarantined, cooled-down, blocked,
    // saturated, or barred by RESI provider policy), reuse it so retries in RoundRobin,
    // DynamicClean, LowestFailures, Random, or sticky/dynamic-session gateways do not false-404.
    let single_pool_base: Vec<Cow<'a, UpstreamProxy>> = all_proxies
        .iter()
        .filter(|p| {
            p.enabled
                && !p.has_malformed_auth_username()
                && !is_proxy_blocked_for_client_ids(p, ctx.blocked_for_client)
                && !ctx.provider_snap.is_in_provider_cooldown(p)
                && is_proxy_allowed_for_resi_policy(
                    p,
                    query.provider.as_deref(),
                    ctx.resi_allowed_providers,
                )
        })
        .map(Cow::Borrowed)
        .collect();
    let eligible = apply_pool_country_tag_filters(single_pool_base, query);
    let can_rotate_exit_session = eligible.first().is_some_and(|p| {
        p.is_residential_product() || p.sticky_session.as_ref().is_some_and(|s| s.enabled)
    });
    if eligible.len() == 1
        && !eligible[0].is_auth_quarantined(now_secs)
        && !eligible[0].is_in_cooldown(now_secs)
        && !is_proxy_saturated(&eligible[0].id, ctx.active_slots, ctx.max_concurrent)
        && (can_rotate_exit_session
            || (eligible[0].failure_count < UNHEALTHY_FAILURE_THRESHOLD
                && matches!(
                    ctx.strategy,
                    ProxyRotationStrategy::RoundRobin
                        | ProxyRotationStrategy::DynamicClean
                        | ProxyRotationStrategy::LowestFailures
                        | ProxyRotationStrategy::Random
                        | ProxyRotationStrategy::CostBandit
                        | ProxyRotationStrategy::P2cPeakEwma
                )))
    {
        return eligible;
    }

    Vec::new()
}

fn apply_pool_country_tag_filters<'a>(
    mut candidates: Vec<Cow<'a, UpstreamProxy>>,
    query: &ProxySelectionQuery,
) -> Vec<Cow<'a, UpstreamProxy>> {
    // Explicit named pool filter (strict / fail-closed so sensitive traffic never leaks to wrong pool)
    if let Some(ref pool) = query.pool {
        let trimmed = pool.trim();
        if !trimmed.is_empty() {
            candidates.retain(|p| p.matches_pool(trimmed));
            if candidates.is_empty() {
                return Vec::new();
            }
        }
    }

    if let Some(ref c) = query.country {
        let target_country = normalize_iso_country(c);
        let mut matched: Vec<Cow<'a, UpstreamProxy>> = Vec::with_capacity(candidates.len());
        for p in &candidates {
            if p.country
                .as_ref()
                .is_some_and(|pc| countries_match(pc, &target_country))
            {
                let username_mismatch = p
                    .auth
                    .as_ref()
                    .and_then(|a| extract_country_from_username(&a.username))
                    .is_some_and(|u_cc| !countries_match(&u_cc, &target_country));
                if username_mismatch {
                    if let Some(adapted) = p.adapt_country(&target_country) {
                        matched.push(Cow::Owned(adapted));
                        continue;
                    }
                }
                matched.push(p.clone());
            } else if p.country.is_none() {
                if let Some(adapted) = p.adapt_country(&target_country) {
                    matched.push(Cow::Owned(adapted));
                }
            }
        }
        if !matched.is_empty() {
            candidates = matched;
        } else {
            let adapted: Vec<Cow<'a, UpstreamProxy>> = candidates
                .iter()
                .filter_map(|p| p.adapt_country(&target_country).map(Cow::Owned))
                .collect();
            if !adapted.is_empty() {
                candidates = adapted;
            } else {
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
                .any(|p| p.failure_count < UNHEALTHY_FAILURE_THRESHOLD);
            let any_other_healthy = candidates
                .iter()
                .any(|p| p.failure_count < UNHEALTHY_FAILURE_THRESHOLD);
            if tag_has_healthy || !any_other_healthy {
                candidates = tag_matches;
            }
        }
    }

    candidates
}

/// Top success-rate tolerance band (500 bps = 5.00%) so high-success-rate proxies
/// (e.g. 98%–100% and brand-new 95%) stay eligible for round-robin load balancing while
/// degraded low-success-rate proxies are automatically deprioritized.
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

/// Top CleanScore tolerance band for provider-aware smart round-robin when `CleanPrefer` is active.
const PROVIDER_RR_CLEAN_BAND_DELTA: u8 = 12;

/// Provider-aware smart Round-Robin selector:
/// 1. Clean Gate: skips candidates degraded on this provider (falling back to all `active` only if every candidate is degraded),
///    and applies the Top CleanScore Band (`best - 12`) when `CleanPrefer` is requested.
/// 2. In-flight anti-collision: prefers proxies not held by another worker on the same provider and with `0` active TCP slots.
/// 3. Strict per-provider LRU: rotates evenly by `(in_use, signal_penalty, provider_only_failures, active_slots, last_leased_seq)`,
///    breaking ties with the per-provider `rr_cursor`.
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
}

/// Cleanliness-first tiered load balancer:
/// 1. Prefer clean `StaticIp` proxies (Surfshark, static_ip, static_isp, vpn):
///    prioritize highest provider/global `success_rate_bps()`, lowest `failure_count`,
///    lowest `active_connections`, and least-recently-leased sequence for this provider,
///    breaking ties via `(client_ip, provider)` cursor.
/// 2. If no clean StaticIp proxy is available (none configured, all saturated, cooled-down, or failing),
///    overflow to high-success-rate `Residential` proxies using anti-collision LRU spread +
///    dedicated `resi_rr_counter` / `(client_ip, provider)` cursor.
/// 3. Fallback to high-success-rate remaining proxies (`Other`).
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
        let key_for = |p: &UpstreamProxy| {
            let load = active_slots.get(&p.id).copied().unwrap_or(0);
            let decayed_fail = bandit_ewma.map_or(0, |(b, prov)| b.decayed_failure_tenths(p, prov));
            let rtt_bucket = bandit_ewma.map_or(12, |(b, _)| b.latency_10ms_bucket(p));
            (
                provider_snap.in_use_by_same_provider_other_client(p),
                std::cmp::Reverse(provider_snap.clean_score(p)),
                std::cmp::Reverse(provider_snap.effective_success_rate_bps(p)),
                provider_snap.effective_failure_count(p),
                decayed_fail,
                load,
                rtt_bucket,
                provider_snap.last_leased_seq(p),
            )
        };
        let best_key = static_tier.iter().map(|p| key_for(p)).min()?;
        let tied: Vec<&UpstreamProxy> = static_tier
            .into_iter()
            .filter(|p| key_for(p) == best_key)
            .collect();
        let idx = client_cursor.unwrap_or_else(|| rr_counter.fetch_add(1, Ordering::Relaxed))
            % tied.len();
        return Some(tied[idx].clone());
    }

    if !resi_tier.is_empty() {
        let top_resi = filter_high_success_rate_band(resi_tier, provider_snap);
        let cursor =
            client_cursor.unwrap_or_else(|| resi_rr_counter.fetch_add(1, Ordering::Relaxed));
        return pick_least_recently_used_with_cursor(top_resi, active_slots, provider_snap, cursor);
    }

    let top_other = filter_high_success_rate_band(other_tier, provider_snap);
    let cursor = client_cursor.unwrap_or_else(|| rr_counter.fetch_add(1, Ordering::Relaxed));
    pick_least_recently_used_with_cursor(top_other, active_slots, provider_snap, cursor)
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

    if let Some(ref pool) = query.pool {
        let trimmed = pool.trim();
        if !trimmed.is_empty() {
            fallback_candidates.retain(|p| p.matches_pool(trimmed));
        }
    }

    if fallback_candidates.is_empty() {
        return None;
    }

    let healthy: Vec<&UpstreamProxy> = fallback_candidates
        .iter()
        .copied()
        .filter(|p| p.failure_count < UNHEALTHY_FAILURE_THRESHOLD)
        .collect();
    if !healthy.is_empty() {
        fallback_candidates = healthy;
    }

    let use_dynamic_clean = !query.round_robin
        && (ctx.strategy == ProxyRotationStrategy::DynamicClean || query.dynamic_clean);

    if let Some(ref c) = query.country {
        let target_country = normalize_iso_country(c);
        let exact: Vec<&UpstreamProxy> = fallback_candidates
            .iter()
            .copied()
            .filter(|p| {
                p.country
                    .as_deref()
                    .is_some_and(|pc| countries_match(pc, &target_country))
            })
            .collect();
        if !exact.is_empty() {
            if use_dynamic_clean {
                return select_dynamic_clean_candidate(
                    &exact,
                    ctx.active_slots,
                    ctx.rr_counter,
                    ctx.resi_rr_counter,
                    ctx.provider_snap,
                    ctx.client_cursor,
                    None,
                );
            }
            return exact.into_iter().min_by_key(|p| p.failure_count).cloned();
        }
        let adapted: Vec<UpstreamProxy> = fallback_candidates
            .iter()
            .filter_map(|p| p.adapt_country(&target_country))
            .collect();
        if !adapted.is_empty() {
            if use_dynamic_clean {
                let refs: Vec<&UpstreamProxy> = adapted.iter().collect();
                return select_dynamic_clean_candidate(
                    &refs,
                    ctx.active_slots,
                    ctx.rr_counter,
                    ctx.resi_rr_counter,
                    ctx.provider_snap,
                    ctx.client_cursor,
                    None,
                );
            }
            return adapted.into_iter().min_by_key(|p| p.failure_count);
        }
        // Fail closed when an explicit country was requested and no matching/adaptable fallback exists
        return None;
    }

    if use_dynamic_clean {
        return select_dynamic_clean_candidate(
            &fallback_candidates,
            ctx.active_slots,
            ctx.rr_counter,
            ctx.resi_rr_counter,
            ctx.provider_snap,
            ctx.client_cursor,
            None,
        );
    }

    fallback_candidates
        .into_iter()
        .min_by_key(|p| p.failure_count)
        .cloned()
}

fn provider_snap_satisfies(
    snap: &ProviderDistributionSnapshot,
    proxy: &UpstreamProxy,
    tier: CleanProxyTier,
) -> bool {
    snap.satisfies_clean_tier(proxy, tier)
}
