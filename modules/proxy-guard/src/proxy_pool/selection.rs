//! Candidate Filtering and Failover Selection Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::client_blocks::is_proxy_blocked_for_client_ids;
use super::identity::{now_epoch_secs, same_proxy_identity, UNHEALTHY_FAILURE_THRESHOLD};
use crate::domain::{ProxyProductTier, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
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

pub(super) fn filter_candidates<'a>(
    all_proxies: &'a [UpstreamProxy],
    query: &ProxySelectionQuery,
    strategy: ProxyRotationStrategy,
    active_slots: &HashMap<String, usize>,
    max_concurrent: usize,
    blocked_for_client: &[String],
) -> Vec<Cow<'a, UpstreamProxy>> {
    let now_secs = now_epoch_secs();
    let strict_base: Vec<Cow<'a, UpstreamProxy>> = all_proxies
        .iter()
        .filter(|p| {
            p.enabled
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !is_proxy_saturated(&p.id, active_slots, max_concurrent)
                && !is_proxy_blocked_for_client_ids(p, blocked_for_client)
                && !query
                    .exclude_ids
                    .iter()
                    .any(|ex| same_proxy_identity(p, ex))
        })
        .map(Cow::Borrowed)
        .collect();

    let strict_matches = apply_pool_country_tag_filters(strict_base, query);
    if !strict_matches.is_empty()
        || query.exclude_ids.is_empty()
        || !matches!(
            strategy,
            ProxyRotationStrategy::RoundRobin | ProxyRotationStrategy::DynamicClean
        )
    {
        return strict_matches;
    }

    // Single-IP / 1-proxy Round-Robin allowance: only when the entire enabled pool matching
    // this query consists of 1 healthy, non-quarantined, non-cooldown, non-saturated proxy
    // (still honoring per-client-IP failure isolation).
    let single_pool_base: Vec<Cow<'a, UpstreamProxy>> = all_proxies
        .iter()
        .filter(|p| p.enabled && !is_proxy_blocked_for_client_ids(p, blocked_for_client))
        .map(Cow::Borrowed)
        .collect();
    let eligible = apply_pool_country_tag_filters(single_pool_base, query);
    if eligible.len() == 1
        && !eligible[0].is_auth_quarantined(now_secs)
        && !eligible[0].is_in_cooldown(now_secs)
        && !is_proxy_saturated(&eligible[0].id, active_slots, max_concurrent)
        && eligible[0].failure_count < UNHEALTHY_FAILURE_THRESHOLD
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
        let target_country = c.trim().to_ascii_uppercase();
        let mut matched: Vec<Cow<'a, UpstreamProxy>> = Vec::with_capacity(candidates.len());
        for p in &candidates {
            if p.country
                .as_ref()
                .is_some_and(|pc| pc.eq_ignore_ascii_case(&target_country))
            {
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

fn filter_high_success_rate_band(tier: Vec<&UpstreamProxy>) -> Vec<&UpstreamProxy> {
    let Some(best_rate) = tier.iter().map(|p| p.success_rate_bps()).max() else {
        return tier;
    };
    let floor = best_rate.saturating_sub(HIGH_SUCCESS_RATE_BAND_BPS);
    tier.into_iter()
        .filter(|p| p.success_rate_bps() >= floor)
        .collect()
}

pub(super) struct FallbackContext<'a> {
    pub active_slots: &'a HashMap<String, usize>,
    pub max_concurrent: usize,
    pub strategy: ProxyRotationStrategy,
    pub rr_counter: &'a AtomicUsize,
    pub resi_rr_counter: &'a AtomicUsize,
    pub blocked_for_client: &'a [String],
}

/// Cleanliness-first tiered load balancer:
/// 1. Prefer clean `StaticIp` proxies (Surfshark, static_ip, static_isp, vpn):
///    prioritize highest `success_rate_bps()`, lowest `failure_count`, and lowest `active_connections`,
///    breaking ties via `rr_counter`.
/// 2. If no clean StaticIp proxy is available (none configured, all saturated, cooled-down, or failing),
///    overflow to high-success-rate `Residential` proxies using dedicated `resi_rr_counter`
///    (strict round-robin across top-performing Resi proxies to avoid hammering one IP).
/// 3. Fallback to high-success-rate remaining proxies (`Other`) via `rr_counter`.
pub(super) fn select_dynamic_clean_candidate(
    active: &[&UpstreamProxy],
    active_slots: &HashMap<String, usize>,
    rr_counter: &AtomicUsize,
    resi_rr_counter: &AtomicUsize,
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
        let best_key = static_tier
            .iter()
            .map(|p| {
                let load = active_slots.get(&p.id).copied().unwrap_or(0);
                (
                    std::cmp::Reverse(p.success_rate_bps()),
                    p.failure_count,
                    load,
                )
            })
            .min()?;
        let tied: Vec<&UpstreamProxy> = static_tier
            .into_iter()
            .filter(|p| {
                let load = active_slots.get(&p.id).copied().unwrap_or(0);
                (
                    std::cmp::Reverse(p.success_rate_bps()),
                    p.failure_count,
                    load,
                ) == best_key
            })
            .collect();
        let idx = rr_counter.fetch_add(1, Ordering::Relaxed) % tied.len();
        return Some(tied[idx].clone());
    }

    if !resi_tier.is_empty() {
        let top_resi = filter_high_success_rate_band(resi_tier);
        let idx = resi_rr_counter.fetch_add(1, Ordering::Relaxed) % top_resi.len();
        return Some(top_resi[idx].clone());
    }

    let top_other = filter_high_success_rate_band(other_tier);
    let idx = rr_counter.fetch_add(1, Ordering::Relaxed) % top_other.len();
    Some(top_other[idx].clone())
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
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !is_proxy_saturated(&p.id, ctx.active_slots, ctx.max_concurrent)
                && !is_proxy_blocked_for_client_ids(p, ctx.blocked_for_client)
                && !same_proxy_identity(p, failed_id)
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

    let use_dynamic_clean =
        ctx.strategy == ProxyRotationStrategy::DynamicClean || query.dynamic_clean;

    if let Some(ref c) = query.country {
        let target_country = c.trim().to_ascii_uppercase();
        let exact: Vec<&UpstreamProxy> = fallback_candidates
            .iter()
            .copied()
            .filter(|p| p.country.as_deref() == Some(&target_country))
            .collect();
        if !exact.is_empty() {
            if use_dynamic_clean {
                return select_dynamic_clean_candidate(
                    &exact,
                    ctx.active_slots,
                    ctx.rr_counter,
                    ctx.resi_rr_counter,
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
                );
            }
            return adapted.into_iter().min_by_key(|p| p.failure_count);
        }
    }

    if use_dynamic_clean {
        return select_dynamic_clean_candidate(
            &fallback_candidates,
            ctx.active_slots,
            ctx.rr_counter,
            ctx.resi_rr_counter,
        );
    }

    fallback_candidates
        .into_iter()
        .min_by_key(|p| p.failure_count)
        .cloned()
}
