//! Candidate Filtering and Failover Selection Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::identity::{now_epoch_secs, same_proxy_identity, UNHEALTHY_FAILURE_THRESHOLD};
use crate::domain::{ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use std::borrow::Cow;
use std::collections::HashMap;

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
) -> Vec<Cow<'a, UpstreamProxy>> {
    let now_secs = now_epoch_secs();
    let strict_base: Vec<Cow<'a, UpstreamProxy>> = all_proxies
        .iter()
        .filter(|p| {
            p.enabled
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !is_proxy_saturated(&p.id, active_slots, max_concurrent)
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
        || strategy != ProxyRotationStrategy::RoundRobin
    {
        return strict_matches;
    }

    // Single-IP / 1-proxy Round-Robin allowance: only when the entire enabled pool matching
    // this query consists of 1 healthy, non-quarantined, non-cooldown, non-saturated proxy.
    let single_pool_base: Vec<Cow<'a, UpstreamProxy>> = all_proxies
        .iter()
        .filter(|p| p.enabled)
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

pub(super) fn select_fallback_candidate(
    all_proxies: &[UpstreamProxy],
    failed_id: &str,
    query: &ProxySelectionQuery,
    active_slots: &HashMap<String, usize>,
    max_concurrent: usize,
) -> Option<UpstreamProxy> {
    let now_secs = now_epoch_secs();
    let mut fallback_candidates: Vec<&UpstreamProxy> = all_proxies
        .iter()
        .filter(|p| {
            p.enabled
                && !p.is_auth_quarantined(now_secs)
                && !p.is_in_cooldown(now_secs)
                && !is_proxy_saturated(&p.id, active_slots, max_concurrent)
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

    if let Some(ref c) = query.country {
        let target_country = c.trim().to_ascii_uppercase();
        if let Some(p) = fallback_candidates
            .iter()
            .filter(|p| p.country.as_deref() == Some(&target_country))
            .min_by_key(|p| p.failure_count)
        {
            return Some((*p).clone());
        }
        if let Some(p) = fallback_candidates
            .iter()
            .filter_map(|p| p.adapt_country(&target_country))
            .min_by_key(|p| p.failure_count)
        {
            return Some(p);
        }
    }

    fallback_candidates
        .into_iter()
        .min_by_key(|p| p.failure_count)
        .cloned()
}
