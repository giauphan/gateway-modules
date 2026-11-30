//! Candidate Filtering and Failover Selection Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::identity::{now_epoch_secs, same_proxy_identity, UNHEALTHY_FAILURE_THRESHOLD};
use crate::domain::{ProxySelectionQuery, UpstreamProxy};

pub(super) fn filter_candidates(
    all_proxies: Vec<UpstreamProxy>,
    query: &ProxySelectionQuery,
) -> Vec<UpstreamProxy> {
    let now_secs = now_epoch_secs();
    let mut candidates: Vec<UpstreamProxy> = all_proxies
        .into_iter()
        .filter(|p| {
            p.enabled
                && !p.is_auth_quarantined(now_secs)
                && !query
                    .exclude_ids
                    .iter()
                    .any(|ex| same_proxy_identity(p, ex))
        })
        .collect();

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
        let mut matched: Vec<UpstreamProxy> = Vec::with_capacity(candidates.len());
        for p in &candidates {
            if p.country
                .as_ref()
                .is_some_and(|pc| pc.eq_ignore_ascii_case(&target_country))
            {
                matched.push(p.clone());
            } else if p.country.is_none() {
                if let Some(adapted) = p.adapt_country(&target_country) {
                    matched.push(adapted);
                }
            }
        }
        if !matched.is_empty() {
            candidates = matched;
        } else {
            let adapted: Vec<UpstreamProxy> = candidates
                .iter()
                .filter_map(|p| p.adapt_country(&target_country))
                .collect();
            if !adapted.is_empty() {
                candidates = adapted;
            } else {
                return Vec::new();
            }
        }
    }

    if let Some(ref tag) = query.tag {
        let tag_matches: Vec<UpstreamProxy> = candidates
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
    all_proxies: Vec<UpstreamProxy>,
    failed_id: &str,
    query: &ProxySelectionQuery,
) -> Option<UpstreamProxy> {
    let now_secs = now_epoch_secs();
    let mut fallback_candidates: Vec<UpstreamProxy> = all_proxies
        .into_iter()
        .filter(|p| {
            p.enabled
                && !p.is_auth_quarantined(now_secs)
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

    let healthy: Vec<UpstreamProxy> = fallback_candidates
        .iter()
        .filter(|p| p.failure_count < UNHEALTHY_FAILURE_THRESHOLD)
        .cloned()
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
            return Some(p.clone());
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
}
