//! Pure Duplicate Proxy Validation & Auto-Removal Rules.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).
//! Deterministic deduplication with zero transport, database, or runtime dependencies.

use super::proxy::UpstreamProxy;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Reason a proxy record was classified as a duplicate and removed or skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateReason {
    ExactId,
    SameEndpoint,
    SameExitIp,
}

/// Audit record describing one duplicate proxy removed in favor of a kept record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateEntry {
    pub removed_id: String,
    pub kept_id: String,
    pub reason: DuplicateReason,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
}

/// Internal result of running deduplication over a pool slice.
#[derive(Debug, Clone)]
pub struct DedupOutcome {
    pub kept: Vec<UpstreamProxy>,
    pub removed_ids: Vec<String>,
    pub duplicates: Vec<DuplicateEntry>,
}

/// Serializable summary returned by deduplication endpoints and MCP tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupReport {
    pub total_before: usize,
    pub total_after: usize,
    pub removed_count: usize,
    pub removed_ids: Vec<String>,
    pub duplicates: Vec<DuplicateEntry>,
}

impl DedupOutcome {
    pub fn into_report(self, total_before: usize) -> DedupReport {
        let total_after = self.kept.len();
        let removed_count = self.removed_ids.len();
        DedupReport {
            total_before,
            total_after,
            removed_count,
            removed_ids: self.removed_ids,
            duplicates: self.duplicates,
        }
    }
}

/// Returns the canonical `host:port` deduplication key for non-residential proxies.
///
/// Rotating residential gateways (e.g., Bifrost, Oxylabs, DataImpulse, or local residential
/// test gateways) multiplex multiple distinct country/account credentials behind one gateway
/// `host:port`, so they return `None` and are only deduplicated by exact `id`. Local loopback
/// per-node listeners (e.g., Mihomo `127.0.0.1:27901`, `127.0.0.1:27902`) have distinct ports.
pub fn proxy_endpoint_dedup_key(proxy: &UpstreamProxy) -> Option<String> {
    if proxy.is_residential_product() {
        return None;
    }
    let host = proxy.host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(format!("{host}:{}", proxy.port))
}

/// Returns `true` when `candidate` is strictly preferred over `existing` as the kept record.
/// Ties preserve `existing` for deterministic stability.
pub fn is_better_keeper(existing: &UpstreamProxy, candidate: &UpstreamProxy) -> bool {
    let score = |p: &UpstreamProxy| {
        let net_ok = i128::from(p.success_count) - i128::from(p.failure_count);
        (p.enabled, net_ok, p.success_count, Reverse(p.failure_count))
    };
    score(candidate) > score(existing)
}

fn make_duplicate_entry(
    removed: &UpstreamProxy,
    kept_id: &str,
    reason: DuplicateReason,
    exit_ip: Option<String>,
) -> DuplicateEntry {
    DuplicateEntry {
        removed_id: removed.id.clone(),
        kept_id: kept_id.to_string(),
        reason,
        host: removed.host.clone(),
        port: removed.port,
        exit_ip,
    }
}

fn normalize_exit_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

/// Deduplicates `proxies` by:
/// 1. Exact case-insensitive `id`
/// 2. Canonical `host:port` endpoint (for non-residential / loopback proxies)
/// 3. Verified non-empty `exit_ip` from `exit_ips_by_id` (for non-residential proxies)
///
/// Whenever two records collide, the healthier/enabled record is kept and the duplicate is
/// recorded in `removed_ids` and `duplicates`.
pub fn validate_and_deduplicate_proxies(
    proxies: &[UpstreamProxy],
    exit_ips_by_id: &BTreeMap<String, String>,
) -> DedupOutcome {
    let mut kept: Vec<UpstreamProxy> = Vec::with_capacity(proxies.len());
    let mut removed_ids: Vec<String> = Vec::new();
    let mut duplicates: Vec<DuplicateEntry> = Vec::new();

    let mut id_index: HashMap<String, usize> = HashMap::with_capacity(proxies.len());
    let mut endpoint_index: HashMap<String, usize> = HashMap::with_capacity(proxies.len());

    // Pass 1: exact ID and non-residential host:port collision resolution
    for proxy in proxies {
        let norm_id = proxy.id.trim().to_ascii_lowercase();
        let endpoint_key = proxy_endpoint_dedup_key(proxy);

        let collision = id_index
            .get(&norm_id)
            .copied()
            .map(|idx| (idx, DuplicateReason::ExactId))
            .or_else(|| {
                endpoint_key
                    .as_ref()
                    .and_then(|k| endpoint_index.get(k).copied())
                    .map(|idx| (idx, DuplicateReason::SameEndpoint))
            });

        if let Some((existing_idx, reason)) = collision {
            if is_better_keeper(&kept[existing_idx], proxy) {
                let loser = std::mem::replace(&mut kept[existing_idx], proxy.clone());
                let loser_id_norm = loser.id.trim().to_ascii_lowercase();
                if loser_id_norm != norm_id {
                    id_index.remove(&loser_id_norm);
                    id_index.insert(norm_id, existing_idx);
                }
                if let Some(ep) = endpoint_key {
                    endpoint_index.insert(ep, existing_idx);
                }
                removed_ids.push(loser.id.clone());
                duplicates.push(make_duplicate_entry(&loser, &proxy.id, reason, None));
            } else {
                let kept_id = kept[existing_idx].id.clone();
                removed_ids.push(proxy.id.clone());
                duplicates.push(make_duplicate_entry(proxy, &kept_id, reason, None));
            }
            continue;
        }

        let new_idx = kept.len();
        id_index.insert(norm_id, new_idx);
        if let Some(ep) = endpoint_key {
            endpoint_index.insert(ep, new_idx);
        }
        kept.push(proxy.clone());
    }

    // Pass 2: verified exit IP deduplication (non-residential only)
    if !exit_ips_by_id.is_empty() {
        let mut norm_exit_map: HashMap<String, String> =
            HashMap::with_capacity(exit_ips_by_id.len());
        for (id, raw_ip) in exit_ips_by_id {
            if let Some(ip) = normalize_exit_ip(raw_ip) {
                norm_exit_map.insert(id.trim().to_ascii_lowercase(), ip);
            }
        }

        let mut ip_to_kept_idx: HashMap<String, usize> = HashMap::new();
        let mut drop_indices: HashSet<usize> = HashSet::new();

        for idx in 0..kept.len() {
            if kept[idx].is_residential_product() {
                continue;
            }
            let key_id = kept[idx].id.trim().to_ascii_lowercase();
            let Some(ip) = norm_exit_map.get(&key_id) else {
                continue;
            };
            if let Some(&existing_idx) = ip_to_kept_idx.get(ip) {
                if is_better_keeper(&kept[existing_idx], &kept[idx]) {
                    drop_indices.insert(existing_idx);
                    ip_to_kept_idx.insert(ip.clone(), idx);
                    let loser = &kept[existing_idx];
                    removed_ids.push(loser.id.clone());
                    duplicates.push(make_duplicate_entry(
                        loser,
                        &kept[idx].id,
                        DuplicateReason::SameExitIp,
                        Some(ip.clone()),
                    ));
                } else {
                    drop_indices.insert(idx);
                    let loser = &kept[idx];
                    removed_ids.push(loser.id.clone());
                    duplicates.push(make_duplicate_entry(
                        loser,
                        &kept[existing_idx].id,
                        DuplicateReason::SameExitIp,
                        Some(ip.clone()),
                    ));
                }
            } else {
                ip_to_kept_idx.insert(ip.clone(), idx);
            }
        }

        if !drop_indices.is_empty() {
            let mut filtered = Vec::with_capacity(kept.len().saturating_sub(drop_indices.len()));
            for (idx, item) in kept.into_iter().enumerate() {
                if !drop_indices.contains(&idx) {
                    filtered.push(item);
                }
            }
            kept = filtered;
        }
    }

    DedupOutcome {
        kept,
        removed_ids,
        duplicates,
    }
}
