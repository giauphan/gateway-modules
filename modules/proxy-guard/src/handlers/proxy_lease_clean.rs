//! Pre-Lease Residential Session Rotation, Exit-IP Exclusion, Provider HTTPS Probe & Fail-Closed Fast-Cut.
//!
//! Clean Architecture: Interface Adapters Submodule (`handlers::proxy_lease_clean`).
//! Eliminates congested (5.9s–57s) or dirty residential exits before handing a lease to Playwright/Camoufox:
//! - Supports `rotate_session=true` / `force_rotate=true` / `fresh_session=true` to advance sticky `session_id`.
//! - Supports `exclude_exit_ips` (array or CSV) to quarantine known dirty exit IPs (`1.53.23.115`) across processes.
//! - Supports `verify_clean=true`, automatic provider-scoped `verify_clean_providers` (e.g. `["sheerid"]`),
//!   and provider-scoped HTTPS `verify_clean_probe_urls` (e.g. `{"sheerid": "https://services.sheerid.com/"}`)
//!   with `max_latency_ms` (default `3,500 ms`) to pre-flight probe the exit, rotate up to 4 times on slow
//!   or quarantined exits, and fail closed (`503`) instead of silently falling back to a slow exit.

use super::proxy_lease::parse_bool_flag;
use crate::domain::{
    extract_inline_session_token_from_id, is_proxy_ingress_unreachable_error,
    is_public_routable_ip, ProxySelectionQuery, UpstreamProxy,
};
use crate::ports::ProxyPoolManagementPort;
use crate::proxy_pool::format_dead_ingress_exclusion;
use crate::proxy_server::probe::{
    probe_upstream_proxy_ms, ProxyProbeResult, DEFAULT_PROBE_TARGET_URL,
};
use crate::service::ProxyGuardService;
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) const DEFAULT_PRELEASE_MAX_LATENCY_MS: u64 = 3_500;
const MIN_PRELEASE_MAX_LATENCY_MS: u64 = 300;
const MAX_PRELEASE_MAX_LATENCY_MS: u64 = 15_000;
const MAX_PRELEASE_ROTATION_ATTEMPTS: usize = 4;
const VERIFIED_PROBE_CACHE_TTL_SECS: u64 = 180;

pub(crate) struct CleanLeaseSelection {
    pub(crate) proxy: UpstreamProxy,
    pub(crate) pre_probe: Option<ProxyProbeResult>,
    pub(crate) verified_clean: bool,
    pub(crate) cached_exit_ip: Option<String>,
    pub(crate) cached_probe_latency_ms: Option<u64>,
    pub(crate) probe_target_url: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum CleanLeaseError {
    EmptyPool,
    PreleaseCleanRejected {
        attempts: usize,
        max_latency_ms: u64,
        probe_url: String,
        last_latency_ms: Option<u64>,
        last_error: Option<String>,
    },
}

pub(crate) fn format_prelease_rejected_error(
    attempts: usize,
    max_latency_ms: u64,
    probe_url: &str,
    last_latency_ms: Option<u64>,
    last_error: Option<&str>,
) -> String {
    let mut msg = format!(
        "No clean fast upstream proxy available after {attempts} pre-lease probe attempt(s) against '{probe_url}' (budget: {max_latency_ms}ms)"
    );
    if let Some(ms) = last_latency_ms {
        msg.push_str(&format!("; last_latency_ms={ms}"));
    }
    if let Some(err) = last_error.map(str::trim).filter(|s| !s.is_empty()) {
        msg.push_str(&format!("; last_error={err}"));
    }
    msg
}

pub(crate) fn parse_u64_loose(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn parse_optional_bool_flag(val: &Value, keys: &[&str]) -> Option<bool> {
    for key in keys {
        let Some(v) = val.get(*key) else {
            continue;
        };
        if let Some(b) = v.as_bool() {
            return Some(b);
        }
        if let Some(n) = v.as_i64() {
            return Some(n != 0);
        }
        if let Some(s) = v.as_str() {
            match s.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => return Some(true),
                "0" | "false" | "no" | "off" => return Some(false),
                _ => {}
            }
        }
    }
    None
}

fn is_provider_in_verify_clean_list(provider: Option<&str>, list: &[String]) -> bool {
    if list.is_empty() {
        return false;
    }
    if list
        .iter()
        .any(|p| p == "*" || p.eq_ignore_ascii_case("all"))
    {
        return true;
    }
    let Some(prov) = provider.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    list.iter().any(|entry| entry.eq_ignore_ascii_case(prov))
}

fn lookup_provider_probe_url<'a>(
    provider: Option<&str>,
    probe_urls: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    let prov = provider.map(str::trim).filter(|s| !s.is_empty())?;
    probe_urls
        .iter()
        .find(|(k, v)| k.eq_ignore_ascii_case(prov) && !v.trim().is_empty())
        .map(|(_, v)| v.trim())
}

pub(crate) fn parse_exclude_exit_ips(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["exclude_exit_ips", "exclude_exit_ip", "bad_exit_ips"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                let clean = item.trim();
                if is_public_routable_ip(clean) && !out.iter().any(|e| e == clean) {
                    out.push(clean.to_string());
                }
            }
        } else if let Some(csv) = val.get(key).and_then(Value::as_str) {
            for part in csv.split(',') {
                let clean = part.trim();
                if is_public_routable_ip(clean) && !out.iter().any(|e| e == clean) {
                    out.push(clean.to_string());
                }
            }
        }
    }
    out
}

fn lookup_lease_cached_exit_ip(
    service: &ProxyGuardService,
    concrete: &UpstreamProxy,
    query: &ProxySelectionQuery,
) -> Option<String> {
    if let Some(tok) = extract_inline_session_token_from_id(&concrete.id) {
        if let Some(ip) = service.get_cached_proxy_exit_ip(&concrete.id, Some(tok)) {
            return Some(ip);
        }
    }
    if let Some(sid) = query.session_id.as_deref() {
        if let Some(ip) = service.get_cached_proxy_exit_ip(&concrete.id, Some(sid)) {
            return Some(ip);
        }
    }
    if !concrete.is_residential_product() {
        return service.get_cached_proxy_exit_ip(&concrete.id, None);
    }
    None
}

fn lookup_lease_cached_verified_probe(
    service: &ProxyGuardService,
    concrete: &UpstreamProxy,
    query: &ProxySelectionQuery,
    probe_url: &str,
    max_latency_ms: u64,
) -> Option<(Option<String>, u64)> {
    if let Some(tok) = extract_inline_session_token_from_id(&concrete.id) {
        if let Some(hit) = service.get_cached_verified_proxy_probe(
            &concrete.id,
            Some(tok),
            probe_url,
            max_latency_ms,
        ) {
            return Some(hit);
        }
    }
    if let Some(sid) = query.session_id.as_deref() {
        if let Some(hit) = service.get_cached_verified_proxy_probe(
            &concrete.id,
            Some(sid),
            probe_url,
            max_latency_ms,
        ) {
            return Some(hit);
        }
    }
    if !concrete.is_residential_product() {
        return service.get_cached_verified_proxy_probe(
            &concrete.id,
            None,
            probe_url,
            max_latency_ms,
        );
    }
    None
}

fn cache_lease_verified_probe(
    service: &ProxyGuardService,
    concrete: &UpstreamProxy,
    query: &ProxySelectionQuery,
    exit_ip: Option<&str>,
    probe_url: &str,
    latency_ms: u64,
) {
    let inline_tok = extract_inline_session_token_from_id(&concrete.id);
    if let Some(tok) = inline_tok {
        if let Some(ip) = exit_ip {
            service.cache_proxy_exit_ip(&concrete.id, Some(tok), ip, None);
        }
        service.cache_verified_proxy_probe(
            &concrete.id,
            Some(tok),
            exit_ip,
            probe_url,
            latency_ms,
            Some(VERIFIED_PROBE_CACHE_TTL_SECS),
        );
    }
    if let Some(sid) = query.session_id.as_deref() {
        if let Some(ip) = exit_ip {
            service.cache_proxy_exit_ip(&concrete.id, Some(sid), ip, None);
        }
        service.cache_verified_proxy_probe(
            &concrete.id,
            Some(sid),
            exit_ip,
            probe_url,
            latency_ms,
            Some(VERIFIED_PROBE_CACHE_TTL_SECS),
        );
    } else if inline_tok.is_none() && !concrete.is_residential_product() {
        if let Some(ip) = exit_ip {
            service.cache_proxy_exit_ip(&concrete.id, None, ip, None);
        }
        service.cache_verified_proxy_probe(
            &concrete.id,
            None,
            exit_ip,
            probe_url,
            latency_ms,
            Some(VERIFIED_PROBE_CACHE_TTL_SECS),
        );
    }
}

/// Selects an upstream proxy while honoring `rotate_session`, `exclude_exit_ips`, cross-process
/// quarantined exit IPs, provider-scoped HTTPS `verify_clean_probe_urls`, and fail-closed `max_latency_ms`.
pub(crate) fn select_clean_or_rotated_proxy(
    query_val: &Value,
    query: &mut ProxySelectionQuery,
    service: &ProxyGuardService,
) -> Result<CleanLeaseSelection, CleanLeaseError> {
    let excluded_ips = parse_exclude_exit_ips(query_val);
    for ip in &excluded_ips {
        service.quarantine_resi_exit_ip(ip, 1_800);
    }

    let rotate_requested = parse_bool_flag(
        query_val,
        &[
            "rotate_session",
            "force_rotate",
            "rotate",
            "fresh_session",
            "new_exit",
        ],
    );
    if rotate_requested {
        service.rotate_dirty_resi_session(query.session_id.as_deref(), None, None);
    }

    let explicit_verify = parse_optional_bool_flag(
        query_val,
        &["verify_clean", "probe_clean", "fast_check", "precheck"],
    );
    let verify_providers = service.get_verify_clean_providers();
    let probe_urls = service.get_verify_clean_probe_urls();
    let provider_probe_url = lookup_provider_probe_url(query.provider.as_deref(), &probe_urls);
    let provider_auto_verify = explicit_verify.is_none()
        && (is_provider_in_verify_clean_list(query.provider.as_deref(), &verify_providers)
            || provider_probe_url.is_some());
    let should_verify = explicit_verify.unwrap_or(provider_auto_verify);

    let configured_max_ms = service.get_verify_clean_max_latency_ms();
    let default_budget = if configured_max_ms > 0 {
        configured_max_ms
    } else {
        DEFAULT_PRELEASE_MAX_LATENCY_MS
    };
    let max_latency_ms = query_val
        .get("max_latency_ms")
        .and_then(parse_u64_loose)
        .unwrap_or(default_budget)
        .clamp(MIN_PRELEASE_MAX_LATENCY_MS, MAX_PRELEASE_MAX_LATENCY_MS);
    let probe_url = query_val
        .get("probe_url")
        .or_else(|| query_val.get("verify_url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(provider_probe_url)
        .unwrap_or(DEFAULT_PROBE_TARGET_URL)
        .to_string();

    let mut last_unverified_selected: Option<UpstreamProxy> = None;
    let mut last_latency_ms: Option<u64> = None;
    let mut last_error: Option<String> = None;

    for attempt in 0..MAX_PRELEASE_ROTATION_ATTEMPTS {
        let Some(selected) = service.select_proxy(query) else {
            if attempt == 0 {
                return Err(CleanLeaseError::EmptyPool);
            }
            if should_verify {
                return Err(CleanLeaseError::PreleaseCleanRejected {
                    attempts: attempt,
                    max_latency_ms,
                    probe_url,
                    last_latency_ms,
                    last_error,
                });
            }
            return last_unverified_selected
                .map(|px| CleanLeaseSelection {
                    proxy: px,
                    pre_probe: None,
                    verified_clean: false,
                    cached_exit_ip: None,
                    cached_probe_latency_ms: None,
                    probe_target_url: None,
                })
                .ok_or(CleanLeaseError::EmptyPool);
        };
        let concrete = selected.with_concrete_lease_id();
        let cached_ip = lookup_lease_cached_exit_ip(service, &concrete, query);

        if let Some(ref ip) = cached_ip {
            let ip_rejected =
                excluded_ips.iter().any(|ex| ex == ip) || service.is_resi_exit_ip_quarantined(ip);
            if ip_rejected {
                last_error = Some(format!("Cached exit IP '{ip}' is excluded or quarantined"));
                service.rotate_dirty_resi_session(
                    query.session_id.as_deref(),
                    Some(&concrete.id),
                    Some(ip),
                );
                if !should_verify {
                    last_unverified_selected = Some(selected);
                }
                query.exclude_ids.push(concrete.id);
                query.preferred_id = None;
                continue;
            }
        }

        if provider_auto_verify && explicit_verify.is_none() {
            if let Some((verified_ip, verified_ms)) = lookup_lease_cached_verified_probe(
                service,
                &concrete,
                query,
                &probe_url,
                max_latency_ms,
            ) {
                return Ok(CleanLeaseSelection {
                    proxy: selected,
                    pre_probe: None,
                    verified_clean: true,
                    cached_exit_ip: verified_ip.or(cached_ip),
                    cached_probe_latency_ms: Some(verified_ms),
                    probe_target_url: Some(probe_url),
                });
            }
        }

        if !should_verify {
            return Ok(CleanLeaseSelection {
                proxy: selected,
                pre_probe: None,
                verified_clean: false,
                cached_exit_ip: cached_ip,
                cached_probe_latency_ms: None,
                probe_target_url: None,
            });
        }

        match probe_upstream_proxy_ms(&concrete, &probe_url, max_latency_ms) {
            Ok(mut probe) => {
                let ip_bad = probe.exit_ip.as_deref().is_some_and(|ip| {
                    excluded_ips.iter().any(|ex| ex == ip)
                        || service.is_resi_exit_ip_quarantined(ip)
                });
                let too_slow = probe.latency_ms > max_latency_ms;
                if probe.ok && !too_slow && !ip_bad {
                    let rtt_us = probe.latency_ms.saturating_mul(1_000);
                    service.record_proxy_latency_us(&concrete.id, rtt_us, true);
                    cache_lease_verified_probe(
                        service,
                        &concrete,
                        query,
                        probe.exit_ip.as_deref(),
                        &probe_url,
                        probe.latency_ms,
                    );
                    let exit_ip = probe.exit_ip.clone().or(cached_ip);
                    let latency_ms = probe.latency_ms;
                    return Ok(CleanLeaseSelection {
                        proxy: selected,
                        pre_probe: Some(probe),
                        verified_clean: true,
                        cached_exit_ip: exit_ip,
                        cached_probe_latency_ms: Some(latency_ms),
                        probe_target_url: Some(probe_url),
                    });
                }
                if too_slow && probe.ok {
                    probe.ok = false;
                    probe.error = Some(format!(
                        "Pre-lease probe latency {}ms exceeded max_latency_ms ({max_latency_ms}ms)",
                        probe.latency_ms
                    ));
                }
                let rtt_us = probe.latency_ms.max(max_latency_ms).saturating_mul(1_000);
                service.record_proxy_latency_us(&concrete.id, rtt_us, false);
                let ingress_dead = is_proxy_ingress_unreachable_error(probe.error.as_deref());
                if probe.auth_error {
                    service.record_proxy_auth_failure_with_reason(
                        &concrete.id,
                        probe.error.as_deref(),
                    );
                } else if ingress_dead && !selected.is_group_proxy_member() {
                    service.record_proxy_failure_with_reason(&selected.id, probe.error.as_deref());
                } else if concrete.can_rotate_exit_session() {
                    service.rotate_dirty_resi_session(
                        query.session_id.as_deref(),
                        Some(&concrete.id),
                        probe.exit_ip.as_deref(),
                    );
                } else {
                    service.record_proxy_failure_with_reason(&concrete.id, probe.error.as_deref());
                }
                last_latency_ms = Some(probe.latency_ms);
                last_error = probe.error.clone().or_else(|| {
                    if ip_bad {
                        Some("Probe exit IP is excluded or quarantined".to_string())
                    } else {
                        Some("Pre-lease clean probe failed".to_string())
                    }
                });
                if ingress_dead && !selected.is_group_proxy_member() {
                    query
                        .exclude_ids
                        .push(format_dead_ingress_exclusion(&selected.host, selected.port));
                    query.exclude_ids.push(selected.id);
                } else {
                    query.exclude_ids.push(concrete.id);
                }
                query.preferred_id = None;
            }
            Err(err_msg) => {
                return Err(CleanLeaseError::PreleaseCleanRejected {
                    attempts: attempt + 1,
                    max_latency_ms,
                    probe_url,
                    last_latency_ms: None,
                    last_error: Some(err_msg),
                });
            }
        }
    }

    if should_verify {
        return Err(CleanLeaseError::PreleaseCleanRejected {
            attempts: MAX_PRELEASE_ROTATION_ATTEMPTS,
            max_latency_ms,
            probe_url,
            last_latency_ms,
            last_error,
        });
    }

    last_unverified_selected
        .map(|px| CleanLeaseSelection {
            proxy: px,
            pre_probe: None,
            verified_clean: false,
            cached_exit_ip: None,
            cached_probe_latency_ms: None,
            probe_target_url: None,
        })
        .ok_or(CleanLeaseError::EmptyPool)
}
