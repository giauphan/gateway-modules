//! Pool Synchronization, Live Exit-Country Verification & Multi-Sample Rotation Verifier
//! for Local Bridges.
//!
//! Synchronizes Mihomo (`per_node`, `rotating_port`, `both`) and Gost (`:1080`) loopback bridges
//! into `ProxyGuardService` with strict `:3128` self-loop protection, automatic `static_ip` vs
//! `residential` (`家宽` / `RESI`) pool tiering, multi-country rotating gateway marking, operator
//! `enabled` state preservation across re-syncs, and stale-bridge cleanup.

use super::{
    BridgeRegisterMode, MihomoNodeInfo, PoolSyncSummary, RotationProbeSample, RotationVerifyReport,
    DEFAULT_GEOIP_COUNTRY_CHECK_URL, DEFAULT_ROTATION_CHECK_URL, GOST_BRIDGE_TAG,
    MIHOMO_BRIDGE_TAG,
};
use crate::domain::{ProxyRotationStrategy, UpstreamProxy};
use crate::ports::ProxyPoolManagementPort;
use crate::proxy_server::probe::probe_upstream_proxy;
use crate::service::ProxyGuardService;
use std::collections::{HashMap, HashSet};
use std::thread;

pub fn normalize_bridge_protocol(raw: Option<&str>) -> Result<&'static str, String> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "socks5" | "socks5h") => Ok("socks5"),
        Some("http") => Ok("http"),
        Some(other) => Err(format!(
            "Unsupported local bridge protocol '{other}' (expected 'socks5' or 'http')"
        )),
    }
}

pub fn normalize_pool_name(raw: Option<&str>) -> String {
    normalize_pool_name_with_default(raw, "static_ip")
}

pub fn normalize_resi_pool_name(raw: Option<&str>) -> String {
    normalize_pool_name_with_default(raw, "residential")
}

fn normalize_pool_name_with_default(raw: Option<&str>, fallback: &str) -> String {
    let candidate = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    let sanitized: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(48)
        .collect();
    if sanitized.is_empty() {
        fallback.to_string()
    } else {
        sanitized
    }
}

pub fn ensure_not_self_loop_port(port: u16, listener_port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("Bridge port must be between 1 and 65535".to_string());
    }
    if listener_port > 0 && port == listener_port {
        return Err(format!(
            "Bridge port {port} conflicts with Proxy Guard's own listener port {listener_port} (self-loop blocked)"
        ));
    }
    Ok(())
}

/// Removes all proxies managed by a specific bridge tag (`bridge:mihomo` or `bridge:gost`)
/// whose IDs are not in `keep_ids`.
pub fn remove_managed_bridge_proxies(
    service: &ProxyGuardService,
    bridge_tag: &str,
    keep_ids: &HashSet<String>,
) -> Vec<String> {
    let stale_ids: Vec<String> = service
        .list_proxies()
        .into_iter()
        .filter(|p| {
            p.tags.iter().any(|t| t.eq_ignore_ascii_case(bridge_tag)) && !keep_ids.contains(&p.id)
        })
        .map(|p| p.id)
        .collect();
    if stale_ids.is_empty() {
        return Vec::new();
    }
    service
        .remove_proxies_batch(&stale_ids)
        .unwrap_or(stale_ids)
}

/// Concurrently probes active Mihomo per-node listeners against a GeoIP JSON endpoint to verify
/// actual exit ISO countries (overriding any mislabeled subscription node names).
pub fn verify_mihomo_node_countries(
    nodes: &mut [MihomoNodeInfo],
    protocol: &str,
    geoip_url: Option<&str>,
    timeout_secs: u64,
) -> usize {
    let check_url = geoip_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GEOIP_COUNTRY_CHECK_URL)
        .to_string();
    let clamped_timeout = timeout_secs.clamp(2, 10);
    let mut updated = 0usize;

    let targets: Vec<(usize, u16)> = nodes
        .iter()
        .enumerate()
        .filter_map(|(idx, n)| n.local_listener_port.map(|p| (idx, p)))
        .collect();

    for chunk in targets.chunks(8) {
        let mut handles = Vec::with_capacity(chunk.len());
        for &(idx, lport) in chunk {
            let url = format!("{protocol}://127.0.0.1:{lport}");
            let target = check_url.clone();
            handles.push(thread::spawn(move || {
                let Ok(proxy) = UpstreamProxy::parse(&url, None, None, None) else {
                    return (idx, None);
                };
                let resolved_cc = probe_upstream_proxy(&proxy, &target, clamped_timeout)
                    .ok()
                    .filter(|r| r.ok)
                    .and_then(|r| r.exit_country);
                (idx, resolved_cc)
            }));
        }
        for h in handles {
            if let Ok((idx, Some(verified_cc))) = h.join() {
                if nodes[idx].country.as_deref() != Some(verified_cc.as_str()) {
                    nodes[idx].country = Some(verified_cc);
                    updated += 1;
                }
            }
        }
    }
    updated
}

pub struct MihomoPoolSyncRequest<'a> {
    pub mode: BridgeRegisterMode,
    pub mixed_port: u16,
    pub nodes: &'a [MihomoNodeInfo],
    pub pool_name: &'a str,
    pub resi_pool_name: &'a str,
    pub protocol: &'a str,
    pub switch_to_round_robin: bool,
}

pub fn sync_mihomo_proxies_to_pool(
    service: &ProxyGuardService,
    req: &MihomoPoolSyncRequest<'_>,
) -> Result<PoolSyncSummary, String> {
    let listener_port = service.get_proxy_listener_port();
    ensure_not_self_loop_port(req.mixed_port, listener_port)?;

    if req.mode == BridgeRegisterMode::None {
        return Ok(PoolSyncSummary {
            register_mode: req.mode.as_str().to_string(),
            pool_name: req.pool_name.to_string(),
            resi_pool_name: req.resi_pool_name.to_string(),
            protocol: req.protocol.to_string(),
            static_nodes_synced: 0,
            residential_nodes_synced: 0,
            added_or_updated_ids: Vec::new(),
            removed_stale_ids: Vec::new(),
        });
    }

    let existing_enabled_by_id_and_name: HashMap<(String, String), bool> = service
        .list_proxies()
        .into_iter()
        .filter(|p| {
            p.tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case(MIHOMO_BRIDGE_TAG))
        })
        .map(|p| ((p.id, p.name), p.enabled))
        .collect();

    let mut desired_proxies: Vec<UpstreamProxy> = Vec::new();
    let mut static_nodes_synced = 0usize;
    let mut residential_nodes_synced = 0usize;

    if matches!(
        req.mode,
        BridgeRegisterMode::PerNode | BridgeRegisterMode::Both
    ) {
        for node in req.nodes {
            let Some(lport) = node.local_listener_port else {
                continue;
            };
            ensure_not_self_loop_port(lport, listener_port)?;
            let url = format!("{}://127.0.0.1:{lport}", req.protocol);
            let name = format!("mihomo:{}", node.name);
            let target_pool = if node.is_residential {
                residential_nodes_synced += 1;
                req.resi_pool_name
            } else {
                static_nodes_synced += 1;
                req.pool_name
            };
            let mut tags = vec![target_pool.to_string()];
            if node.is_residential || crate::domain::is_residential_pool_or_tag(target_pool) {
                if !tags.iter().any(|t| t.eq_ignore_ascii_case("residential")) {
                    tags.push("residential".to_string());
                }
                tags.push("resi".to_string());
                tags.push("bridge_resi".to_string());
            }
            tags.push(MIHOMO_BRIDGE_TAG.to_string());
            tags.push("mihomo".to_string());
            tags.push(node.proxy_type.to_ascii_lowercase());
            if let Some(mult) = node.traffic_multiplier {
                tags.push(format!("rate:{mult}x"));
            }
            let mut proxy =
                UpstreamProxy::parse(&url, Some(&name), node.country.as_deref(), Some(tags))?
                    .with_pool_and_sticky(Some(target_pool.to_string()), None);
            if let Some(&prev_enabled) =
                existing_enabled_by_id_and_name.get(&(proxy.id.clone(), proxy.name.clone()))
            {
                proxy.enabled = prev_enabled;
            }
            desired_proxies.push(proxy);
        }
    }

    if matches!(
        req.mode,
        BridgeRegisterMode::RotatingPort | BridgeRegisterMode::Both
    ) {
        let url = format!("{}://127.0.0.1:{}", req.protocol, req.mixed_port);
        let tags = vec![
            req.pool_name.to_string(),
            MIHOMO_BRIDGE_TAG.to_string(),
            "mihomo".to_string(),
            "rotating_gateway".to_string(),
            "multi_country".to_string(),
        ];
        let mut proxy =
            UpstreamProxy::parse(&url, Some("mihomo:rotating-mixed"), None, Some(tags))?
                .with_pool_and_sticky(Some(req.pool_name.to_string()), None);
        proxy.region_only = true;
        if let Some(&prev_enabled) =
            existing_enabled_by_id_and_name.get(&(proxy.id.clone(), proxy.name.clone()))
        {
            proxy.enabled = prev_enabled;
        }
        desired_proxies.push(proxy);
    }

    let keep_ids: HashSet<String> = desired_proxies.iter().map(|p| p.id.clone()).collect();
    let removed_stale_ids = remove_managed_bridge_proxies(service, MIHOMO_BRIDGE_TAG, &keep_ids);
    let added_or_updated_ids = if desired_proxies.is_empty() {
        Vec::new()
    } else {
        service.add_proxies_batch(desired_proxies)?
    };

    if req.switch_to_round_robin {
        let _ = service.set_strategy(ProxyRotationStrategy::RoundRobin);
    }
    service.flush_pool_state();

    Ok(PoolSyncSummary {
        register_mode: req.mode.as_str().to_string(),
        pool_name: req.pool_name.to_string(),
        resi_pool_name: req.resi_pool_name.to_string(),
        protocol: req.protocol.to_string(),
        static_nodes_synced,
        residential_nodes_synced,
        added_or_updated_ids,
        removed_stale_ids,
    })
}

pub fn sync_gost_proxy_to_pool(
    service: &ProxyGuardService,
    listen_port: u16,
    pool_name: &str,
    protocol: &str,
    switch_to_round_robin: bool,
) -> Result<PoolSyncSummary, String> {
    let listener_port = service.get_proxy_listener_port();
    ensure_not_self_loop_port(listen_port, listener_port)?;

    let url = format!("{protocol}://127.0.0.1:{listen_port}");
    let tags = vec![
        pool_name.to_string(),
        GOST_BRIDGE_TAG.to_string(),
        "gost".to_string(),
        "rotating_gateway".to_string(),
        "multi_country".to_string(),
    ];
    let mut proxy = UpstreamProxy::parse(&url, Some("gost:rotating-local"), None, Some(tags))?
        .with_pool_and_sticky(Some(pool_name.to_string()), None);
    proxy.region_only = true;
    let mut keep_ids = HashSet::new();
    keep_ids.insert(proxy.id.clone());
    let removed_stale_ids = remove_managed_bridge_proxies(service, GOST_BRIDGE_TAG, &keep_ids);
    let added_id = service.add_proxy(proxy)?;

    if switch_to_round_robin {
        let _ = service.set_strategy(ProxyRotationStrategy::RoundRobin);
    }
    service.flush_pool_state();

    Ok(PoolSyncSummary {
        register_mode: BridgeRegisterMode::RotatingPort.as_str().to_string(),
        pool_name: pool_name.to_string(),
        resi_pool_name: "residential".to_string(),
        protocol: protocol.to_string(),
        static_nodes_synced: 0,
        residential_nodes_synced: 0,
        added_or_updated_ids: vec![added_id],
        removed_stale_ids,
    })
}

/// Executes `samples` sequential probes (default `3`, clamped `1..=10`) against an SSRF-validated
/// public IP endpoint (`https://checkip.windscribe.com/` by default) to confirm multi-IP rotation.
pub fn verify_port_rotation(
    proxy_url: &str,
    target_url: Option<&str>,
    samples: usize,
    timeout_secs: u64,
) -> Result<RotationVerifyReport, String> {
    let normalized_proxy_url = proxy_url.trim().replace("socks5h://", "socks5://");
    let proxy = UpstreamProxy::parse(&normalized_proxy_url, None, None, None)?;
    let check_url = target_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ROTATION_CHECK_URL);
    let count = samples.clamp(1, 10);
    let clamped_timeout = timeout_secs.clamp(2, 15);

    let mut probe_samples = Vec::with_capacity(count);
    let mut unique_ips: Vec<String> = Vec::new();
    let mut success_count = 0usize;

    for idx in 1..=count {
        match probe_upstream_proxy(&proxy, check_url, clamped_timeout) {
            Ok(res) => {
                if res.ok {
                    success_count += 1;
                }
                if let Some(ref ip) = res.exit_ip {
                    if !unique_ips.contains(ip) {
                        unique_ips.push(ip.clone());
                    }
                }
                probe_samples.push(RotationProbeSample {
                    attempt: idx,
                    ok: res.ok,
                    exit_ip: res.exit_ip,
                    exit_country: res.exit_country,
                    latency_ms: res.latency_ms,
                    error: res.error,
                });
            }
            Err(err) => {
                probe_samples.push(RotationProbeSample {
                    attempt: idx,
                    ok: false,
                    exit_ip: None,
                    exit_country: None,
                    latency_ms: 0,
                    error: Some(err),
                });
            }
        }
    }

    let rotating_confirmed = if count >= 2 {
        unique_ips.len() >= 2
    } else {
        unique_ips.len() == 1
    };

    Ok(RotationVerifyReport {
        proxy_url: proxy.masked_url(),
        target_url: check_url.to_string(),
        total_probes: count,
        success_count,
        unique_exit_ips: unique_ips,
        rotating_confirmed,
        samples: probe_samples,
    })
}
