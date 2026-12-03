//! Host/IP Range Expansion & Concurrent Reachability Check Handler (`/proxies/range-check`).
//!
//! Clean Architecture: Interface Adapters Layer.
//! Expands range expressions (e.g. `jp-tok-v150-159.prod.surfshark.com:443`), probes
//! expanded hosts concurrently (DNS/TCP or full HTTP/HTTPS proxy probe when credentials
//! are supplied), and optionally registers healthy hosts with `round_robin` activation.

use crate::domain::{
    expand_proxy_input_for_check, parse_proxy_input_with_mode, prefers_group_proxy,
    ProxyRotationStrategy, UpstreamProxy,
};
use crate::ports::ProxyPoolManagementPort;
use crate::proxy_server::probe::{
    probe_upstream_proxy, validate_probe_target_url, DEFAULT_PROBE_TARGET_URL,
};
use crate::proxy_server::utils::{is_private_or_restricted, resolve_cached_addrs};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::ProxyGuardService;
use serde::Serialize;
use serde_json::{json, Value};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

const RANGE_CHECK_CONCURRENCY: usize = 16;
const DEFAULT_RANGE_CHECK_TIMEOUT_SECS: u64 = 5;

#[derive(Debug, Clone, Serialize)]
pub struct RangeCheckItemResult {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    pub proxy_url_masked: String,
    pub ok: bool,
    pub check_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn check_dns_and_tcp(proxy: &UpstreamProxy, timeout_secs: u64) -> RangeCheckItemResult {
    let start = Instant::now();
    let masked = proxy.to_masked().url;
    let host_clean = proxy.host.trim().trim_matches(['[', ']']);

    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_private_or_restricted(&ip) {
            return RangeCheckItemResult {
                id: proxy.id.clone(),
                host: proxy.host.clone(),
                port: proxy.port,
                protocol: proxy.protocol.scheme().to_string(),
                country: proxy.country.clone(),
                proxy_url_masked: masked,
                ok: false,
                check_mode: "dns_tcp",
                http_status: None,
                exit_ip: None,
                resolved_ip: Some(ip.to_string()),
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some("Host IP blocked by SSRF protection".to_string()),
            };
        }
    }

    let host_port = format!("{}:{}", proxy.host, proxy.port);
    let Some(addrs) = resolve_cached_addrs(&host_port) else {
        return RangeCheckItemResult {
            id: proxy.id.clone(),
            host: proxy.host.clone(),
            port: proxy.port,
            protocol: proxy.protocol.scheme().to_string(),
            country: proxy.country.clone(),
            proxy_url_masked: masked,
            ok: false,
            check_mode: "dns_tcp",
            http_status: None,
            exit_ip: None,
            resolved_ip: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error: Some("DNS resolution failed (NXDOMAIN / unreachable)".to_string()),
        };
    };

    if addrs.iter().any(|a| is_private_or_restricted(&a.ip())) {
        return RangeCheckItemResult {
            id: proxy.id.clone(),
            host: proxy.host.clone(),
            port: proxy.port,
            protocol: proxy.protocol.scheme().to_string(),
            country: proxy.country.clone(),
            proxy_url_masked: masked,
            ok: false,
            check_mode: "dns_tcp",
            http_status: None,
            exit_ip: None,
            resolved_ip: addrs.first().map(|a| a.ip().to_string()),
            latency_ms: start.elapsed().as_millis() as u64,
            error: Some("Resolved IP blocked by SSRF protection".to_string()),
        };
    }

    let timeout = Duration::from_secs(timeout_secs.clamp(1, 10));
    let mut connected_ip = None;
    for addr in &addrs {
        if TcpStream::connect_timeout(addr, timeout).is_ok() {
            connected_ip = Some(addr.ip().to_string());
            break;
        }
    }

    let latency_ms = start.elapsed().as_millis() as u64;
    match connected_ip {
        Some(ip) => RangeCheckItemResult {
            id: proxy.id.clone(),
            host: proxy.host.clone(),
            port: proxy.port,
            protocol: proxy.protocol.scheme().to_string(),
            country: proxy.country.clone(),
            proxy_url_masked: masked,
            ok: true,
            check_mode: "dns_tcp",
            http_status: None,
            exit_ip: None,
            resolved_ip: Some(ip),
            latency_ms,
            error: None,
        },
        None => RangeCheckItemResult {
            id: proxy.id.clone(),
            host: proxy.host.clone(),
            port: proxy.port,
            protocol: proxy.protocol.scheme().to_string(),
            country: proxy.country.clone(),
            proxy_url_masked: masked,
            ok: false,
            check_mode: "dns_tcp",
            http_status: None,
            exit_ip: None,
            resolved_ip: addrs.first().map(|a| a.ip().to_string()),
            latency_ms,
            error: Some(format!("TCP connect timed out on port {}", proxy.port)),
        },
    }
}

fn check_single_expanded_proxy(
    proxy: &UpstreamProxy,
    target_url: &str,
    timeout_secs: u64,
    force_dns_only: bool,
) -> RangeCheckItemResult {
    let can_http_probe = !force_dns_only && (proxy.auth.is_some() || !proxy.host_requires_auth());
    if !can_http_probe {
        return check_dns_and_tcp(proxy, timeout_secs);
    }

    let resolved_ip = resolve_cached_addrs(&format!("{}:{}", proxy.host, proxy.port))
        .and_then(|v| v.first().map(|a| a.ip().to_string()));
    match probe_upstream_proxy(proxy, target_url, timeout_secs) {
        Ok(probe) => RangeCheckItemResult {
            id: probe.proxy_id,
            host: proxy.host.clone(),
            port: proxy.port,
            protocol: probe.protocol,
            country: proxy.country.clone(),
            proxy_url_masked: probe.proxy_url_masked,
            ok: probe.ok,
            check_mode: "probe",
            http_status: probe.http_status,
            exit_ip: probe.exit_ip,
            resolved_ip,
            latency_ms: probe.latency_ms,
            error: probe.error,
        },
        Err(err) => RangeCheckItemResult {
            id: proxy.id.clone(),
            host: proxy.host.clone(),
            port: proxy.port,
            protocol: proxy.protocol.scheme().to_string(),
            country: proxy.country.clone(),
            proxy_url_masked: proxy.to_masked().url,
            ok: false,
            check_mode: "probe",
            http_status: None,
            exit_ip: None,
            resolved_ip,
            latency_ms: 0,
            error: Some(err),
        },
    }
}

/// Executes concurrent range check and optional pool registration + round-robin activation.
pub fn execute_range_check(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<Value, (u16, String)> {
    let expanded = expand_proxy_input_for_check(body).map_err(|e| (400, e))?;
    if expanded.is_empty() {
        return Err((400, "Range produced zero proxy entries".to_string()));
    }

    let target_url = body
        .get("target_url")
        .or_else(|| body.get("test_url"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROBE_TARGET_URL);
    validate_probe_target_url(target_url).map_err(|e| (400, e))?;

    let force_dns_only = body
        .get("mode")
        .and_then(|v| v.as_str())
        .is_some_and(|m| m.eq_ignore_ascii_case("dns") || m.eq_ignore_ascii_case("dns_tcp"));
    let timeout_secs = body
        .get("timeout_secs")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(DEFAULT_RANGE_CHECK_TIMEOUT_SECS)
        .clamp(1, 10);

    let add_healthy = body
        .get("add_healthy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let add_all = body
        .get("add_all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let switch_rr = body
        .get("round_robin")
        .or_else(|| body.get("switch_to_round_robin"))
        .or_else(|| body.get("auto_round_robin"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let mut results: Vec<RangeCheckItemResult> = Vec::with_capacity(expanded.len());
    for chunk in expanded.chunks(RANGE_CHECK_CONCURRENCY) {
        let chunk_res: Vec<RangeCheckItemResult> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|proxy| {
                    scope.spawn(move || {
                        check_single_expanded_proxy(proxy, target_url, timeout_secs, force_dns_only)
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(item) = h.join() {
                    out.push(item);
                }
            }
            out
        });
        results.extend(chunk_res);
    }

    let healthy_count = results.iter().filter(|r| r.ok).count();
    let all_healthy = !results.is_empty() && healthy_count == results.len();
    let group_mode = prefers_group_proxy(body);
    let mut added_ids = Vec::new();
    let mut group_size_added = 0usize;
    if add_healthy || add_all {
        if healthy_count == 0 && !add_all {
            return Err((400, "No healthy hosts found in range to add".to_string()));
        }
        // Keep compact Group mode when registering the entire range (`add_all` or all hosts healthy).
        // When `add_healthy: true` produces a mixed healthy/failed result, register only the healthy concrete hosts.
        if group_mode && (add_all || all_healthy) {
            let group_items = parse_proxy_input_with_mode(body, true).map_err(|e| (400, e))?;
            if let Some(first) = group_items.first() {
                group_size_added = first.group_size();
            }
            added_ids = service
                .add_proxies_batch(group_items)
                .map_err(|e| (500, e))?;
        } else {
            let to_add: Vec<UpstreamProxy> = expanded
                .into_iter()
                .zip(results.iter())
                .filter_map(|(p, r)| (add_all || r.ok).then_some(p))
                .collect();
            if to_add.is_empty() {
                return Err((400, "No healthy hosts found in range to add".to_string()));
            }
            for p in &to_add {
                p.validate_for_persistence().map_err(|e| (400, e))?;
            }
            added_ids = service.add_proxies_batch(to_add).map_err(|e| (500, e))?;
        }
        if switch_rr && !added_ids.is_empty() {
            let _ = service.set_strategy(ProxyRotationStrategy::RoundRobin);
        }
    }

    Ok(json!({
        "status": "ok",
        "total_expanded": results.len(),
        "healthy_count": healthy_count,
        "added_count": added_ids.len(),
        "added_ids": added_ids,
        "group_proxy": group_mode && added_ids.len() == 1 && group_size_added > 1,
        "group_size": group_size_added,
        "strategy": service.get_strategy(),
        "results": results
    }))
}

/// POST /proxies/range-check
pub fn handle_range_check(body: &Value, service: &ProxyGuardService) -> Value {
    match execute_range_check(body, service) {
        Ok(payload) => make_json_resp(200, payload),
        Err((code, msg)) => make_error_resp(code, &msg),
    }
}
