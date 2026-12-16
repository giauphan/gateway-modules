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
use std::net::{IpAddr, SocketAddr, TcpStream};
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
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

fn make_failed_range_item(
    proxy: &UpstreamProxy,
    masked: String,
    check_mode: &'static str,
    resolved_ip: Option<String>,
    latency_ms: u64,
    error: String,
) -> RangeCheckItemResult {
    RangeCheckItemResult {
        id: proxy.id.clone(),
        host: proxy.host.clone(),
        port: proxy.port,
        protocol: proxy.protocol.scheme().to_string(),
        country: proxy.country.clone(),
        region: proxy.effective_region().map(str::to_string),
        proxy_url_masked: masked,
        ok: false,
        check_mode,
        http_status: None,
        exit_ip: None,
        resolved_ip,
        latency_ms,
        error: Some(error),
    }
}

/// Validates and resolves a range-check candidate host against SSRF rules before any outbound
/// TCP/HTTP probe is attempted (preventing `/proxies/range-check` from scanning internal networks).
fn resolve_and_validate_range_host(
    proxy: &UpstreamProxy,
    check_mode: &'static str,
    start: Instant,
) -> Result<Vec<SocketAddr>, Box<RangeCheckItemResult>> {
    let masked = proxy.to_masked().url;
    let host_clean = proxy
        .host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    let host_lower = host_clean.to_ascii_lowercase();

    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "metadata.google.internal"
        || host_lower.ends_with(".internal")
    {
        return Err(Box::new(make_failed_range_item(
            proxy,
            masked,
            check_mode,
            None,
            start.elapsed().as_millis() as u64,
            "Host blocked by SSRF protection".to_string(),
        )));
    }

    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_private_or_restricted(&ip) {
            return Err(Box::new(make_failed_range_item(
                proxy,
                masked,
                check_mode,
                Some(ip.to_string()),
                start.elapsed().as_millis() as u64,
                "Host IP blocked by SSRF protection".to_string(),
            )));
        }
    }

    let dial_host = if host_clean.contains(':') {
        format!("[{host_clean}]:{}", proxy.port)
    } else {
        format!("{host_clean}:{}", proxy.port)
    };
    let Some(addrs) = resolve_cached_addrs(&dial_host) else {
        return Err(Box::new(make_failed_range_item(
            proxy,
            masked,
            check_mode,
            None,
            start.elapsed().as_millis() as u64,
            "DNS resolution failed (NXDOMAIN / unreachable)".to_string(),
        )));
    };

    if addrs.iter().any(|a| is_private_or_restricted(&a.ip())) {
        return Err(Box::new(make_failed_range_item(
            proxy,
            masked,
            check_mode,
            addrs.first().map(|a| a.ip().to_string()),
            start.elapsed().as_millis() as u64,
            "Resolved IP blocked by SSRF protection".to_string(),
        )));
    }

    Ok(addrs)
}

fn check_dns_and_tcp(proxy: &UpstreamProxy, timeout_secs: u64) -> RangeCheckItemResult {
    let start = Instant::now();
    let addrs = match resolve_and_validate_range_host(proxy, "dns_tcp", start) {
        Ok(addrs) => addrs,
        Err(blocked) => return *blocked,
    };
    let masked = proxy.to_masked().url;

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
            region: proxy.effective_region().map(str::to_string),
            proxy_url_masked: masked,
            ok: true,
            check_mode: "dns_tcp",
            http_status: None,
            exit_ip: None,
            resolved_ip: Some(ip),
            latency_ms,
            error: None,
        },
        None => make_failed_range_item(
            proxy,
            masked,
            "dns_tcp",
            addrs.first().map(|a| a.ip().to_string()),
            latency_ms,
            format!("TCP connect timed out on port {}", proxy.port),
        ),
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

    let start = Instant::now();
    let addrs = match resolve_and_validate_range_host(proxy, "probe", start) {
        Ok(addrs) => addrs,
        Err(blocked) => return *blocked,
    };
    let resolved_ip = addrs.first().map(|a| a.ip().to_string());

    match probe_upstream_proxy(proxy, target_url, timeout_secs) {
        Ok(probe) => RangeCheckItemResult {
            id: probe.proxy_id,
            host: proxy.host.clone(),
            port: proxy.port,
            protocol: probe.protocol,
            country: proxy.country.clone(),
            region: proxy
                .effective_region()
                .map(str::to_string)
                .or(probe.exit_region),
            proxy_url_masked: probe.proxy_url_masked,
            ok: probe.ok,
            check_mode: "probe",
            http_status: probe.http_status,
            exit_ip: probe.exit_ip,
            resolved_ip,
            latency_ms: probe.latency_ms,
            error: probe.error,
        },
        Err(err) => make_failed_range_item(
            proxy,
            proxy.to_masked().url,
            "probe",
            resolved_ip,
            start.elapsed().as_millis() as u64,
            err,
        ),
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
            if let Err(err) = service.set_strategy(ProxyRotationStrategy::RoundRobin) {
                eprintln!("[proxy-guard] failed to switch strategy to round_robin: {err}");
            }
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
