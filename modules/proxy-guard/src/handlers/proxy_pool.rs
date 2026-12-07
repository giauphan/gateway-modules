//! Upstream Multi-Proxy Pool HTTP / JSON-RPC Handlers.
//!
//! Clean Architecture: Interface Adapters.
//! Provides endpoints to register, list, query, and balance multiple upstream proxies.

use crate::domain::{
    parse_proxy_input_with_mode, prefers_group_proxy, ProxyReportMetrics, ProxyRotationStrategy,
    ProxySelectionQuery, RequestLogEntry, UpstreamProxy,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::{current_utc_time_str, ProxyGuardService};
use serde_json::{json, Value};

/// GET /proxies/list
pub fn handle_list_proxies(service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let list: Vec<_> = service
        .list_proxies()
        .into_iter()
        .map(|p| p.to_masked())
        .collect();
    let strategy = service.get_strategy();
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "strategy": strategy,
            "total_proxies": list.len(),
            "proxies": list
        }),
    )
}

/// POST /proxies/add
/// Supports adding a single proxy, a Group Proxy range record (default: 1 row covering e.g.
/// `jp-tok-v150-159.prod.surfshark.com:443`), an expanded range list (`"expand_mode": "list"`),
/// or a batch of multiple proxies (`url` or structured `server_address` + `port` + `account` + `password`).
pub fn handle_add_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    let switch_to_round_robin = body
        .get("round_robin")
        .or_else(|| body.get("switch_to_round_robin"))
        .or_else(|| body.get("auto_round_robin"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let default_group_mode = prefers_group_proxy(body);

    // Check if batch array provided: { "proxies": [ "...", { "url": "..." } ] }
    if let Some(arr) = body.get("proxies").and_then(|v| v.as_array()) {
        let mut parsed_proxies = Vec::with_capacity(arr.len());
        let mut errors = Vec::new();

        for (idx, item) in arr.iter().enumerate() {
            let item_group_mode = if item.is_object()
                && (item.get("group_proxy").is_some()
                    || item.get("expand_mode").is_some()
                    || item.get("expand_list").is_some())
            {
                prefers_group_proxy(item)
            } else {
                default_group_mode
            };
            match parse_proxy_input_with_mode(item, item_group_mode) {
                Ok(items) => {
                    for proxy in items {
                        parsed_proxies.push((idx, proxy));
                    }
                }
                Err(e) => errors.push(format!("Index {idx}: {e}")),
            }
        }

        let batch_indices: Vec<usize> = parsed_proxies.iter().map(|(idx, _)| *idx).collect();
        let batch_items: Vec<_> = parsed_proxies.into_iter().map(|(_, p)| p).collect();
        let added_ids = match service.add_proxies_batch(batch_items) {
            Ok(ids) => ids,
            Err(e) => {
                for idx in batch_indices {
                    errors.push(format!("Index {idx}: {e}"));
                }
                Vec::new()
            }
        };

        if switch_to_round_robin && !added_ids.is_empty() {
            let _ = service.set_strategy(ProxyRotationStrategy::RoundRobin);
        }

        return make_json_resp(
            200,
            json!({
                "status": "ok",
                "added_count": added_ids.len(),
                "added_ids": added_ids,
                "errors": errors
            }),
        );
    }

    // Single proxy, Group Proxy range, or expanded list (`"expand_mode": "list"`)
    match parse_proxy_input_with_mode(body, default_group_mode) {
        Ok(items) if items.len() > 1 => match service.add_proxies_batch(items) {
            Ok(added_ids) => {
                if switch_to_round_robin && !added_ids.is_empty() {
                    let _ = service.set_strategy(ProxyRotationStrategy::RoundRobin);
                }
                let first_id = added_ids.first().cloned().unwrap_or_default();
                make_json_resp(
                    200,
                    json!({
                        "status": "ok",
                        "message": format!("Expanded range and registered {} proxies", added_ids.len()),
                        "id": first_id,
                        "added_count": added_ids.len(),
                        "added_ids": added_ids,
                        "expanded_range": true,
                        "group_proxy": false,
                        "strategy": service.get_strategy()
                    }),
                )
            }
            Err(e) => make_error_resp(500, &e),
        },
        Ok(mut items) => match items.pop() {
            Some(proxy) => {
                let group_size = proxy.group_size();
                match service.add_proxy(proxy) {
                    Ok(id) => {
                        if switch_to_round_robin {
                            let _ = service.set_strategy(ProxyRotationStrategy::RoundRobin);
                        }
                        make_json_resp(
                            200,
                            json!({
                                "status": "ok",
                                "message": if group_size > 1 {
                                    format!("Group Proxy registered covering {group_size} hosts")
                                } else {
                                    "Proxy registered successfully".to_string()
                                },
                                "id": id,
                                "group_proxy": group_size > 1,
                                "group_size": group_size,
                                "strategy": service.get_strategy()
                            }),
                        )
                    }
                    Err(e) => make_error_resp(500, &e),
                }
            }
            None => make_error_resp(400, "No valid proxy resolved from payload"),
        },
        Err(e) => make_error_resp(400, &format!("Invalid proxy definition: {e}")),
    }
}

/// GET /proxies/next
/// Selects an upstream proxy according to pool rotation strategy and optional query filters.
pub fn handle_get_next_proxy(query_val: &Value, service: &ProxyGuardService) -> Value {
    let strategy_override = query_val
        .get("strategy")
        .and_then(|v| v.as_str())
        .and_then(ProxyRotationStrategy::parse);

    let exclude_ids = parse_exclude_ids(query_val);

    let query = ProxySelectionQuery {
        session_id: query_val
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        country: query_val
            .get("country")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        tag: query_val
            .get("tag")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        pool: query_val
            .get("pool")
            .or_else(|| query_val.get("pool_name"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        preferred_id: query_val
            .get("preferred_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        strategy: strategy_override,
        exclude_ids,
    };

    let use_interceptor = query_val
        .get("mode")
        .and_then(|v| v.as_str())
        .map(|m| {
            m.eq_ignore_ascii_case("intercept")
                || m.eq_ignore_ascii_case("guard")
                || m.eq_ignore_ascii_case("optimized")
        })
        .or_else(|| query_val.get("interceptor").and_then(|v| v.as_bool()))
        .unwrap_or(false);

    match service.select_proxy(&query) {
        Some(proxy) => {
            let mut playwright_cfg = proxy.to_playwright_config();
            let applied_strategy = strategy_override
                .unwrap_or_else(|| service.get_strategy())
                .as_str();
            let listener_port = service.get_proxy_listener_port();
            let detected_ip = service.get_detected_public_ip();
            let interceptor_server =
                resolve_interceptor_server(query_val, listener_port, detected_ip.as_deref());
            let (module_username, _) = build_module_proxy_credentials(&proxy, &query);
            let password_required = service.get_proxy_auth_password().is_some();
            let module_password = if password_required {
                "<PROXY_PASSWORD>"
            } else {
                "x"
            };

            if use_interceptor {
                playwright_cfg.server.clone_from(&interceptor_server);
                playwright_cfg.username = Some(module_username.clone());
                playwright_cfg.password = Some(module_password.to_string());
            }

            let pool_label = proxy
                .pool_name
                .as_deref()
                .or(query.pool.as_deref())
                .unwrap_or("default");
            let cc_label = proxy
                .country
                .as_deref()
                .or(query.country.as_deref())
                .unwrap_or("-");
            let mode_label = if use_interceptor {
                "intercept"
            } else {
                "direct-proxy"
            };
            let client_ip = query_val
                .get("client_ip")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            service.log_request(RequestLogEntry {
                id: format!("lease_{}", proxy.host),
                timestamp: current_utc_time_str(),
                method: "LEASE".to_string(),
                url: format!(
                    "{}://{}:{}",
                    proxy.protocol.scheme(),
                    proxy.host,
                    proxy.port
                ),
                host: format!("{}:{}", proxy.host, proxy.port),
                action: format!("Leased ({applied_strategy})"),
                category: "ProxyPool".to_string(),
                reason: format!("pool={pool_label} country={cc_label} mode={mode_label}"),
                bytes_saved: 0,
                client_ip,
                upstream_proxy: Some(proxy.id.clone()),
            });

            make_json_resp(
                200,
                json!({
                    "status": "ok",
                    "strategy_applied": applied_strategy,
                    "proxy": proxy,
                    "playwright_config": playwright_cfg,
                    "interceptor_server": interceptor_server,
                    "module_proxy": build_module_proxy_json(
                        &interceptor_server,
                        listener_port,
                        &module_username,
                        module_password,
                        password_required,
                    ),
                    "recommended_launch_args": [
                        "--disable-background-networking",
                        "--disable-component-update",
                        "--disable-default-apps",
                        "--no-default-browser-check"
                    ],
                    "puppeteer_args": [
                        format!("--proxy-server={}", playwright_cfg.server)
                    ]
                }),
            )
        }
        None => {
            let msg = match (&query.pool, &query.country) {
                (Some(p), Some(c)) => {
                    format!("No healthy upstream proxy available for pool '{p}' country '{c}'")
                }
                (None, Some(c)) => {
                    format!("No healthy upstream proxy available for country '{c}' in pool")
                }
                (Some(p), None) => format!("No healthy upstream proxy available in pool '{p}'"),
                (None, None) => "No healthy upstream proxy available in pool".to_string(),
            };
            let client_ip = query_val
                .get("client_ip")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let pool_label = query.pool.as_deref().unwrap_or("default");
            let cc_label = query.country.as_deref().unwrap_or("*");
            service.log_request(RequestLogEntry {
                id: format!("lease_err_{pool_label}_{cc_label}"),
                timestamp: current_utc_time_str(),
                method: "LEASE".to_string(),
                url: format!("pool://{pool_label}?country={cc_label}"),
                host: format!("pool:{pool_label} ({cc_label})"),
                action: "Lease Failed (404)".to_string(),
                category: "ProxyPool".to_string(),
                reason: msg.clone(),
                bytes_saved: 0,
                client_ip,
                upstream_proxy: None,
            });
            make_error_resp(404, &msg)
        }
    }
}

/// POST /proxies/strategy
pub fn handle_set_strategy(body: &Value, service: &ProxyGuardService) -> Value {
    let strat_str =
        match body.get("strategy").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return make_error_resp(
                400,
                "Missing 'strategy' field (round_robin, random, sticky_session, lowest_failures)",
            ),
        };

    let strat = match ProxyRotationStrategy::parse(strat_str) {
        Some(s) => s,
        None => return make_error_resp(400, "Unknown rotation strategy"),
    };

    match service.set_strategy(strat) {
        Ok(_) => make_json_resp(
            200,
            json!({
                "status": "ok",
                "message": format!("Strategy updated to {:?}", strat)
            }),
        ),
        Err(e) => make_error_resp(500, &e),
    }
}

/// POST /proxies/report
/// Records proxy health feedback (success or failure/block) to guide `lowest_failures` routing.
pub fn handle_report_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    let id = match body.get("id").and_then(|v| v.as_str()) {
        Some(i) if !i.trim().is_empty() => i.trim(),
        _ => return make_error_resp(400, "Missing required 'id' field"),
    };
    let success = match body.get("success").and_then(|v| v.as_bool()) {
        Some(b) => b,
        None => return make_error_resp(400, "Missing required boolean 'success' field"),
    };

    let status_code = body.get("status_code").and_then(|v| v.as_u64());
    let is_auth_error = body
        .get("auth_error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || status_code == Some(407);
    let explicit_error = body
        .get("error")
        .or_else(|| body.get("error_message"))
        .or_else(|| body.get("reason"))
        .or_else(|| body.get("message"))
        .or_else(|| body.get("detail"))
        .or_else(|| body.get("err"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let client_ip = body
        .get("client_ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let failure_reason = explicit_error.clone().or_else(|| {
        if is_auth_error {
            Some("HTTP 407 Proxy Authentication Required".to_string())
        } else if let Some(code) = status_code {
            Some(format!("Client reported failure (HTTP {code})"))
        } else if let Some(ref ip) = client_ip {
            Some(format!(
                "Client {ip} reported failure (no error detail provided)"
            ))
        } else {
            Some("Client reported failure (no error detail provided)".to_string())
        }
    });

    if !success && is_auth_error {
        service.record_proxy_auth_failure_with_reason(id, failure_reason.as_deref());
    } else if !success {
        service.record_proxy_failure_with_reason(id, failure_reason.as_deref());
    } else {
        service.record_proxy_result(id, true);
    }
    let report_action = if success {
        "Report OK"
    } else if is_auth_error {
        "Quarantined (407)"
    } else {
        "Report Fail"
    };
    let report_reason = match (explicit_error, status_code) {
        (Some(err), Some(code)) => format!("HTTP {code}: {err}"),
        (Some(err), None) => err,
        (None, Some(code)) => format!("Client health report (HTTP {code})"),
        (None, None) if !success => failure_reason
            .clone()
            .unwrap_or_else(|| "Client health report failure".to_string()),
        (None, None) => "Client health report".to_string(),
    };
    let explicit_pool = body
        .get("pool")
        .or_else(|| body.get("pool_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let resolved_pool = explicit_pool.unwrap_or_else(|| {
        service
            .find_proxy_pool(id)
            .unwrap_or_else(|| "direct-proxy".to_string())
    });
    let report_metrics = ProxyReportMetrics {
        pool_key: resolved_pool,
        blocked_requests: body
            .get("blocked_requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        forwarded_requests: body
            .get("forwarded_requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        direct_bypassed_requests: body
            .get("direct_bypassed_requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        bytes_saved: body
            .get("bytes_saved")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        upstream_bytes_used: body
            .get("upstream_bytes_used")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        bytes_tx: body.get("bytes_tx").and_then(|v| v.as_u64()).unwrap_or(0),
        bytes_rx: body.get("bytes_rx").and_then(|v| v.as_u64()).unwrap_or(0),
        cache_hits: body.get("cache_hits").and_then(|v| v.as_u64()).unwrap_or(0),
        cache_bytes_saved: body
            .get("cache_bytes_saved")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    };
    service.record_proxy_report_metrics(&report_metrics);
    service.log_request(RequestLogEntry {
        id: format!("report_{id}"),
        timestamp: current_utc_time_str(),
        method: "REPORT".to_string(),
        url: format!("proxy://{id}"),
        host: id.to_string(),
        action: report_action.to_string(),
        category: "ProxyHealth".to_string(),
        reason: report_reason,
        bytes_saved: report_metrics.bytes_saved,
        client_ip,
        upstream_proxy: Some(id.to_string()),
    });
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "id": id,
            "success": success,
            "quarantined": !success && is_auth_error,
            "metrics_recorded": true,
            "message": "Proxy health result recorded"
        }),
    )
}

fn parse_exclude_ids(val: &Value) -> Vec<String> {
    if let Some(arr) = val.get("exclude_ids").and_then(|v| v.as_array()) {
        return arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(csv) = val
        .get("exclude_ids")
        .or_else(|| val.get("exclude_id"))
        .and_then(|v| v.as_str())
    {
        return csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    Vec::new()
}

pub(crate) fn extract_hostname(raw_host: &str) -> Option<&str> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        &trimmed[..=end]
    } else {
        trimmed.split_once(':').map(|(h, _)| h).unwrap_or(trimmed)
    };
    if host.is_empty() || host.contains(['/', ' ', '\t', '@']) {
        return None;
    }
    Some(host)
}

pub(crate) fn resolve_module_proxy_endpoint(
    request_host: Option<&str>,
    listener_port: u16,
    detected_public_ip: Option<&str>,
    behind_cloudflare: bool,
) -> (String, u16, String) {
    let fallback_port = if listener_port > 0 {
        listener_port
    } else {
        3128
    };
    if let Ok(explicit_url) = std::env::var("PROXY_GUARD_INTERCEPTOR_URL") {
        let trimmed = explicit_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            let (h, p) = parse_server_host_port(trimmed, fallback_port);
            return (h, p, trimmed.to_string());
        }
    }
    let env_host = std::env::var("PROXY_GUARD_PUBLIC_HOST")
        .ok()
        .and_then(|s| extract_hostname(&s).map(str::to_string));
    // Never advertise a Cloudflare-proxied hostname on port 3128 (Cloudflare drops non-HTTP ports & CONNECT).
    let direct_req_host = if behind_cloudflare {
        None
    } else {
        request_host.and_then(extract_hostname).map(str::to_string)
    };
    let detected = detected_public_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let host = env_host
        .or(direct_req_host)
        .or(detected)
        .unwrap_or_else(|| "132.226.92.23".to_string());
    let server = format!("http://{host}:{fallback_port}");
    (host, fallback_port, server)
}

fn apply_server_protocol(query_val: &Value, raw_server: String) -> String {
    let is_socks5 = query_val
        .get("protocol")
        .and_then(|v| v.as_str())
        .is_some_and(|p| {
            let t = p.trim();
            t.eq_ignore_ascii_case("socks5") || t.eq_ignore_ascii_case("socks5h")
        });
    if is_socks5 {
        let rest = raw_server
            .split_once("://")
            .map_or(raw_server.as_str(), |(_, r)| r);
        format!("socks5://{rest}")
    } else {
        raw_server
    }
}

fn resolve_interceptor_server(
    query_val: &Value,
    listener_port: u16,
    detected_public_ip: Option<&str>,
) -> String {
    let req_host = query_val.get("request_host").and_then(|v| v.as_str());
    let behind_cf = query_val
        .get("behind_cloudflare")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let raw =
        resolve_module_proxy_endpoint(req_host, listener_port, detected_public_ip, behind_cf).2;
    apply_server_protocol(query_val, raw)
}

fn parse_server_host_port(server: &str, fallback_port: u16) -> (String, u16) {
    let rest = server
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(server)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(server);
    let authority = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
    if authority.starts_with('[') {
        if let Some((h, after)) = authority.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(fallback_port);
            return (format!("{h}]"), port);
        }
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                if port > 0 {
                    return (h.to_string(), port);
                }
            }
        }
    }
    (authority.to_string(), fallback_port)
}

fn build_module_proxy_credentials(
    proxy: &UpstreamProxy,
    query: &ProxySelectionQuery,
) -> (String, &'static str) {
    if let Some(ref session) = query.session_id {
        let pool_part = proxy
            .pool_name
            .as_deref()
            .or(query.pool.as_deref())
            .unwrap_or("");
        let cc_part = proxy
            .country
            .as_deref()
            .or(query.country.as_deref())
            .unwrap_or("");
        return (format!("{pool_part}~{cc_part}~{session}"), "x");
    }
    (format!("id-{}", proxy.id), "x")
}

fn build_authenticated_proxy_url(server: &str, username: &str, password: &str) -> String {
    let encoded_user = username.replace(':', "%3A");
    if let Some((scheme, rest)) = server.split_once("://") {
        format!("{scheme}://{encoded_user}:{password}@{rest}")
    } else {
        format!("http://{encoded_user}:{password}@{server}")
    }
}

pub fn build_module_proxy_json(
    server: &str,
    listener_port: u16,
    account: &str,
    password: &str,
    password_required: bool,
) -> Value {
    let fallback_port = if listener_port > 0 {
        listener_port
    } else {
        3128
    };
    let (host, port) = parse_server_host_port(server, fallback_port);
    let is_socks5 = server.starts_with("socks5://") || server.starts_with("socks5h://");
    let protocol = if is_socks5 { "socks5" } else { "http" };
    let authed_url = build_authenticated_proxy_url(server, account, password);
    let local_url =
        build_authenticated_proxy_url(&format!("{protocol}://127.0.0.1:{port}"), account, password);
    let socks5_url =
        build_authenticated_proxy_url(&format!("socks5://{host}:{port}"), account, password);
    let ssh_tunnel = format!("ssh -N -L {port}:127.0.0.1:{port} ubuntu@{host}");
    json!({
        "enabled": listener_port > 0,
        "protocol": protocol,
        "server_address": host,
        "host": host,
        "port": port,
        "account": account,
        "username": account,
        "password": password,
        "password_required": password_required,
        "server": server,
        "http_proxy": authed_url,
        "https_proxy": authed_url,
        "socks5_proxy": socks5_url,
        "url": authed_url,
        "local_url": local_url,
        "ssh_tunnel": ssh_tunnel,
        "playwright_config": {
            "server": server,
            "username": account,
            "password": password
        }
    })
}

/// GET /module-proxy
/// Returns 4-field connection details (`server_address`, `port`, `account`, `password`) plus URLs
/// for configuring external HTTP/HTTPS tools & browsers against Proxy Guard's local listener.
pub fn handle_get_module_proxy(query_val: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let listener_port = service.get_proxy_listener_port();
    let behind_cf = query_val
        .get("behind_cloudflare")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let detected_ip = service.get_detected_public_ip();
    let server = resolve_interceptor_server(query_val, listener_port, detected_ip.as_deref());

    let pool = query_val
        .get("pool")
        .or_else(|| query_val.get("pool_name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let country = query_val
        .get("country")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let session = query_val
        .get("session_id")
        .or_else(|| query_val.get("session"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let preferred_id = query_val
        .get("preferred_id")
        .or_else(|| query_val.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let account = if pool.is_some() || country.is_some() || session.is_some() {
        format!(
            "{}~{}~{}",
            pool.unwrap_or(""),
            country.as_deref().unwrap_or(""),
            session.unwrap_or("")
        )
    } else if let Some(pid) = preferred_id {
        format!("id-{pid}")
    } else {
        "auto".to_string()
    };

    let password_required = service.get_proxy_auth_password().is_some();
    let module_pw = if password_required {
        "<PROXY_PASSWORD>"
    } else {
        "x"
    };
    let mut payload = json!({
        "status": "ok",
        "interceptor_server": server,
        "behind_cloudflare": behind_cf,
        "module_proxy": build_module_proxy_json(
            &server,
            listener_port,
            &account,
            module_pw,
            password_required,
        )
    });
    if behind_cf {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "cloudflare_note".to_string(),
                Value::String(
                    "Gateway hostname is behind Cloudflare CDN, which drops port 3128. Connect using the direct origin IP (with TCP 3128 open in firewall), SSH tunnel (ssh_tunnel), or 127.0.0.1 on the gateway host.".to_string(),
                ),
            );
        }
    }
    make_json_resp(200, payload)
}
