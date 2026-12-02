//! Upstream Multi-Proxy Pool HTTP / JSON-RPC Handlers.
//!
//! Clean Architecture: Interface Adapters.
//! Provides endpoints to register, list, query, and balance multiple upstream proxies.

use crate::domain::{
    ProxyReportMetrics, ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry,
    StickySessionConfig, UpstreamProxy,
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
/// Supports adding a single proxy or a batch of multiple proxies at once.
pub fn handle_add_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    // Check if batch array provided: { "proxies": [ "...", { "url": "..." } ] }
    if let Some(arr) = body.get("proxies").and_then(|v| v.as_array()) {
        let mut parsed_proxies = Vec::with_capacity(arr.len());
        let mut errors = Vec::new();

        for (idx, item) in arr.iter().enumerate() {
            let proxy_res = match item {
                Value::String(s) => UpstreamProxy::parse(s, None, None, None),
                Value::Object(obj) => {
                    let url = obj.get("url").and_then(|v| v.as_str()).unwrap_or("");
                    let name = obj.get("name").and_then(|v| v.as_str());
                    let country = obj.get("country").and_then(|v| v.as_str());
                    let tags = obj.get("tags").and_then(|v| v.as_array()).map(|t| {
                        t.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    });
                    let pool_name = obj
                        .get("pool_name")
                        .or_else(|| obj.get("pool"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let explicit_auth = UpstreamProxy::extract_auth_from_json(item);
                    match StickySessionConfig::parse_optional_from_json(item) {
                        Ok(sticky) => UpstreamProxy::parse(url, name, country, tags).map(|p| {
                            p.with_auth(explicit_auth)
                                .with_pool_and_sticky(pool_name, sticky)
                        }),
                        Err(e) => Err(e),
                    }
                }
                _ => Err(format!("Item at index {idx} has invalid format")),
            };

            match proxy_res.and_then(|p| {
                p.validate_for_persistence()?;
                Ok(p)
            }) {
                Ok(proxy) => parsed_proxies.push((idx, proxy)),
                Err(e) => errors.push(format!("Index {idx}: {e}")),
            }
        }

        let batch_indices: Vec<usize> = parsed_proxies.iter().map(|(idx, _)| *idx).collect();
        let batch_items: Vec<UpstreamProxy> =
            parsed_proxies.into_iter().map(|(_, p)| p).collect();
        let added_ids = match service.add_proxies_batch(batch_items) {
            Ok(ids) => ids,
            Err(e) => {
                for idx in batch_indices {
                    errors.push(format!("Index {idx}: {e}"));
                }
                Vec::new()
            }
        };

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

    // Single proxy addition
    let url = match body.get("url").and_then(|v| v.as_str()) {
        Some(u) => u,
        None => return make_error_resp(400, "Missing required 'url' field"),
    };
    let name = body.get("name").and_then(|v| v.as_str());
    let country = body.get("country").and_then(|v| v.as_str());
    let tags = body.get("tags").and_then(|v| v.as_array()).map(|t| {
        t.iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect()
    });
    let pool_name = body
        .get("pool_name")
        .or_else(|| body.get("pool"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let sticky = match StickySessionConfig::parse_optional_from_json(body) {
        Ok(cfg) => cfg,
        Err(e) => return make_error_resp(400, &e),
    };

    let explicit_auth = UpstreamProxy::extract_auth_from_json(body);
    match UpstreamProxy::parse(url, name, country, tags)
        .map(|p| p.with_auth(explicit_auth).with_pool_and_sticky(pool_name, sticky))
        .and_then(|p| {
            p.validate_for_persistence()?;
            Ok(p)
        })
    {
        Ok(proxy) => match service.add_proxy(proxy) {
            Ok(id) => make_json_resp(
                200,
                json!({
                    "status": "ok",
                    "message": "Proxy registered successfully",
                    "id": id
                }),
            ),
            Err(e) => make_error_resp(500, &e),
        },
        Err(e) => make_error_resp(400, &format!("Invalid proxy definition: {e}")),
    }
}

/// POST /proxies/remove
pub fn handle_remove_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    let id = match body.get("id").and_then(|v| v.as_str()) {
        Some(i) => i,
        None => return make_error_resp(400, "Missing required 'id' field"),
    };

    match service.remove_proxy(id) {
        Ok(_) => make_json_resp(
            200,
            json!({
                "status": "ok",
                "message": format!("Proxy '{id}' removed successfully")
            }),
        ),
        Err(e) => make_error_resp(404, &e),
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

            if use_interceptor {
                playwright_cfg.server = "http://132.226.92.23:3128".to_string();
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
                    "interceptor_server": "http://132.226.92.23:3128",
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

    let strat = match strat_str.to_ascii_lowercase().as_str() {
        "round_robin" => ProxyRotationStrategy::RoundRobin,
        "random" => ProxyRotationStrategy::Random,
        "sticky_session" | "sticky" => ProxyRotationStrategy::StickySession,
        "lowest_failures" | "health" => ProxyRotationStrategy::LowestFailures,
        _ => return make_error_resp(400, "Unknown rotation strategy"),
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
