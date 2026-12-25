//! Upstream Multi-Proxy Pool HTTP / JSON-RPC Handlers.
//!
//! Clean Architecture: Interface Adapters.

use super::proxy_bridge::ProxyBridgeResolution;
use super::proxy_lease::{
    build_module_proxy_credentials, build_module_proxy_json, parse_bool_flag,
    resolve_interceptor_server,
};
use super::proxy_lease_clean::{
    format_prelease_rejected_error, select_clean_or_rotated_proxy, CleanLeaseError,
};
use crate::domain::{
    extract_country_query_from_json, extract_exclude_countries_from_json, is_public_routable_ip,
    is_resi_allowed_for_provider, is_static_or_unmetered_pool, json_requests_auto_region,
    parse_proxy_input_with_mode, prefers_group_proxy, resolve_explicit_or_inferred_provider,
    ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::proxy_server::probe::maybe_auto_probe_proxy_region;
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
    let resi_allowed_providers = service.get_resi_allowed_providers();
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "strategy": strategy,
            "resi_allowed_providers": resi_allowed_providers,
            "verify_clean_providers": service.get_verify_clean_providers(),
            "verify_clean_max_latency_ms": service.get_verify_clean_max_latency_ms(),
            "verify_clean_probe_urls": service.get_verify_clean_probe_urls(),
            "client_preferred_countries": service.get_client_preferred_countries(),
            "provider_preferred_countries": service.get_provider_preferred_countries(),
            "total_proxies": list.len(),
            "proxies": list
        }),
    )
}

/// POST /proxies/add
pub fn handle_add_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    let switch_to_round_robin = body
        .get("round_robin")
        .or_else(|| body.get("switch_to_round_robin"))
        .or_else(|| body.get("auto_round_robin"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let default_group_mode = prefers_group_proxy(body);
    let top_auto_region = json_requests_auto_region(body);
    let allow_duplicates = parse_bool_flag(body, &["allow_duplicates"]);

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
            let item_auto_region = top_auto_region || json_requests_auto_region(item);
            match parse_proxy_input_with_mode(item, item_group_mode) {
                Ok(items) => {
                    for mut proxy in items {
                        maybe_auto_probe_proxy_region(&mut proxy, item_auto_region);
                        parsed_proxies.push((idx, proxy));
                    }
                }
                Err(e) => errors.push(format!("Index {idx}: {e}")),
            }
        }

        let batch_indices: Vec<usize> = parsed_proxies.iter().map(|(idx, _)| *idx).collect();
        let batch_items: Vec<_> = parsed_proxies.into_iter().map(|(_, p)| p).collect();
        let (added_ids, removed_duplicates) =
            match service.add_proxies_batch_validated(batch_items, allow_duplicates) {
                Ok(res) => res,
                Err(e) => {
                    for idx in batch_indices {
                        errors.push(format!("Index {idx}: {e}"));
                    }
                    (Vec::new(), Vec::new())
                }
            };

        if switch_to_round_robin && !added_ids.is_empty() {
            if let Err(err) = service.set_strategy(ProxyRotationStrategy::RoundRobin) {
                eprintln!("[proxy-guard] failed to switch strategy to round_robin: {err}");
            }
        }

        return make_json_resp(
            200,
            json!({
                "status": "ok",
                "added_count": added_ids.len(),
                "added_ids": added_ids,
                "removed_duplicate_count": removed_duplicates.len(),
                "removed_duplicates": removed_duplicates,
                "errors": errors
            }),
        );
    }

    match parse_proxy_input_with_mode(body, default_group_mode) {
        Ok(mut items) if items.len() > 1 => {
            for p in &mut items {
                maybe_auto_probe_proxy_region(p, top_auto_region);
            }
            match service.add_proxies_batch_validated(items, allow_duplicates) {
                Ok((added_ids, removed_duplicates)) => {
                    if switch_to_round_robin && !added_ids.is_empty() {
                        if let Err(err) = service.set_strategy(ProxyRotationStrategy::RoundRobin) {
                            eprintln!(
                                "[proxy-guard] failed to switch strategy to round_robin: {err}"
                            );
                        }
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
                            "removed_duplicate_count": removed_duplicates.len(),
                            "removed_duplicates": removed_duplicates,
                            "expanded_range": true,
                            "group_proxy": false,
                            "strategy": service.get_strategy()
                        }),
                    )
                }
                Err(e) => make_error_resp(500, &e),
            }
        }
        Ok(mut items) => match items.pop() {
            Some(mut proxy) => {
                maybe_auto_probe_proxy_region(&mut proxy, top_auto_region);
                let incoming_id = proxy.id.clone();
                let group_size = proxy.group_size();
                let resolved_region = proxy.region.clone();
                let is_region_only = proxy.is_region_only();
                match service.add_proxy_validated(proxy, allow_duplicates) {
                    Ok((id, removed_duplicates)) => {
                        if switch_to_round_robin {
                            if let Err(err) =
                                service.set_strategy(ProxyRotationStrategy::RoundRobin)
                            {
                                eprintln!(
                                    "[proxy-guard] failed to switch strategy to round_robin: {err}"
                                );
                            }
                        }
                        let incoming_was_dup = removed_duplicates
                            .iter()
                            .any(|d| d.removed_id == incoming_id);
                        let message = if incoming_was_dup {
                            format!("Duplicate proxy detected and skipped; kept existing '{id}'")
                        } else if !removed_duplicates.is_empty() {
                            format!(
                                "Proxy registered and auto-removed {} duplicate(s)",
                                removed_duplicates.len()
                            )
                        } else if group_size > 1 {
                            format!("Group Proxy registered covering {group_size} hosts")
                        } else {
                            "Proxy registered successfully".to_string()
                        };
                        make_json_resp(
                            200,
                            json!({
                                "status": "ok",
                                "message": message,
                                "id": id,
                                "duplicate_removed": !removed_duplicates.is_empty(),
                                "removed_duplicate_count": removed_duplicates.len(),
                                "removed_duplicates": removed_duplicates,
                                "region": resolved_region,
                                "region_only": is_region_only,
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

/// GET / POST /proxies/next
pub fn handle_get_next_proxy(query_val: &Value, service: &ProxyGuardService) -> Value {
    service.sync_from_storage_if_due();
    let strategy_override = query_val
        .get("strategy")
        .and_then(|v| v.as_str())
        .and_then(ProxyRotationStrategy::parse);

    let exclude_ids = parse_exclude_ids(query_val);
    let exclude_countries = extract_exclude_countries_from_json(query_val);

    let round_robin = parse_bool_flag(query_val, &["round_robin", "round_robin_proxy"]);
    let parsed_tier = query_val
        .get("clean_tier")
        .or_else(|| query_val.get("tier"))
        .and_then(|v| v.as_str())
        .and_then(crate::domain::CleanProxyTier::parse)
        .unwrap_or_else(|| {
            if parse_bool_flag(query_val, &["require_clean", "clean_strict"])
                || query_val
                    .get("require_clean")
                    .or_else(|| query_val.get("clean_strict"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("strict"))
            {
                crate::domain::CleanProxyTier::CleanStrict
            } else {
                crate::domain::CleanProxyTier::Standard
            }
        });

    let dynamic_clean = parsed_tier != crate::domain::CleanProxyTier::Standard
        || parse_bool_flag(query_val, &["dynamic_clean", "clean_balance", "clean"]);
    let effective_clean_tier = if parsed_tier != crate::domain::CleanProxyTier::Standard {
        parsed_tier
    } else if dynamic_clean {
        crate::domain::CleanProxyTier::CleanPrefer
    } else {
        crate::domain::CleanProxyTier::Standard
    };

    let (resolved_provider, provider_inferred) = extract_or_infer_provider_from_json(query_val);

    let mut query = ProxySelectionQuery {
        session_id: query_val
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        country: extract_country_query_from_json(query_val),
        region: query_val
            .get("region")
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
        dynamic_clean,
        round_robin,
        client_ip: query_val
            .get("client_ip")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        provider: resolved_provider,
        lease_affinity: false,
        exclude_ids,
        exclude_countries,
    };
    query.set_clean_tier(effective_clean_tier);

    let explicit_interceptor = parse_explicit_interceptor(query_val);
    let mask_credentials = parse_bool_flag(query_val, &["mask_credentials"]);

    match select_clean_or_rotated_proxy(query_val, &mut query, service) {
        Ok(selection) => {
            let proxy = selection.proxy.with_concrete_lease_id();
            let pre_probe = selection.pre_probe;
            let output_proxy = if mask_credentials {
                proxy.to_masked()
            } else {
                proxy.clone()
            };
            let applied_strategy = if query.round_robin {
                ProxyRotationStrategy::RoundRobin.as_str()
            } else if query.dynamic_clean {
                ProxyRotationStrategy::DynamicClean.as_str()
            } else {
                strategy_override
                    .unwrap_or_else(|| service.get_strategy())
                    .as_str()
            };
            let now_ts = current_utc_time_str();
            let classification = service.describe_lease_classification(
                &output_proxy,
                &query,
                applied_strategy,
                now_ts.clone(),
            );
            let selection_tier = classification
                .get("selection_tier")
                .and_then(Value::as_str)
                .unwrap_or("clean_static");
            let clean_static_available = classification
                .get("clean_static_available")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let resi_avoided = classification
                .get("resi_avoided")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let clean_score = classification
                .get("clean_score")
                .and_then(Value::as_u64)
                .map(|n| u8::try_from(n).unwrap_or(85))
                .unwrap_or_else(|| {
                    service.compute_proxy_clean_score(&output_proxy, query.provider.as_deref())
                });

            let listener_port = service.get_proxy_listener_port();
            let detected_ip = service.get_detected_public_ip();
            let interceptor_server =
                resolve_interceptor_server(query_val, listener_port, detected_ip.as_deref());
            let (module_username, _) = build_module_proxy_credentials(&proxy, &query);
            let auth_password = service.get_proxy_auth_password();
            let password_required = auth_password.is_some();
            let module_password = if mask_credentials && password_required {
                "***"
            } else if let Some(ref pw) = auth_password {
                pw.as_str()
            } else {
                "x"
            };

            let bridge = ProxyBridgeResolution::resolve(
                &proxy,
                &output_proxy,
                query_val,
                explicit_interceptor,
                listener_port,
                query.client_ip.as_deref(),
                &interceptor_server,
                &module_username,
                module_password,
                true,
            );

            let pool_label = proxy
                .pool_name
                .as_deref()
                .or(query.pool.as_deref())
                .unwrap_or("default");
            let skip_static_lease_log =
                proxy.is_static_or_unmetered_product() || is_static_or_unmetered_pool(pool_label);
            if !skip_static_lease_log {
                let req_cc = query.normalized_country();
                let cc_label = proxy
                    .country
                    .as_deref()
                    .or(req_cc.as_deref())
                    .unwrap_or("-");
                let reg_suffix = proxy
                    .effective_region()
                    .map(str::to_string)
                    .or_else(|| query.normalized_region())
                    .map(|r| format!(" region={r}"))
                    .unwrap_or_default();
                let prov_suffix = query
                    .provider
                    .as_deref()
                    .map(|p| format!(" provider={p}"))
                    .unwrap_or_default();
                let client_ip = query_val
                    .get("client_ip")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                service.log_request(RequestLogEntry {
                    id: format!("lease_{}", proxy.host),
                    timestamp: now_ts,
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
                    reason: format!(
                        "pool={pool_label} country={cc_label}{reg_suffix} mode={}{prov_suffix} tier={selection_tier} score={clean_score}",
                        bridge.mode_label
                    ),
                    bytes_saved: 0,
                    client_ip,
                    upstream_proxy: Some(proxy.id.clone()),
                });
            }

            let inline_session = crate::domain::extract_inline_session_token_from_id(&proxy.id);
            let cached_exit_ip = selection.cached_exit_ip.or_else(|| {
                if let Some(sid) = query.session_id.as_deref() {
                    service.get_cached_proxy_exit_ip(&proxy.id, Some(sid))
                } else {
                    inline_session
                        .and_then(|tok| service.get_cached_proxy_exit_ip(&proxy.id, Some(tok)))
                        .or_else(|| {
                            (!proxy.is_residential_product())
                                .then(|| service.get_cached_proxy_exit_ip(&proxy.id, None))
                                .flatten()
                        })
                }
            });
            let verified_clean = selection.verified_clean;
            let probe_latency_ms = pre_probe.as_ref().map(|p| p.latency_ms);
            let puppeteer_server = bridge.playwright_config.server.clone();
            make_json_resp(
                200,
                json!({
                    "status": "ok",
                    "strategy_applied": applied_strategy,
                    "provider_applied": query.provider,
                    "provider_inferred": provider_inferred,
                    "selection_tier": selection_tier,
                    "clean_static_available": clean_static_available,
                    "resi_avoided": resi_avoided,
                    "clean_score": clean_score,
                    "clean_tier": effective_clean_tier.as_str(),
                    "verified_clean": verified_clean,
                    "probe_latency_ms": probe_latency_ms,
                    "cached_probe_latency_ms": selection.cached_probe_latency_ms,
                    "probe_url": selection.probe_target_url,
                    "exit_ip": cached_exit_ip,
                    "geoip_hint": cached_exit_ip,
                    "playwright_socks5_bridged": bridge.playwright_socks5_bridged,
                    "playwright_tls_sni_bridged": bridge.playwright_tls_sni_bridged,
                    "loopback_bridged": bridge.loopback_bridged,
                    "proxy": output_proxy,
                    "playwright_config": bridge.playwright_config,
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
                        "--no-default-browser-check",
                        "--disable-sync",
                        "--autoplay-policy=document-user-activation-required"
                    ],
                    "puppeteer_args": [
                        format!("--proxy-server={puppeteer_server}")
                    ]
                }),
            )
        }
        Err(CleanLeaseError::PreleaseCleanRejected {
            attempts,
            max_latency_ms,
            probe_url,
            last_latency_ms,
            last_error,
        }) => {
            let msg = format_prelease_rejected_error(
                attempts,
                max_latency_ms,
                &probe_url,
                last_latency_ms,
                last_error.as_deref(),
            );
            let pool_label = query.pool.as_deref().unwrap_or("default");
            let geo_label = query
                .normalized_country()
                .or_else(|| query.normalized_region().map(|r| format!("region-{r}")))
                .unwrap_or_else(|| "*".to_string());
            service.log_request(RequestLogEntry {
                id: format!("lease_rej_{pool_label}_{geo_label}"),
                timestamp: current_utc_time_str(),
                method: "LEASE".to_string(),
                url: probe_url,
                host: format!("pool:{pool_label} ({geo_label})"),
                action: "Lease Rejected (503)".to_string(),
                category: "ProxyPool".to_string(),
                reason: msg.clone(),
                bytes_saved: 0,
                client_ip: query.client_ip.clone(),
                upstream_proxy: None,
            });
            make_error_resp(503, &msg)
        }
        Err(CleanLeaseError::EmptyPool) => {
            let norm_cc = query.normalized_country();
            let norm_reg = query.normalized_region();
            let excl_ccs = query.normalized_excluded_countries();
            let mut msg = match (&query.pool, norm_cc.as_deref(), norm_reg.as_deref()) {
                (Some(p), Some(c), _) => {
                    format!("No healthy upstream proxy available for pool '{p}' country '{c}'")
                }
                (None, Some(c), _) => {
                    format!("No healthy upstream proxy available for country '{c}' in pool")
                }
                (Some(p), None, Some(r)) => {
                    format!("No healthy upstream proxy available for pool '{p}' region '{r}'")
                }
                (None, None, Some(r)) => {
                    format!("No healthy upstream proxy available for region '{r}' in pool")
                }
                (Some(p), None, None) => {
                    format!("No healthy upstream proxy available in pool '{p}'")
                }
                (None, None, None) => "No healthy upstream proxy available in pool".to_string(),
            };
            if !excl_ccs.is_empty() {
                msg.push_str(&format!(
                    " (excluding countries: [{}])",
                    excl_ccs.join(", ")
                ));
            }
            let resi_allowed = service.get_resi_allowed_providers();
            if !resi_allowed.is_empty()
                && !is_resi_allowed_for_provider(query.provider.as_deref(), &resi_allowed)
            {
                msg.push_str(&format!(
                    " (RESI proxies restricted to fixed providers: [{}])",
                    resi_allowed.join(", ")
                ));
            }
            let pool_label = query.pool.as_deref().unwrap_or("default");
            let geo_label = norm_cc
                .or_else(|| norm_reg.map(|r| format!("region-{r}")))
                .unwrap_or_else(|| "*".to_string());
            service.log_request(RequestLogEntry {
                id: format!("lease_err_{pool_label}_{geo_label}"),
                timestamp: current_utc_time_str(),
                method: "LEASE".to_string(),
                url: format!("pool://{pool_label}?geo={geo_label}"),
                host: format!("pool:{pool_label} ({geo_label})"),
                action: "Lease Failed (404)".to_string(),
                category: "ProxyPool".to_string(),
                reason: msg.clone(),
                bytes_saved: 0,
                client_ip: query.client_ip.clone(),
                upstream_proxy: None,
            });
            if effective_clean_tier == crate::domain::CleanProxyTier::CleanStrict {
                make_error_resp(
                    503,
                    &format!("No clean upstream proxy available meeting strict CleanScore >= 85 SLA: {msg}"),
                )
            } else {
                make_error_resp(404, &msg)
            }
        }
    }
}

pub(crate) fn parse_explicit_interceptor(val: &Value) -> Option<bool> {
    if let Some(mode) = val.get("mode").and_then(|v| v.as_str()).map(str::trim) {
        if mode.eq_ignore_ascii_case("intercept")
            || mode.eq_ignore_ascii_case("guard")
            || mode.eq_ignore_ascii_case("optimized")
        {
            return Some(true);
        }
        if mode.eq_ignore_ascii_case("direct")
            || mode.eq_ignore_ascii_case("direct-proxy")
            || mode.eq_ignore_ascii_case("raw")
        {
            return Some(false);
        }
    }
    if let Some(flag) = val.get("interceptor") {
        if let Some(b) = flag.as_bool() {
            return Some(b);
        }
        if let Some(s) = flag.as_str() {
            match s.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => return Some(true),
                "0" | "false" | "no" | "off" => return Some(false),
                _ => {}
            }
        }
    }
    None
}

pub(crate) fn is_remote_client_ip(client_ip: Option<&str>) -> bool {
    client_ip.is_some_and(|ip| {
        let trimmed = ip.trim().trim_matches(['[', ']']);
        !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("localhost")
            && !trimmed
                .parse::<std::net::IpAddr>()
                .is_ok_and(|parsed| parsed.is_loopback())
    })
}

pub(crate) fn is_interceptor_reachable(
    listener_port: u16,
    client_ip: Option<&str>,
    interceptor_server: &str,
) -> bool {
    if listener_port == 0 {
        return false;
    }
    let client_is_remote = is_remote_client_ip(client_ip);
    let bridge_is_loopback = interceptor_server.contains("://127.0.0.1")
        || interceptor_server.contains("://localhost")
        || interceptor_server.contains("://[::1]");
    !(client_is_remote && bridge_is_loopback)
}

pub(crate) fn extract_or_infer_provider_from_json(val: &Value) -> (Option<String>, bool) {
    let explicit_provider = val
        .get("provider")
        .or_else(|| val.get("service"))
        .or_else(|| val.get("target_provider"))
        .and_then(|v| v.as_str());
    let target_hint = val
        .get("target_url")
        .or_else(|| val.get("url"))
        .or_else(|| val.get("target"))
        .or_else(|| val.get("domain"))
        .or_else(|| val.get("host"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    resolve_explicit_or_inferred_provider(explicit_provider, target_hint)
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

/// POST /proxies/feedback — Records application-layer anti-bot / clean-proxy feedback signals.
pub fn handle_proxy_feedback(body: &Value, service: &ProxyGuardService) -> Value {
    let proxy_id = body
        .get("proxy_id")
        .or_else(|| body.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if proxy_id.is_empty() {
        return make_error_resp(400, "Missing required 'proxy_id' field");
    }
    let raw_signal = body
        .get("signal")
        .or_else(|| body.get("outcome"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let Some(signal) = crate::domain::ProxyFeedbackSignal::parse(raw_signal) else {
        return make_error_resp(
            400,
            "Invalid 'signal' (expected: clean_ok, http_429, http_403, captcha, cloudflare_challenge, checkpoint, exit_ip_rotated)",
        );
    };
    let (resolved_provider, provider_inferred) = extract_or_infer_provider_from_json(body);
    let provider = resolved_provider.as_deref();
    let client_ip = body
        .get("client_ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let session_id = body
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_exit_ip = body
        .get("exit_ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let updated_score =
        service.record_proxy_feedback_signal(proxy_id, provider, signal, client_ip, session_id);
    if signal == crate::domain::ProxyFeedbackSignal::CleanOk {
        if let Some(ip) = explicit_exit_ip {
            let tok = session_id
                .or_else(|| crate::domain::extract_inline_session_token_from_id(proxy_id));
            service.cache_proxy_exit_ip(proxy_id, tok, ip, None);
        }
    } else {
        if let Some(ip) = explicit_exit_ip.filter(|ip| is_public_routable_ip(ip)) {
            service.quarantine_resi_exit_ip(ip, 1_800);
        }
        service.invalidate_proxy_exit_ip(proxy_id, session_id);
        if let Some(inline_tok) = crate::domain::extract_inline_session_token_from_id(proxy_id) {
            service.invalidate_proxy_exit_ip(proxy_id, Some(inline_tok));
        }
    }
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "proxy_id": proxy_id,
            "provider": provider.unwrap_or("global"),
            "provider_inferred": provider_inferred,
            "signal": signal,
            "clean_score": updated_score,
            "clean_strict_eligible": updated_score >= 85
        }),
    )
}
