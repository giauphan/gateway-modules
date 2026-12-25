//! Upstream Proxy Pool & Chat MCP Tool Handlers.
//!
//! Clean Architecture: Interface Adapters (Submodule of `mcp`).

use super::{make_mcp_error, make_mcp_success};
use crate::domain::{
    extract_country_query_from_json, extract_exclude_countries_from_json,
    is_resi_allowed_for_provider, json_requests_auto_region, parse_proxy_input_with_mode,
    prefers_group_proxy, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxyUpdate,
};
use crate::handlers::proxy_bridge::ProxyBridgeResolution;
use crate::handlers::proxy_lease::{
    apply_server_protocol, build_module_proxy_credentials, build_module_proxy_json,
    parse_bool_flag, resolve_module_proxy_endpoint,
};
use crate::handlers::proxy_lease_clean::{
    format_prelease_rejected_error, select_clean_or_rotated_proxy, CleanLeaseError,
};
use crate::handlers::proxy_pool::{is_interceptor_reachable, parse_explicit_interceptor};
use crate::ports::ProxyPoolManagementPort;
use crate::proxy_server::probe::maybe_auto_probe_proxy_region;
use crate::service::ProxyGuardService;
use serde_json::{json, Value};

fn maybe_apply_round_robin_switch(switch_rr: bool, service: &ProxyGuardService) {
    if switch_rr {
        if let Err(err) = service.set_strategy(ProxyRotationStrategy::RoundRobin) {
            eprintln!("[proxy-guard] failed to switch strategy to round_robin: {err}");
        }
    }
}

pub(super) fn tool_add_upstream_proxy(arguments: &Value, service: &ProxyGuardService) -> Value {
    let switch_rr = arguments
        .get("round_robin")
        .or_else(|| arguments.get("switch_to_round_robin"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let default_group = prefers_group_proxy(arguments);
    let top_auto_region = json_requests_auto_region(arguments);
    let allow_duplicates = parse_bool_flag(arguments, &["allow_duplicates"]);

    if let Some(arr) = arguments.get("proxies").and_then(|v| v.as_array()) {
        let mut parsed_items = Vec::with_capacity(arr.len());
        let mut errors = Vec::new();

        for (idx, item) in arr.iter().enumerate() {
            let gp = if item.is_object()
                && (item.get("group_proxy").is_some()
                    || item.get("expand_mode").is_some()
                    || item.get("expand_list").is_some())
            {
                prefers_group_proxy(item)
            } else {
                default_group
            };
            let item_auto_region = top_auto_region || json_requests_auto_region(item);
            match parse_proxy_input_with_mode(item, gp) {
                Ok(mut items) => {
                    for p in &mut items {
                        maybe_auto_probe_proxy_region(p, item_auto_region);
                    }
                    parsed_items.extend(items);
                }
                Err(e) => errors.push(format!("Index {idx}: {e}")),
            }
        }
        let (added_ids, removed_duplicates) =
            match service.add_proxies_batch_validated(parsed_items, allow_duplicates) {
                Ok(res) => res,
                Err(e) => {
                    errors.push(e);
                    (Vec::new(), Vec::new())
                }
            };
        if !added_ids.is_empty() {
            maybe_apply_round_robin_switch(switch_rr, service);
        }

        return make_mcp_success(&json!({
            "status": "success",
            "added_count": added_ids.len(),
            "added_ids": added_ids,
            "removed_duplicate_count": removed_duplicates.len(),
            "removed_duplicates": removed_duplicates,
            "errors": errors
        }));
    }

    match parse_proxy_input_with_mode(arguments, default_group) {
        Ok(mut items) if items.len() > 1 => {
            for p in &mut items {
                maybe_auto_probe_proxy_region(p, top_auto_region);
            }
            match service.add_proxies_batch_validated(items, allow_duplicates) {
                Ok((added_ids, removed_duplicates)) => {
                    if !added_ids.is_empty() {
                        maybe_apply_round_robin_switch(switch_rr, service);
                    }
                    make_mcp_success(&json!({
                        "status": "success",
                        "message": format!("Expanded range and registered {} proxies", added_ids.len()),
                        "id": added_ids.first().cloned().unwrap_or_default(),
                        "added_count": added_ids.len(),
                        "added_ids": added_ids,
                        "removed_duplicate_count": removed_duplicates.len(),
                        "removed_duplicates": removed_duplicates,
                        "expanded_range": true,
                        "group_proxy": false
                    }))
                }
                Err(e) => make_mcp_error(&e),
            }
        }
        Ok(mut items) => match items.pop() {
            Some(mut p) => {
                maybe_auto_probe_proxy_region(&mut p, top_auto_region);
                let incoming_id = p.id.clone();
                let group_size = p.group_size();
                let resolved_region = p.region.clone();
                let is_region_only = p.is_region_only();
                match service.add_proxy_validated(p, allow_duplicates) {
                    Ok((id, removed_duplicates)) => {
                        maybe_apply_round_robin_switch(switch_rr, service);
                        let incoming_was_dup = removed_duplicates
                            .iter()
                            .any(|d| d.removed_id == incoming_id);
                        make_mcp_success(&json!({
                            "status": "success",
                            "message": if incoming_was_dup {
                                format!("Duplicate proxy detected and skipped; kept existing '{id}'")
                            } else if group_size > 1 {
                                format!("Group Proxy registered covering {group_size} hosts")
                            } else {
                                "Proxy registered in pool".to_string()
                            },
                            "id": id,
                            "duplicate_removed": !removed_duplicates.is_empty(),
                            "removed_duplicate_count": removed_duplicates.len(),
                            "removed_duplicates": removed_duplicates,
                            "region": resolved_region,
                            "region_only": is_region_only,
                            "group_proxy": group_size > 1,
                            "group_size": group_size
                        }))
                    }
                    Err(e) => make_mcp_error(&e),
                }
            }
            None => make_mcp_error("No valid proxy resolved from payload"),
        },
        Err(e) => make_mcp_error(&format!("Invalid proxy definition: {e}")),
    }
}

pub(super) fn tool_range_check_proxies(arguments: &Value, service: &ProxyGuardService) -> Value {
    match crate::handlers::execute_range_check(arguments, service) {
        Ok(payload) => make_mcp_success(&payload),
        Err((_code, msg)) => make_mcp_error(&msg),
    }
}

pub(super) fn tool_deduplicate_proxies(arguments: &Value, service: &ProxyGuardService) -> Value {
    match crate::handlers::execute_deduplicate_proxies(arguments, service) {
        Ok(payload) => make_mcp_success(&payload),
        Err((_code, msg)) => make_mcp_error(&msg),
    }
}

pub(super) fn tool_list_upstream_proxies(service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let list: Vec<_> = service
        .list_proxies()
        .into_iter()
        .map(|p| p.to_masked())
        .collect();
    make_mcp_success(&json!({
        "status": "success",
        "strategy": service.get_strategy(),
        "resi_allowed_providers": service.get_resi_allowed_providers(),
        "verify_clean_providers": service.get_verify_clean_providers(),
        "verify_clean_max_latency_ms": service.get_verify_clean_max_latency_ms(),
        "verify_clean_probe_urls": service.get_verify_clean_probe_urls(),
        "client_preferred_countries": service.get_client_preferred_countries(),
        "provider_preferred_countries": service.get_provider_preferred_countries(),
        "total_proxies": list.len(),
        "proxies": list
    }))
}

fn opt_str_field(arguments: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| arguments.get(*k))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn build_mcp_selection_query(
    arguments: &Value,
    strategy_override: Option<ProxyRotationStrategy>,
) -> ProxySelectionQuery {
    let exclude_ids = arguments
        .get("exclude_ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let exclude_countries = extract_exclude_countries_from_json(arguments);

    ProxySelectionQuery {
        session_id: opt_str_field(arguments, &["session_id"]),
        country: extract_country_query_from_json(arguments),
        region: opt_str_field(arguments, &["region"]),
        tag: opt_str_field(arguments, &["tag"]),
        pool: opt_str_field(arguments, &["pool", "pool_name"]),
        preferred_id: opt_str_field(arguments, &["preferred_id"]),
        strategy: strategy_override,
        dynamic_clean: parse_bool_flag(arguments, &["dynamic_clean", "clean_balance"]),
        round_robin: parse_bool_flag(arguments, &["round_robin", "round_robin_proxy"]),
        client_ip: opt_str_field(arguments, &["client_ip"])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        provider: opt_str_field(arguments, &["provider", "service", "target_provider"])
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty()),
        lease_affinity: false,
        exclude_ids,
        exclude_countries,
    }
}

fn format_empty_pool_mcp_error(query: &ProxySelectionQuery, service: &ProxyGuardService) -> Value {
    let mut msg = match (query.normalized_country(), query.normalized_region()) {
        (Some(c), _) => format!("No available upstream proxy for country '{c}' in pool"),
        (None, Some(r)) => format!("No available upstream proxy for region '{r}' in pool"),
        (None, None) => "No available upstream proxy in pool".to_string(),
    };
    let excl = query.normalized_excluded_countries();
    if !excl.is_empty() {
        msg.push_str(&format!(" (excluding countries: [{}])", excl.join(", ")));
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
    make_mcp_error(&msg)
}

pub(super) fn tool_get_next_proxy(arguments: &Value, service: &ProxyGuardService) -> Value {
    service.sync_from_storage_if_due();
    let strategy_override = arguments
        .get("strategy")
        .and_then(Value::as_str)
        .and_then(ProxyRotationStrategy::parse);
    let mut query = build_mcp_selection_query(arguments, strategy_override);
    let mask_credentials = parse_bool_flag(arguments, &["mask_credentials"]);
    let explicit_interceptor = parse_explicit_interceptor(arguments);

    let selection = match select_clean_or_rotated_proxy(arguments, &mut query, service) {
        Ok(sel) => sel,
        Err(CleanLeaseError::EmptyPool) => return format_empty_pool_mcp_error(&query, service),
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
            return make_mcp_error(&msg);
        }
    };

    let proxy = selection.proxy.with_concrete_lease_id();
    let pre_probe = selection.pre_probe;
    let output_proxy = if mask_credentials {
        proxy.to_masked()
    } else {
        proxy.clone()
    };
    let listener_port = service.get_proxy_listener_port();
    let detected_ip = service.get_detected_public_ip();
    let (_, _, raw_server) =
        resolve_module_proxy_endpoint(None, listener_port, detected_ip.as_deref(), false);
    let reachable =
        is_interceptor_reachable(listener_port, query.client_ip.as_deref(), &raw_server);
    let use_interceptor =
        explicit_interceptor.unwrap_or_else(|| proxy.is_residential_product() && reachable);
    let interceptor_server = if use_interceptor {
        apply_server_protocol(arguments, raw_server)
    } else {
        raw_server
    };

    let (module_username, _) = build_module_proxy_credentials(&proxy, &query);
    let auth_password = service.get_proxy_auth_password();
    let password_required = auth_password.is_some();
    let resolved_password = if mask_credentials && password_required {
        "***".to_string()
    } else {
        auth_password.unwrap_or_else(|| "x".to_string())
    };

    let bridge = ProxyBridgeResolution::resolve(
        &proxy,
        &output_proxy,
        arguments,
        explicit_interceptor,
        listener_port,
        query.client_ip.as_deref(),
        &interceptor_server,
        &module_username,
        &resolved_password,
        false,
    );
    let applied_strategy = if query.round_robin {
        ProxyRotationStrategy::RoundRobin.as_str()
    } else if query.dynamic_clean {
        ProxyRotationStrategy::DynamicClean.as_str()
    } else {
        strategy_override
            .unwrap_or_else(|| service.get_strategy())
            .as_str()
    };
    let module_proxy = build_module_proxy_json(
        &interceptor_server,
        listener_port,
        &module_username,
        &resolved_password,
        password_required,
    );
    let curl_arg = bridge.resolve_curl_arg(&module_proxy, &output_proxy.url);
    let verified_clean = selection.verified_clean;
    let exit_ip = selection.cached_exit_ip;
    let probe_latency_ms = pre_probe.as_ref().map(|p| p.latency_ms);

    make_mcp_success(&json!({
        "status": "success",
        "strategy_applied": applied_strategy,
        "verified_clean": verified_clean,
        "exit_ip": exit_ip,
        "probe_latency_ms": probe_latency_ms,
        "cached_probe_latency_ms": selection.cached_probe_latency_ms,
        "probe_url": selection.probe_target_url,
        "playwright_socks5_bridged": bridge.playwright_socks5_bridged,
        "playwright_tls_sni_bridged": bridge.playwright_tls_sni_bridged,
        "loopback_bridged": bridge.loopback_bridged,
        "proxy": output_proxy,
        "playwright_config": bridge.playwright_config,
        "interceptor_server": interceptor_server,
        "module_proxy": module_proxy,
        "curl_arg": curl_arg
    }))
}

pub(super) fn tool_remove_upstream_proxy(arguments: &Value, service: &ProxyGuardService) -> Value {
    if let Some(arr) = arguments.get("ids").and_then(|v| v.as_array()) {
        let ids: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if ids.is_empty() {
            return make_mcp_error("Missing non-empty string entries in 'ids'");
        }
        return match service.remove_proxies_batch(&ids) {
            Ok(removed) => make_mcp_success(&json!({
                "status": "success",
                "message": format!("Removed {} proxies from pool", removed.len()),
                "removed_count": removed.len(),
                "removed_ids": removed
            })),
            Err(e) => make_mcp_error(&e),
        };
    }

    let id = match arguments.get("id").and_then(|v| v.as_str()) {
        Some(i) => i,
        None => return make_mcp_error("Missing required parameter 'id' or 'ids'"),
    };
    match service.remove_proxy(id) {
        Ok(_) => make_mcp_success(&json!({
            "status": "success",
            "message": format!("Proxy '{id}' removed from pool")
        })),
        Err(e) => make_mcp_error(&e),
    }
}

pub(super) fn tool_update_upstream_proxy(arguments: &Value, service: &ProxyGuardService) -> Value {
    let patch = match UpstreamProxyUpdate::from_json(arguments) {
        Ok(p) => p,
        Err(e) => return make_mcp_error(&e),
    };
    let previous_id = patch.id.clone();
    match service.update_proxy(patch) {
        Ok(updated) => make_mcp_success(&json!({
            "status": "success",
            "message": format!("Proxy '{}' updated", updated.id),
            "previous_id": previous_id,
            "id": updated.id,
            "proxy": updated.to_masked()
        })),
        Err(e) => make_mcp_error(&e),
    }
}

pub(super) fn tool_batch_update_proxies(arguments: &Value, service: &ProxyGuardService) -> Value {
    let result = if let Some(arr) = arguments.get("updates").and_then(|v| v.as_array()) {
        let mut patches = Vec::with_capacity(arr.len());
        for item in arr {
            match UpstreamProxyUpdate::from_json(item) {
                Ok(p) => patches.push(p),
                Err(e) => return make_mcp_error(&e),
            }
        }
        service.apply_proxy_updates_batch(&patches)
    } else {
        let (ids, patch) = match UpstreamProxyUpdate::from_batch_json(arguments) {
            Ok(parsed) => parsed,
            Err(e) => return make_mcp_error(&e),
        };
        service.update_proxies_batch(&ids, &patch)
    };
    match result {
        Ok(updated) => {
            let updated_ids: Vec<String> = updated.iter().map(|p| p.id.clone()).collect();
            let masked: Vec<_> = updated.iter().map(|p| p.to_masked()).collect();
            make_mcp_success(&json!({
                "status": "success",
                "message": format!("Updated {} proxy record(s)", updated.len()),
                "updated_count": updated.len(),
                "updated_ids": updated_ids,
                "proxies": masked
            }))
        }
        Err(e) => make_mcp_error(&e),
    }
}

pub(super) fn tool_set_rotation_strategy(arguments: &Value, service: &ProxyGuardService) -> Value {
    let strat_str = match arguments.get("strategy").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return make_mcp_error("Missing parameter 'strategy'"),
    };

    let strat = match ProxyRotationStrategy::parse(strat_str) {
        Some(s) => s,
        None => {
            return make_mcp_error(
                "Invalid strategy. Options: round_robin, random, sticky_session (10m auto-rotate), sticky_10m, lowest_failures",
            )
        }
    };

    match service.set_strategy(strat) {
        Ok(_) => make_mcp_success(&json!({
            "status": "success",
            "message": format!("Strategy set to {:?}", strat)
        })),
        Err(e) => make_mcp_error(&e),
    }
}

pub(super) fn tool_test_proxy(arguments: &Value, service: &ProxyGuardService) -> Value {
    match crate::handlers::execute_proxy_test_report(arguments, service) {
        Ok(report) => make_mcp_success(&report.to_json_payload("success")),
        Err((_code, msg)) => make_mcp_error(&msg),
    }
}

pub(super) fn tool_chat(arguments: &Value, service: &ProxyGuardService) -> Value {
    let resp = crate::handlers::chat::handle_chat_completions(arguments, service);
    let body_json = resp
        .get("body")
        .and_then(|b| b.as_str())
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or_else(|| resp["body"].clone());
    if let Some(content) = body_json
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|ch| ch.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
    {
        make_mcp_success(&json!({ "reply": content }))
    } else {
        make_mcp_success(&body_json)
    }
}
