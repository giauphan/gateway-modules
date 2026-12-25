//! Configuration Route Handlers for Gateway Settings UI and API.
//!
//! Clean Architecture: Interface Adapters Layer.

use crate::domain::{
    merge_preferred_countries_json, normalize_resi_allowed_providers, parse_country_input,
    parse_provider_entry, parse_proxy_input_with_mode, parse_proxy_line_with_mode,
    prefers_group_proxy, DefaultRoute, ProxyRotationStrategy, RuleCategory, UpstreamProxy,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort, RuleManagementPort};
use crate::proxy_pool::normalize_verify_clean_probe_urls;
use crate::rpc::{extract_request_body, make_error_resp, make_json_resp, make_text_resp};
use crate::service::ProxyGuardService;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn handle_config_route(req: &Value, method: &str, service: &ProxyGuardService) -> Value {
    match method {
        "GET" => {
            service.reload_live_state();
            if wants_html(req) {
                let html = crate::ui::render_dashboard_html_with_context(
                    service,
                    crate::handlers::extract_request_host_header(req),
                    crate::handlers::is_behind_cloudflare(req),
                );
                make_text_resp(200, "text/html; charset=utf-8", &html)
            } else {
                make_json_resp(200, get_config_json(service))
            }
        }
        "POST" => match extract_request_body(req) {
            Ok(body) => update_config(&body, service),
            Err(e) => make_error_resp(400, &e),
        },
        _ => make_error_resp(405, "Method Not Allowed on /config"),
    }
}

pub fn get_config_json(service: &ProxyGuardService) -> Value {
    let proxies = service.list_proxies();
    let upstream_proxy_pool = proxies
        .iter()
        .map(|p| p.pool_line())
        .collect::<Vec<_>>()
        .join("\n");
    let upstream_proxy_url = if proxies.len() == 1 {
        proxies.first().map(|p| p.url.as_str()).unwrap_or("")
    } else {
        ""
    };
    let default_country = proxies
        .iter()
        .find_map(|p| p.country.as_deref())
        .unwrap_or("VN");
    let append_cc_to_username = proxies.iter().any(|p| {
        p.auth
            .as_ref()
            .map(|a| a.username.to_ascii_lowercase().contains("-cc-"))
            .unwrap_or(false)
    });
    let strategy = service.get_strategy().as_str();

    let rules = service.get_rules();
    let has_enabled = |cat: RuleCategory| rules.iter().any(|r| r.category == cat && r.enabled);

    json!({
        "status": "ok",
        "upstream_proxy_pool": upstream_proxy_pool,
        "default_country": default_country,
        "append_cc_to_username": append_cc_to_username,
        "rotation_strategy": strategy,
        "upstream_proxy_url": upstream_proxy_url,
        "proxy_listener_port": service.get_proxy_listener_port(),
        "proxy_password_configured": service.get_proxy_auth_password().is_some(),
        "client_ip_allowlist": service.get_client_ip_allowlist(),
        "resi_allowed_providers": service.get_resi_allowed_providers(),
        "verify_clean_providers": service.get_verify_clean_providers(),
        "verify_clean_max_latency_ms": service.get_verify_clean_max_latency_ms(),
        "verify_clean_probe_urls": service.get_verify_clean_probe_urls(),
        "client_preferred_countries": service.get_client_preferred_countries(),
        "provider_preferred_countries": service.get_provider_preferred_countries(),
        "max_concurrent_per_proxy": service.get_max_concurrent_per_proxy(),
        "block_analytics": has_enabled(RuleCategory::Analytics),
        "block_ads": has_enabled(RuleCategory::Advertising),
        "block_telemetry": has_enabled(RuleCategory::Telemetry),
        "block_media": has_enabled(RuleCategory::HeavyMedia),
        "block_fonts": has_enabled(RuleCategory::Font),
        "default_route": service.get_default_route(),
        "cache": service.http_cache().config(),
        "cost_per_gb_usd": service.get_metrics().cost_per_gb_usd
    })
}

fn apply_default_country(
    mut proxy: UpstreamProxy,
    default_cc: Option<&str>,
    force_cc_username: bool,
) -> UpstreamProxy {
    if force_cc_username && proxy.supports_cc_username_suffix() {
        if let Some(cc) = default_cc.or(proxy.country.as_deref()) {
            return proxy.with_cc_username(cc);
        }
    } else if proxy.country.is_none() {
        proxy.country = default_cc.map(str::to_string);
    }
    proxy
}

/// Shared applicator for `resi_allowed_providers`, `verify_clean_providers`,
/// `verify_clean_max_latency_ms`, `verify_clean_probe_urls`, `client_preferred_countries`,
/// and `provider_preferred_countries` across `/config`, `/rules`, and MCP `configure_rules`.
pub(crate) fn apply_provider_and_country_preferences(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<(), (u16, String)> {
    if let Some(resi_val) = body.get("resi_allowed_providers") {
        let parsed = parse_resi_allowed_providers_value(resi_val).map_err(|e| (400, e))?;
        service
            .set_resi_allowed_providers(parsed)
            .map_err(|e| (500, e))?;
    }
    if let Some(vcp_val) = body.get("verify_clean_providers") {
        let parsed = parse_verify_clean_providers_value(vcp_val).map_err(|e| (400, e))?;
        service
            .set_verify_clean_providers(parsed)
            .map_err(|e| (500, e))?;
    }
    if let Some(ms_val) = body.get("verify_clean_max_latency_ms") {
        let parsed_ms = ms_val
            .as_u64()
            .or_else(|| ms_val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            .filter(|&ms| (300..=15_000).contains(&ms))
            .ok_or_else(|| {
                (
                    400,
                    "Invalid verify_clean_max_latency_ms: expected integer between 300 and 15000"
                        .to_string(),
                )
            })?;
        service
            .set_verify_clean_max_latency_ms(parsed_ms)
            .map_err(|e| (500, e))?;
    }
    if let Some(vp_val) = body.get("verify_clean_probe_urls") {
        let current = service.get_verify_clean_probe_urls();
        let next = merge_verify_clean_probe_urls_json(vp_val, &current).map_err(|e| (400, e))?;
        service
            .set_verify_clean_probe_urls(next)
            .map_err(|e| (500, e))?;
    }
    if let Some(cp_val) = body.get("client_preferred_countries") {
        let current = service.get_client_preferred_countries();
        let next = merge_preferred_countries_json(cp_val, &current, true)
            .map_err(|e| (400, format!("Invalid client_preferred_countries: {e}")))?;
        service
            .set_client_preferred_countries(next)
            .map_err(|e| (500, e))?;
    }
    if let Some(pp_val) = body.get("provider_preferred_countries") {
        let current = service.get_provider_preferred_countries();
        let next = merge_preferred_countries_json(pp_val, &current, false)
            .map_err(|e| (400, format!("Invalid provider_preferred_countries: {e}")))?;
        service
            .set_provider_preferred_countries(next)
            .map_err(|e| (500, e))?;
    }
    Ok(())
}

fn update_config(body: &Value, service: &ProxyGuardService) -> Value {
    let parsed_country = body
        .get("default_country")
        .or_else(|| body.get("country"))
        .and_then(|v| v.as_str())
        .and_then(parse_country_input);
    let append_flag = body
        .get("append_cc_to_username")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let (default_country, force_cc_username) = match parsed_country {
        Some((cc, from_prefix)) => (Some(cc), from_prefix || append_flag),
        None => (None, append_flag),
    };

    let group_mode = prefers_group_proxy(body);

    // 0. Declarative upstream_proxies array (additive when upstream_proxy_pool is omitted)
    let mut declarative_added = false;
    if body.get("upstream_proxy_pool").is_none() {
        if let Some(arr) = body.get("upstream_proxies").and_then(|v| v.as_array()) {
            let mut batch = Vec::new();
            for item in arr {
                let item_group = if item.is_object()
                    && (item.get("group_proxy").is_some()
                        || item.get("expand_mode").is_some()
                        || item.get("expand_list").is_some())
                {
                    prefers_group_proxy(item)
                } else {
                    group_mode
                };
                match parse_proxy_input_with_mode(item, item_group) {
                    Ok(expanded) => {
                        for p in expanded {
                            batch.push(apply_default_country(
                                p,
                                default_country.as_deref(),
                                force_cc_username,
                            ));
                        }
                    }
                    Err(e) => return make_error_resp(400, &e),
                }
            }
            if !batch.is_empty() {
                if let Err(e) = service.add_proxies_batch(batch) {
                    return make_error_resp(500, &e);
                }
                declarative_added = true;
            }
        }
    }

    // 1. Multi-proxy pool (authoritative when non-empty)
    let mut pool_populated = false;
    if let Some(pool_raw) = body.get("upstream_proxy_pool").and_then(|v| v.as_str()) {
        let mut new_proxies = Vec::new();
        for line in pool_raw.split(['\n', ',', ';']) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(expanded) =
                    parse_proxy_line_with_mode(trimmed, None, None, None, group_mode)
                {
                    for proxy in expanded {
                        new_proxies.push(apply_default_country(
                            proxy,
                            default_country.as_deref(),
                            force_cc_username,
                        ));
                    }
                }
            }
        }
        pool_populated = !new_proxies.is_empty();
        if let Err(e) = service.replace_proxies(new_proxies) {
            return make_error_resp(500, &e);
        }
    }

    // 2. Fallback single proxy url or structured 4-field proxy
    if !pool_populated && !declarative_added {
        let single_url = body
            .get("upstream_proxy_url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_structured_input = [
            "server_address",
            "serverAddress",
            "host",
            "server",
            "account",
            "password",
        ]
        .iter()
        .any(|k| {
            body.get(*k)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        });

        if let Some(trimmed) = single_url {
            if let Ok(expanded) = parse_proxy_line_with_mode(trimmed, None, None, None, group_mode)
            {
                let adapted: Vec<_> = expanded
                    .into_iter()
                    .map(|p| {
                        apply_default_country(p, default_country.as_deref(), force_cc_username)
                    })
                    .collect();
                if let Err(e) = service.add_proxies_batch(adapted) {
                    return make_error_resp(500, &e);
                }
            }
        } else if has_structured_input {
            let expanded = match parse_proxy_input_with_mode(body, group_mode) {
                Ok(items) => items,
                Err(e) => return make_error_resp(400, &e),
            };
            let adapted: Vec<_> = expanded
                .into_iter()
                .map(|p| apply_default_country(p, default_country.as_deref(), force_cc_username))
                .collect();
            if let Err(e) = service.add_proxies_batch(adapted) {
                return make_error_resp(500, &e);
            }
        }
    }

    // 3. Rotation strategy
    if let Some(strat_str) = body.get("rotation_strategy").and_then(|v| v.as_str()) {
        let strat =
            ProxyRotationStrategy::parse(strat_str).unwrap_or(ProxyRotationStrategy::RoundRobin);
        if let Err(e) = service.set_strategy(strat) {
            return make_error_resp(500, &e);
        }
    }

    // 4. Rule toggles
    let toggles = [
        ("block_analytics", RuleCategory::Analytics),
        ("block_ads", RuleCategory::Advertising),
        ("block_telemetry", RuleCategory::Telemetry),
        ("block_media", RuleCategory::HeavyMedia),
        ("block_fonts", RuleCategory::Font),
    ];
    for (key, cat) in toggles {
        if let Some(b) = body.get(key).and_then(|v| v.as_bool()) {
            if let Err(e) = service.toggle_category(cat, b) {
                return make_error_resp(500, &e);
            }
        }
    }

    // 5. Cost per GB
    if let Some(cost) = body.get("cost_per_gb_usd").and_then(|v| v.as_f64()) {
        if let Err(e) = service.set_cost_per_gb(cost) {
            return make_error_resp(500, &e);
        }
    }

    // 6. Optional default route & HTTP response cache config
    if let Some(dr_val) = body.get("default_route") {
        let route = match DefaultRoute::from_json_value(dr_val) {
            Ok(r) => r,
            Err(e) => return make_error_resp(400, &e),
        };
        if let Err(e) = service.set_default_route(route) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(cache_val) = body.get("cache") {
        let merged = match service.http_cache().config().merge_from_json(cache_val) {
            Ok(cfg) => cfg,
            Err(e) => return make_error_resp(400, &e),
        };
        service.configure_cache(merged);
    }

    // 7. Optional local module proxy listener port
    if let Some(port_val) = body.get("proxy_listener_port") {
        let port_num = match port_val.as_u64() {
            Some(p) if p <= 65535 => p as u16,
            _ => {
                return make_error_resp(
                    400,
                    "Invalid proxy_listener_port: expected integer between 0 and 65535",
                );
            }
        };
        if let Err(e) = service.set_proxy_listener_port(port_num) {
            return make_error_resp(500, &e);
        }
    }

    // 8. Optional inbound module proxy password
    if let Some(pw_val) = body
        .get("proxy_password")
        .or_else(|| body.get("proxy_auth_password"))
    {
        let next_pw = if pw_val.is_null() {
            None
        } else if let Some(raw_pw) = pw_val.as_str() {
            let trimmed = raw_pw.trim();
            if trimmed.chars().any(char::is_control) {
                return make_error_resp(
                    400,
                    "Invalid proxy_password: control characters are not allowed",
                );
            }
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        } else {
            return make_error_resp(400, "Invalid proxy_password: expected string or null");
        };
        if let Err(e) = service.set_proxy_auth_password(next_pw) {
            return make_error_resp(500, &e);
        }
    }

    // 9. Optional Client IP Allowlist
    if let Some(allow_val) = body.get("client_ip_allowlist") {
        let mut parsed_entries = Vec::new();
        if allow_val.is_null() {
            // empty -> allow all
        } else if let Some(arr) = allow_val.as_array() {
            for item in arr {
                let Some(raw) = item.as_str() else {
                    return make_error_resp(
                        400,
                        "Invalid client_ip_allowlist: expected array of IP/CIDR strings",
                    );
                };
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match crate::proxy_server::utils::parse_and_validate_ip_allowlist_entry(trimmed) {
                    Ok(normalized) => parsed_entries.push(normalized),
                    Err(e) => {
                        return make_error_resp(
                            400,
                            &format!("Invalid client_ip_allowlist entry: {e}"),
                        );
                    }
                }
            }
        } else if let Some(raw_str) = allow_val.as_str() {
            for token in raw_str.split([',', '\n', ';']) {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match crate::proxy_server::utils::parse_and_validate_ip_allowlist_entry(trimmed) {
                    Ok(normalized) => parsed_entries.push(normalized),
                    Err(e) => {
                        return make_error_resp(
                            400,
                            &format!("Invalid client_ip_allowlist entry: {e}"),
                        );
                    }
                }
            }
        } else {
            return make_error_resp(
                400,
                "Invalid client_ip_allowlist: expected array of strings, comma-separated string, or null",
            );
        }
        if let Err(e) = service.set_client_ip_allowlist(parsed_entries) {
            return make_error_resp(500, &e);
        }
    }

    // 10. Optional Max Concurrent Connections per Upstream Proxy
    if let Some(max_val) = body.get("max_concurrent_per_proxy") {
        let limit = match max_val.as_u64() {
            Some(n) if n <= 1024 => n as usize,
            _ => {
                return make_error_resp(
                    400,
                    "Invalid max_concurrent_per_proxy: expected integer between 0 and 1024",
                );
            }
        };
        if let Err(e) = service.set_max_concurrent_per_proxy(limit) {
            return make_error_resp(500, &e);
        }
    }

    // 11. Optional RESI Allowed Providers, Pre-Lease Verify Clean Providers/URLs & Preferred Countries
    if let Err((status, msg)) = apply_provider_and_country_preferences(body, service) {
        return make_error_resp(status, &msg);
    }

    // 12. Optional declarative whitelist_domains, routing_rules, and custom_blocked_domains
    if let Some(wl_arr) = body.get("whitelist_domains").and_then(|v| v.as_array()) {
        for item in wl_arr {
            if let Some(dom) = item.as_str() {
                if let Err(e) = service.add_whitelist_domain(dom) {
                    return make_error_resp(500, &e);
                }
            }
        }
    }
    if let Some(rr_arr) = body.get("routing_rules").and_then(|v| v.as_array()) {
        for item in rr_arr {
            if let Some(rule) = crate::storage::config_sync::parse_routing_rule_entry(item) {
                let res = match rule.action {
                    crate::domain::RuleAction::BypassDirect => {
                        service.add_direct_bypass_domain(&rule.pattern, Some(&rule.name))
                    }
                    crate::domain::RuleAction::RoutePool(ref pool) => {
                        let dom = if rule.pattern_type == crate::domain::PatternType::DomainSuffix {
                            format!("*.{}", rule.pattern)
                        } else {
                            rule.pattern.clone()
                        };
                        service.add_pool_route_domain(&dom, pool, Some(&rule.name))
                    }
                    _ => service.add_blocked_domain(&rule.pattern, Some(&rule.name)),
                };
                if let Err(e) = res {
                    return make_error_resp(500, &e);
                }
            }
        }
    }
    if let Some(cb_arr) = body
        .get("custom_blocked_domains")
        .and_then(|v| v.as_array())
    {
        for item in cb_arr {
            if let Some(dom) = item.as_str() {
                if let Err(e) = service.add_blocked_domain(dom, None) {
                    return make_error_resp(500, &e);
                }
            }
        }
    }

    make_json_resp(
        200,
        json!({
            "status": "success",
            "message": "Proxy Guard configuration updated successfully",
            "config": get_config_json(service)
        }),
    )
}

pub(crate) fn parse_resi_allowed_providers_value(val: &Value) -> Result<Vec<String>, String> {
    let mut parsed_entries = Vec::new();
    if val.is_null() {
        return Ok(parsed_entries);
    }
    if let Some(arr) = val.as_array() {
        for item in arr {
            let Some(raw) = item.as_str() else {
                return Err(
                    "Invalid resi_allowed_providers: expected array of provider strings"
                        .to_string(),
                );
            };
            if let Some(norm) = parse_provider_entry(raw)
                .map_err(|e| format!("Invalid resi_allowed_providers entry: {e}"))?
            {
                parsed_entries.push(norm);
            }
        }
    } else if let Some(raw_str) = val.as_str() {
        for token in raw_str.split([',', '\n', ';']) {
            if let Some(norm) = parse_provider_entry(token)
                .map_err(|e| format!("Invalid resi_allowed_providers entry: {e}"))?
            {
                parsed_entries.push(norm);
            }
        }
    } else {
        return Err(
            "Invalid resi_allowed_providers: expected array of strings, comma-separated string, or null"
                .to_string(),
        );
    }
    Ok(normalize_resi_allowed_providers(parsed_entries))
}

pub(crate) fn parse_verify_clean_providers_value(val: &Value) -> Result<Vec<String>, String> {
    let mut parsed_entries = Vec::new();
    if val.is_null() {
        return Ok(parsed_entries);
    }
    let parse_one = |raw: &str| -> Result<Option<String>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
            return Ok(Some("*".to_string()));
        }
        parse_provider_entry(trimmed)
            .map_err(|e| format!("Invalid verify_clean_providers entry: {e}"))
    };
    if let Some(arr) = val.as_array() {
        for item in arr {
            let Some(raw) = item.as_str() else {
                return Err(
                    "Invalid verify_clean_providers: expected array of provider strings"
                        .to_string(),
                );
            };
            if let Some(norm) = parse_one(raw)? {
                if !parsed_entries.iter().any(|e: &String| e == &norm) {
                    parsed_entries.push(norm);
                }
            }
        }
    } else if let Some(raw_str) = val.as_str() {
        for token in raw_str.split([',', '\n', ';']) {
            if let Some(norm) = parse_one(token)? {
                if !parsed_entries.iter().any(|e: &String| e == &norm) {
                    parsed_entries.push(norm);
                }
            }
        }
    } else {
        return Err(
            "Invalid verify_clean_providers: expected array of strings, comma-separated string, or null"
                .to_string(),
        );
    }
    Ok(parsed_entries)
}

pub(crate) fn merge_verify_clean_probe_urls_json(
    val: &Value,
    current: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    if val.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(obj) = val.as_object() else {
        return Err(
            "Invalid verify_clean_probe_urls: expected JSON object mapping provider to HTTPS URL, or null"
                .to_string(),
        );
    };
    let mut next = current.clone();
    for (raw_k, raw_v) in obj {
        let trimmed_k = raw_k.trim();
        if trimmed_k == "*" || trimmed_k.eq_ignore_ascii_case("all") {
            return Err(
                "Invalid verify_clean_probe_urls key: wildcard '*' is not allowed; specify an explicit provider such as 'sheerid'"
                    .to_string(),
            );
        }
        let Some(key) = parse_provider_entry(trimmed_k)
            .map_err(|e| format!("Invalid verify_clean_probe_urls key '{raw_k}': {e}"))?
        else {
            return Err(format!(
                "Invalid verify_clean_probe_urls key '{raw_k}': provider cannot be empty"
            ));
        };
        if raw_v.is_null() {
            next.remove(&key);
        } else if let Some(s) = raw_v.as_str() {
            let trimmed_v = s.trim();
            if trimmed_v.is_empty() {
                next.remove(&key);
            } else {
                next.insert(key, trimmed_v.to_string());
            }
        } else {
            return Err(format!(
                "Invalid verify_clean_probe_urls value for '{key}': expected HTTPS URL string or null"
            ));
        }
    }
    normalize_verify_clean_probe_urls(next)
}

fn wants_html(req: &Value) -> bool {
    crate::rpc::extract_header_value(req, "accept")
        .is_some_and(|accept| accept.to_ascii_lowercase().contains("text/html"))
}
