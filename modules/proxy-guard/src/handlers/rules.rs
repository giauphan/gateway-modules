//! Rules & Script Export HTTP/JSON-RPC Handlers.
//!
//! Clean Architecture: Interface Adapters.

use crate::domain::{merge_preferred_countries_json, DefaultRoute, RuleCategory};
use crate::ports::{FlowOptimizerPort, MetricsPort, ProxyPoolManagementPort, RuleManagementPort};
use crate::rpc::{make_error_resp, make_json_resp, make_text_resp};
use crate::service::ProxyGuardService;
use serde_json::{json, Value};

pub fn handle_get_rules(service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let rules = service.get_rules();
    let whitelist = service.get_whitelist();
    let default_route = service.get_default_route();
    let cache = service.http_cache().config();
    make_json_resp(
        200,
        json!({
            "rules": rules,
            "whitelist": whitelist,
            "default_route": default_route,
            "cache": cache,
            "resi_allowed_providers": service.get_resi_allowed_providers(),
            "client_preferred_countries": service.get_client_preferred_countries(),
            "provider_preferred_countries": service.get_provider_preferred_countries(),
        }),
    )
}

pub fn handle_update_rules(body: &Value, service: &ProxyGuardService) -> Value {
    service.sync_from_storage_if_due();
    if let Some(b) = body.get("block_analytics").and_then(|v| v.as_bool()) {
        if let Err(e) = service.toggle_category(RuleCategory::Analytics, b) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(b) = body.get("block_ads").and_then(|v| v.as_bool()) {
        if let Err(e) = service.toggle_category(RuleCategory::Advertising, b) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(b) = body.get("block_telemetry").and_then(|v| v.as_bool()) {
        if let Err(e) = service.toggle_category(RuleCategory::Telemetry, b) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(b) = body.get("block_media").and_then(|v| v.as_bool()) {
        if let Err(e) = service.toggle_category(RuleCategory::HeavyMedia, b) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(b) = body.get("block_fonts").and_then(|v| v.as_bool()) {
        if let Err(e) = service.toggle_category(RuleCategory::Font, b) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(arr) = body.get("add_whitelist_domains").and_then(|v| v.as_array()) {
        for d in arr.iter().filter_map(|v| v.as_str()) {
            if let Err(e) = service.add_whitelist_domain(d) {
                return make_error_resp(500, &e);
            }
        }
    }
    if let Some(arr) = body.get("add_blocked_domains").and_then(|v| v.as_array()) {
        for d in arr.iter().filter_map(|v| v.as_str()) {
            if let Err(e) = service.add_blocked_domain(d, None) {
                return make_error_resp(500, &e);
            }
        }
    }
    if let Some(arr) = body
        .get("add_direct_bypass_domains")
        .and_then(|v| v.as_array())
    {
        for d in arr.iter().filter_map(|v| v.as_str()) {
            if let Err(e) = service.add_direct_bypass_domain(d, None) {
                return make_error_resp(500, &e);
            }
        }
    }
    if let Some(arr) = body.get("add_pool_routes").and_then(|v| v.as_array()) {
        for item in arr {
            let domain = item.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            let pool = item.get("pool").and_then(|v| v.as_str()).unwrap_or("");
            let name = item.get("name").and_then(|v| v.as_str());
            if !domain.is_empty() && !pool.is_empty() {
                if let Err(e) = service.add_pool_route_domain(domain, pool, name) {
                    return make_error_resp(400, &e);
                }
            }
        }
    }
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
    if let Some(rate) = body.get("cost_per_gb_usd").and_then(|v| v.as_f64()) {
        if let Err(e) = service.set_cost_per_gb(rate) {
            return make_error_resp(400, &e);
        }
    }
    if let Some(resi_val) = body.get("resi_allowed_providers") {
        let parsed = match super::config::parse_resi_allowed_providers_value(resi_val) {
            Ok(list) => list,
            Err(e) => return make_error_resp(400, &e),
        };
        if let Err(e) = service.set_resi_allowed_providers(parsed) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(cp_val) = body.get("client_preferred_countries") {
        let current = service.get_client_preferred_countries();
        let next = match merge_preferred_countries_json(cp_val, &current, true) {
            Ok(map) => map,
            Err(e) => {
                return make_error_resp(400, &format!("Invalid client_preferred_countries: {e}"))
            }
        };
        if let Err(e) = service.set_client_preferred_countries(next) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(pp_val) = body.get("provider_preferred_countries") {
        let current = service.get_provider_preferred_countries();
        let next = match merge_preferred_countries_json(pp_val, &current, false) {
            Ok(map) => map,
            Err(e) => {
                return make_error_resp(400, &format!("Invalid provider_preferred_countries: {e}"))
            }
        };
        if let Err(e) = service.set_provider_preferred_countries(next) {
            return make_error_resp(500, &e);
        }
    }
    if let Some(arr) = body.get("remove_rule_ids").and_then(|v| v.as_array()) {
        for id in arr.iter().filter_map(|v| v.as_str()) {
            if let Err(e) = service.remove_rule(id) {
                return make_error_resp(500, &e);
            }
        }
    }
    if let Some(arr) = body
        .get("remove_whitelist_domains")
        .and_then(|v| v.as_array())
    {
        for d in arr.iter().filter_map(|v| v.as_str()) {
            if let Err(e) = service.remove_whitelist_domain(d) {
                return make_error_resp(500, &e);
            }
        }
    }
    if let Some(arr) = body.get("toggle_rules").and_then(|v| v.as_array()) {
        for item in arr {
            let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = item.get("enabled").and_then(|v| v.as_bool());
            if let (false, Some(en)) = (id.is_empty(), enabled) {
                if let Err(e) = service.toggle_rule(id, en) {
                    return make_error_resp(500, &e);
                }
            }
        }
    }

    make_json_resp(
        200,
        json!({
            "status": "ok",
            "message": "Rules updated",
            "client_preferred_countries": service.get_client_preferred_countries(),
            "provider_preferred_countries": service.get_provider_preferred_countries(),
        }),
    )
}

pub fn handle_clear_cache(service: &ProxyGuardService) -> Value {
    service.http_cache().clear();
    make_json_resp(
        200,
        json!({ "status": "ok", "cleared": true, "message": "HTTP response cache cleared" }),
    )
}

pub fn handle_get_script(target: &str, service: &ProxyGuardService) -> Value {
    match service.generate_client_script(target) {
        Ok(code) => {
            let content_type = if target.ends_with("_py") {
                "text/x-python; charset=utf-8"
            } else {
                "application/javascript; charset=utf-8"
            };
            make_text_resp(200, content_type, &code)
        }
        Err(err) => make_error_resp(400, &err),
    }
}
