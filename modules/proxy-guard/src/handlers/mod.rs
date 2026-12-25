//! Interface Adapters: Request Router and Dispatcher.
//!
//! Clean Architecture: Interface Adapters Layer.

pub mod chat;
pub mod config;
pub mod evaluate;
pub mod local_bridge;
pub mod provider_analytics;
pub(crate) mod proxy_bridge;
pub mod proxy_dedup;
pub mod proxy_edit;
pub mod proxy_lease;
pub(crate) mod proxy_lease_clean;
pub mod proxy_pool;
pub mod proxy_range;
pub mod proxy_report;
pub mod proxy_test;
mod proxy_test_batch;
mod proxy_test_health;
pub mod rules;
pub mod stats;
mod tools_schema;

pub use chat::*;
pub use config::*;
pub use evaluate::*;
pub use local_bridge::*;
pub use provider_analytics::*;
pub use proxy_dedup::*;
pub use proxy_edit::*;
pub use proxy_lease::*;
pub use proxy_pool::*;
pub use proxy_range::*;
pub use proxy_test::*;
pub use rules::*;
pub use stats::*;
use tools_schema::get_mcp_tools_list;

use crate::mcp::{handle_mcp_jsonrpc_envelope, handle_mcp_tool_request};
use crate::rpc::{
    extract_client_ip, extract_provider_header, extract_request_body, make_error_resp,
    make_json_resp,
};
use crate::service::ProxyGuardService;
use serde_json::{json, Value};

fn attach_client_ip(body: &mut Value, req: &Value) {
    if let Some(ip) = extract_client_ip(req) {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("_http_caller_ip".to_string(), Value::String(ip.clone()));
            obj.entry("client_ip".to_string())
                .or_insert_with(|| Value::String(ip));
        }
    }
    if let Some(prov) = extract_provider_header(req) {
        if let Some(obj) = body.as_object_mut() {
            obj.entry("provider".to_string())
                .or_insert_with(|| Value::String(prov));
        }
    }
}

pub(crate) fn extract_request_host_header(req: &Value) -> Option<&str> {
    let raw_host = crate::rpc::extract_header_value(req, "x-forwarded-host")
        .or_else(|| crate::rpc::extract_header_value(req, "host"))?;
    let trimmed = raw_host.split(',').next().map(str::trim).unwrap_or("");
    (!trimmed.is_empty()).then_some(trimmed)
}

pub(crate) fn is_behind_cloudflare(req: &Value) -> bool {
    ["cf-ray", "cf-connecting-ip", "cf-visitor", "cf-ipcountry"]
        .iter()
        .any(|h| crate::rpc::extract_header_value(req, h).is_some())
}

fn attach_request_host(body: &mut Value, req: &Value) {
    let behind_cf = is_behind_cloudflare(req);
    if let Some(obj) = body.as_object_mut() {
        if let Some(trimmed) = extract_request_host_header(req) {
            obj.entry("request_host".to_string())
                .or_insert_with(|| Value::String(trimmed.to_string()));
        }
        if behind_cf {
            obj.entry("behind_cloudflare".to_string())
                .or_insert(Value::Bool(true));
        }
    }
}

fn extract_body_with_query(req: &Value, query_str: &str) -> Value {
    let mut body = extract_request_body(req).unwrap_or_else(|_| json!({}));
    if !query_str.is_empty() {
        let q_map = crate::rpc::parse_query_params(query_str);
        if let Some(obj) = body.as_object_mut() {
            for (k, v) in q_map {
                obj.entry(k).or_insert(v);
            }
        } else {
            body = Value::Object(q_map);
        }
    }
    if let Some(q_obj) = req.get("query").and_then(|v| v.as_object()) {
        if let Some(obj) = body.as_object_mut() {
            for (k, v) in q_obj {
                obj.entry(k.clone()).or_insert_with(|| v.clone());
            }
        } else {
            body = Value::Object(q_obj.clone());
        }
    }
    attach_client_ip(&mut body, req);
    attach_request_host(&mut body, req);
    body
}

pub fn handle_request(req: Value, service: &ProxyGuardService) -> Value {
    let method = req
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let raw_path = req.get("path").and_then(|v| v.as_str()).unwrap_or("/");
    let (path_only, query_str) = match raw_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_path, ""),
    };
    let clean_path = path_only.trim_end_matches('/');

    if let Some(resp) = handle_mcp_route(&req, clean_path, &method, service) {
        return resp;
    }
    if let Some(resp) = handle_core_route(&req, clean_path, &method, service) {
        return resp;
    }
    if let Some(resp) = handle_custom_route(&req, clean_path, query_str, &method, service) {
        return resp;
    }

    make_error_resp(404, &format!("Not Found: {method} {raw_path}"))
}

fn handle_mcp_route(
    req: &Value,
    path: &str,
    method: &str,
    service: &ProxyGuardService,
) -> Option<Value> {
    if let Some(tool_name) = extract_header_tool(req) {
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        let args = body.get("arguments").unwrap_or(&body);
        let mcp_res = handle_mcp_tool_request(tool_name, args, service);
        return Some(make_json_resp(200, mcp_res));
    }

    if path == "/mcp" || path.ends_with("/mcp") {
        if method == "GET" {
            return Some(make_json_resp(
                200,
                json!({ "tools": get_mcp_tools_list() }),
            ));
        }
        if method != "POST" {
            return Some(make_error_resp(
                405,
                "Method Not Allowed: expected GET or POST",
            ));
        }
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_mcp_jsonrpc_envelope(
            &body,
            get_mcp_tools_list(),
            service,
        ));
    }

    if path == "/tools/call" || path.ends_with("/tools/call") {
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        if body.is_array() || body.get("jsonrpc").is_some() {
            return Some(handle_mcp_jsonrpc_envelope(
                &body,
                get_mcp_tools_list(),
                service,
            ));
        }
        let tool_name = body.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let default_args = json!({});
        let args = body.get("arguments").unwrap_or(&default_args);
        let mcp_res = handle_mcp_tool_request(tool_name, args, service);
        return Some(make_json_resp(200, mcp_res));
    }

    if path == "/tools/list" || path.ends_with("/tools/list") {
        return Some(make_json_resp(
            200,
            json!({ "tools": get_mcp_tools_list() }),
        ));
    }

    None
}

fn handle_core_route(
    req: &Value,
    clean_path: &str,
    method: &str,
    service: &ProxyGuardService,
) -> Option<Value> {
    if clean_path == "/config"
        || clean_path == "/custom/proxy-guard/config"
        || clean_path == "/modules/proxy-guard/config"
        || clean_path.ends_with("/config")
    {
        return Some(handle_config_route(req, method, service));
    }

    if clean_path == "/health"
        || clean_path == "/custom/proxy-guard/health"
        || clean_path.ends_with("/health")
    {
        return Some(make_json_resp(
            200,
            json!({
                "status": "healthy",
                "module": "proxy-guard",
                "version": env!("CARGO_PKG_VERSION")
            }),
        ));
    }

    if clean_path.is_empty()
        || clean_path == "/ui"
        || clean_path == "/custom/proxy-guard/ui"
        || clean_path.ends_with("/ui")
    {
        let html = crate::ui::render_dashboard_html_with_context(
            service,
            extract_request_host_header(req),
            is_behind_cloudflare(req),
        );
        return Some(crate::rpc::make_text_resp(
            200,
            "text/html; charset=utf-8",
            &html,
        ));
    }

    if clean_path == "/models" || clean_path == "/v1/models" || clean_path.ends_with("/models") {
        return Some(handle_models());
    }

    if clean_path == "/chat/completions"
        || clean_path == "/v1/chat/completions"
        || clean_path.ends_with("/chat/completions")
    {
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        return Some(handle_chat_completions(&body, service));
    }

    None
}

fn handle_custom_route(
    req: &Value,
    clean_path: &str,
    query_str: &str,
    method: &str,
    service: &ProxyGuardService,
) -> Option<Value> {
    if clean_path.ends_with("/bridges/status") {
        return Some(handle_bridges_status(service));
    }
    if clean_path.ends_with("/bridges/mihomo/apply") {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_mihomo_apply(&body, service));
    }
    if clean_path.ends_with("/bridges/mihomo/stop") {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_mihomo_stop(&body, service));
    }
    if clean_path.ends_with("/bridges/gost/apply") {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_gost_apply(&body, service));
    }
    if clean_path.ends_with("/bridges/gost/stop") {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_gost_stop(&body, service));
    }
    if clean_path.ends_with("/bridges/test-rotation") {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_bridge_test_rotation(&body, service));
    }

    if clean_path.ends_with("/providers/analytics")
        || clean_path.ends_with("/proxies/analytics")
        || clean_path.ends_with("/analytics/providers")
    {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_provider_analytics(&body, service));
    }

    if clean_path.ends_with("/evaluate") {
        let mut body = if query_str.is_empty() {
            match extract_request_body(req) {
                Ok(b) => b,
                Err(e) => return Some(make_error_resp(400, &e)),
            }
        } else {
            extract_body_with_query(req, query_str)
        };
        attach_client_ip(&mut body, req);
        return Some(handle_evaluate_url(&body, service));
    }

    if clean_path.ends_with("/optimize-flow") {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_optimize_flow(&body, service));
    }

    if clean_path.ends_with("/rules") {
        if method == "POST" {
            let body = match extract_request_body(req) {
                Ok(b) => b,
                Err(e) => return Some(make_error_resp(400, &e)),
            };
            return Some(handle_update_rules(&body, service));
        }
        return Some(handle_get_rules(service));
    }

    if clean_path.ends_with("/cache/clear") {
        return Some(handle_clear_cache(service));
    }

    if clean_path.ends_with("/metrics/checkpoint") {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_metrics_checkpoint(method, &body, service));
    }

    if clean_path.ends_with("/metrics/reset") {
        return Some(handle_reset_metrics(service));
    }

    if clean_path.ends_with("/metrics") {
        return Some(handle_get_metrics(service));
    }

    if clean_path.ends_with("/logs/files") {
        let mut body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        if !query_str.is_empty() {
            let q_map = crate::rpc::parse_query_params(query_str);
            if let Some(obj) = body.as_object_mut() {
                for (k, v) in q_map {
                    obj.entry(k).or_insert(v);
                }
            } else {
                body = Value::Object(q_map);
            }
        }
        return Some(handle_get_debug_log_files(&body, service));
    }

    if clean_path.ends_with("/logs/clear") {
        return Some(handle_clear_logs(service));
    }

    if clean_path.ends_with("/logs") {
        let mut body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        if !query_str.is_empty() {
            let q_map = crate::rpc::parse_query_params(query_str);
            if let Some(obj) = body.as_object_mut() {
                for (k, v) in q_map {
                    obj.entry(k).or_insert(v);
                }
            } else {
                body = Value::Object(q_map);
            }
        }
        return Some(handle_get_logs(&body, service));
    }

    handle_proxy_subroutes(req, clean_path, query_str, service)
}

fn handle_proxy_subroutes(
    req: &Value,
    clean_path: &str,
    query_str: &str,
    service: &ProxyGuardService,
) -> Option<Value> {
    if clean_path.ends_with("/proxies/list") {
        return Some(handle_list_proxies(service));
    }

    if clean_path.ends_with("/proxies/add") {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_add_proxy(&body, service));
    }

    if clean_path.ends_with("/proxies/remove") || clean_path.ends_with("/proxies/remove-batch") {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_remove_proxy(&body, service));
    }

    if clean_path.ends_with("/proxies/deduplicate") || clean_path.ends_with("/proxies/dedup") {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_deduplicate_proxies(&body, service));
    }

    if clean_path.ends_with("/proxies/batch-update")
        || clean_path.ends_with("/proxies/update-batch")
    {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_batch_update_proxies(&body, service));
    }

    if clean_path.ends_with("/proxies/update") || clean_path.ends_with("/proxies/edit") {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_update_proxy(&body, service));
    }

    if clean_path.ends_with("/proxies/range-check") || clean_path.ends_with("/proxies/check-range")
    {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_range_check(&body, service));
    }

    if clean_path.ends_with("/module-proxy") || clean_path.ends_with("/proxy/connection") {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_get_module_proxy(&body, service));
    }

    if clean_path.ends_with("/proxies/next") || clean_path.ends_with("/proxies/lease") {
        let mut body = extract_body_with_query(req, query_str);
        attach_client_ip(&mut body, req);
        return Some(handle_get_next_proxy(&body, service));
    }

    if clean_path.ends_with("/proxies/strategy") {
        let body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        return Some(handle_set_strategy(&body, service));
    }

    if clean_path.ends_with("/proxies/report") {
        let mut body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        attach_client_ip(&mut body, req);
        return Some(handle_report_proxy(&body, service));
    }

    if clean_path.ends_with("/proxies/feedback") {
        let mut body = match extract_request_body(req) {
            Ok(b) => b,
            Err(e) => return Some(make_error_resp(400, &e)),
        };
        attach_client_ip(&mut body, req);
        return Some(handle_proxy_feedback(&body, service));
    }

    if clean_path.ends_with("/proxies/test-all") {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_test_all_proxies(&body, service));
    }

    if clean_path.ends_with("/proxies/restore-all") {
        return Some(handle_restore_all_proxies(service));
    }

    if clean_path.ends_with("/proxies/test") {
        let body = extract_body_with_query(req, query_str);
        return Some(handle_test_proxy(&body, service));
    }

    if let Some(target) = clean_path.strip_prefix("/custom/proxy-guard/scripts/") {
        return Some(handle_get_script(target, service));
    }

    None
}

fn extract_header_tool(req: &Value) -> Option<&str> {
    crate::rpc::extract_header_value(req, "x-mcp-tool")
}
