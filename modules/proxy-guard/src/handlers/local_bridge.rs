//! HTTP & MCP Interface Adapters for Mihomo (Clash Meta) & Gost Local Rotating Bridges.
//!
//! Clean Architecture: Interface Adapters Layer (`handlers::local_bridge`).

use crate::local_bridge::runtime::{
    apply_gost_bridge, apply_mihomo_bridge, get_bridges_status, stop_gost_bridge,
    stop_mihomo_bridge, test_bridge_rotation,
};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::ProxyGuardService;
use serde_json::Value;

pub fn handle_bridges_status(service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    make_json_resp(200, get_bridges_status(service))
}

pub fn handle_mihomo_apply(body: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    match apply_mihomo_bridge(service, body) {
        Ok(payload) => make_json_resp(200, payload),
        Err(err) => make_error_resp(400, &err),
    }
}

pub fn handle_mihomo_stop(body: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    match stop_mihomo_bridge(service, body) {
        Ok(payload) => make_json_resp(200, payload),
        Err(err) => make_error_resp(400, &err),
    }
}

pub fn handle_gost_apply(body: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    match apply_gost_bridge(service, body) {
        Ok(payload) => make_json_resp(200, payload),
        Err(err) => make_error_resp(400, &err),
    }
}

pub fn handle_gost_stop(body: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    match stop_gost_bridge(service, body) {
        Ok(payload) => make_json_resp(200, payload),
        Err(err) => make_error_resp(400, &err),
    }
}

pub fn handle_bridge_test_rotation(body: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    match test_bridge_rotation(service, body) {
        Ok(payload) => make_json_resp(200, payload),
        Err(err) => make_error_resp(400, &err),
    }
}

pub fn execute_local_bridge_action(
    action: &str,
    arguments: &Value,
    service: &ProxyGuardService,
) -> Result<Value, String> {
    service.reload_live_state();
    match action.trim().to_ascii_lowercase().as_str() {
        "status" | "get_status" | "" => Ok(get_bridges_status(service)),
        "apply_mihomo" | "mihomo_apply" | "start_mihomo" => apply_mihomo_bridge(service, arguments),
        "stop_mihomo" | "mihomo_stop" => stop_mihomo_bridge(service, arguments),
        "apply_gost" | "gost_apply" | "start_gost" => apply_gost_bridge(service, arguments),
        "stop_gost" | "gost_stop" => stop_gost_bridge(service, arguments),
        "test_rotation" | "verify_rotation" => test_bridge_rotation(service, arguments),
        other => Err(format!(
            "Unsupported manage_local_bridge action '{other}' (expected status, apply_mihomo, stop_mihomo, apply_gost, stop_gost, or test_rotation)"
        )),
    }
}
