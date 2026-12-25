//! Proxy Record Edit & Multi-Remove HTTP Handlers (`/proxies/update`, `/proxies/edit`, `/proxies/remove`).
//!
//! Clean Architecture: Interface Adapters Layer.

use crate::domain::UpstreamProxyUpdate;
use crate::ports::ProxyPoolManagementPort;
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::ProxyGuardService;
use serde_json::{json, Value};

/// POST /proxies/update (alias: POST /proxies/edit)
/// Edits an existing registered upstream proxy record (or batch-updates when `"ids"` is provided)
/// while preserving health history unless `reset_health` is explicitly set.
pub fn handle_update_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    if body.get("ids").is_some() {
        return handle_batch_update_proxies(body, service);
    }
    let patch = match UpstreamProxyUpdate::from_json(body) {
        Ok(p) => p,
        Err(e) => return make_error_resp(400, &e),
    };
    let previous_id = patch.id.clone();

    match service.update_proxy(patch) {
        Ok(updated) => make_json_resp(
            200,
            json!({
                "status": "ok",
                "message": "Proxy updated successfully",
                "previous_id": previous_id,
                "id": updated.id,
                "proxy": updated.to_masked()
            }),
        ),
        Err(e) => {
            let status = if e.contains("not found") { 404 } else { 400 };
            make_error_resp(status, &e)
        }
    }
}

/// POST /proxies/batch-update (alias: POST /proxies/update-batch)
/// Applies shared field updates (`ids` + fields) OR heterogeneous per-record updates (`updates` array)
/// across multiple proxy records atomically.
pub fn handle_batch_update_proxies(body: &Value, service: &ProxyGuardService) -> Value {
    let result = if let Some(arr) = body.get("updates").and_then(|v| v.as_array()) {
        let mut patches = Vec::with_capacity(arr.len());
        for item in arr {
            match UpstreamProxyUpdate::from_json(item) {
                Ok(p) => patches.push(p),
                Err(e) => return make_error_resp(400, &e),
            }
        }
        service.apply_proxy_updates_batch(&patches)
    } else {
        let (ids, patch) = match UpstreamProxyUpdate::from_batch_json(body) {
            Ok(parsed) => parsed,
            Err(e) => return make_error_resp(400, &e),
        };
        service.update_proxies_batch(&ids, &patch)
    };
    match result {
        Ok(updated) => {
            let updated_ids: Vec<String> = updated.iter().map(|p| p.id.clone()).collect();
            let masked: Vec<_> = updated.iter().map(|p| p.to_masked()).collect();
            make_json_resp(
                200,
                json!({
                    "status": "ok",
                    "message": format!("Updated {} proxy record(s)", updated.len()),
                    "updated_count": updated.len(),
                    "updated_ids": updated_ids,
                    "proxies": masked
                }),
            )
        }
        Err(e) => {
            let status = if e.contains("No matching") { 404 } else { 400 };
            make_error_resp(status, &e)
        }
    }
}

/// POST /proxies/remove (and alias POST /proxies/remove-batch)
/// Removes either a single proxy (`"id": "..."`) or multiple selected proxies (`"ids": [...]`).
pub fn handle_remove_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    if let Some(arr) = body.get("ids").and_then(|v| v.as_array()) {
        let mut ids = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return make_error_resp(400, "Invalid 'ids' entry: expected non-empty string");
            };
            ids.push(s.to_string());
        }
        if ids.is_empty() {
            return make_error_resp(400, "Missing proxy IDs in 'ids' array");
        }
        return match service.remove_proxies_batch(&ids) {
            Ok(removed) => make_json_resp(
                200,
                json!({
                    "status": "ok",
                    "message": format!("Removed {} proxy record(s)", removed.len()),
                    "removed_count": removed.len(),
                    "removed_ids": removed
                }),
            ),
            Err(e) => {
                let code = if e.contains("No matching") || e.contains("not found") {
                    404
                } else {
                    400
                };
                make_error_resp(code, &e)
            }
        };
    }

    let id = match body.get("id").and_then(|v| v.as_str()) {
        Some(i) => i,
        None => return make_error_resp(400, "Missing required 'id' or 'ids' field"),
    };

    match service.remove_proxy(id) {
        Ok(_) => make_json_resp(
            200,
            json!({
                "status": "ok",
                "message": format!("Proxy '{id}' removed successfully"),
                "removed_count": 1,
                "removed_ids": [id]
            }),
        ),
        Err(e) => make_error_resp(404, &e),
    }
}
