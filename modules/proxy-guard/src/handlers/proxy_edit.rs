//! Proxy Record Edit HTTP Handler (`/proxies/update`, `/proxies/edit`).
//!
//! Clean Architecture: Interface Adapters Layer.

use crate::domain::UpstreamProxyUpdate;
use crate::ports::ProxyPoolManagementPort;
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::ProxyGuardService;
use serde_json::{json, Value};

/// POST /proxies/update (alias: POST /proxies/edit)
/// Edits an existing registered upstream proxy record while preserving health history
/// unless `reset_health` is explicitly set.
pub fn handle_update_proxy(body: &Value, service: &ProxyGuardService) -> Value {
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
