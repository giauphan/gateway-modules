//! Per-Provider Proxy Classification & Static-vs-RESI Offload Analytics Handler.
//!
//! Clean Architecture: Interface Adapters Layer.

use crate::ports::ProxyPoolManagementPort;
use crate::rpc::make_json_resp;
use crate::service::ProxyGuardService;
use serde_json::Value;

/// `GET | POST /custom/proxy-guard/providers/analytics` (aliases: `/proxies/analytics`, `/analytics/providers`)
/// Returns per-provider proxy tier classification (`clean_static`, `probation_static`,
/// `quarantined_static`, `residential_fallback`), static-vs-RESI offload percentage,
/// country-scoped clean static inventory, and recent dispatch decision logs.
pub fn handle_provider_analytics(body: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let provider_filter = body
        .get("provider")
        .or_else(|| body.get("service"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let country_filter = body
        .get("country")
        .or_else(|| body.get("countries"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = body
        .get("limit")
        .and_then(|v| {
            v.as_u64()
                .map(|n| n as usize)
                .or_else(|| v.as_str().and_then(|s| s.parse::<usize>().ok()))
        })
        .unwrap_or(50);

    let payload = service.build_provider_analytics(provider_filter, country_filter, limit);
    make_json_resp(200, payload)
}
