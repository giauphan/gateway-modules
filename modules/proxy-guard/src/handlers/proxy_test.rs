//! Live Upstream Proxy Test Request Handler.
//!
//! Clean Architecture: Interface Adapters Layer.
//! Handles `POST /proxies/test` (and `GET /proxies/test`) to verify live upstream proxy
//! connectivity, authentication (including HTTP 407), latency, and exit IP.

use crate::domain::{ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, UpstreamProxy};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::proxy_server::probe::{
    probe_upstream_proxy, ProxyProbeResult, DEFAULT_PROBE_TARGET_URL, DEFAULT_PROBE_TIMEOUT_SECS,
};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::{current_utc_time_str, ProxyGuardService};
use serde_json::{json, Value};

/// Executes a proxy probe against an explicit `id`, ad-hoc `url`, or next selected pool proxy.
pub fn execute_proxy_test(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<ProxyProbeResult, (u16, String)> {
    service.reload_live_state();

    let target_url = body
        .get("target_url")
        .or_else(|| body.get("test_url"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROBE_TARGET_URL);

    let timeout_secs = body
        .get("timeout_secs")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(DEFAULT_PROBE_TIMEOUT_SECS);

    let record_health = body
        .get("record_health")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let (proxy, is_registered) = if let Some(raw_url) = body
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed = UpstreamProxy::parse(raw_url, None, None, None)
            .map_err(|e| (400, format!("Invalid proxy URL: {e}")))?;
        (parsed, false)
    } else if let Some(id) = body
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let found = service
            .list_proxies()
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| (404, format!("Proxy with ID '{id}' not found in pool")))?;
        let target_proxy = if found.group_size() > 1 {
            service
                .select_proxy(&ProxySelectionQuery {
                    preferred_id: Some(found.id.clone()),
                    strategy: Some(ProxyRotationStrategy::RoundRobin),
                    ..Default::default()
                })
                .filter(|p| p.id == found.id)
                .unwrap_or_else(|| {
                    let hosts = found.concrete_hosts();
                    hosts
                        .first()
                        .map(|h| found.materialize_host(h))
                        .unwrap_or_else(|| found.clone())
                })
        } else {
            found
        };
        (target_proxy, true)
    } else {
        let strategy = body
            .get("strategy")
            .and_then(|v| v.as_str())
            .and_then(ProxyRotationStrategy::parse);
        let query = ProxySelectionQuery {
            country: body
                .get("country")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            pool: body
                .get("pool")
                .or_else(|| body.get("pool_name"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            tag: body
                .get("tag")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            session_id: body
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            strategy,
            ..Default::default()
        };
        let selected = service.select_proxy(&query).ok_or_else(|| {
            (
                404,
                "No healthy upstream proxy available in pool".to_string(),
            )
        })?;
        (selected, true)
    };

    let result = probe_upstream_proxy(&proxy, target_url, timeout_secs).map_err(|e| (400, e))?;

    if is_registered && record_health {
        if result.ok {
            service.record_proxy_result(&proxy.id, true);
        } else if result.auth_error {
            service.record_proxy_auth_failure_with_reason(&proxy.id, result.error.as_deref());
        } else {
            service.record_proxy_failure_with_reason(&proxy.id, result.error.as_deref());
        }

        let action = if result.ok {
            format!("Test OK ({}ms)", result.latency_ms)
        } else if result.auth_error {
            "Test 407 (Quarantined)".to_string()
        } else {
            "Test Failed".to_string()
        };
        let reason = match (&result.exit_ip, &result.error) {
            (Some(ip), _) => format!("exit_ip={ip} status={}", result.http_status.unwrap_or(0)),
            (None, Some(err)) => err.chars().take(120).collect(),
            (None, None) => format!("status={}", result.http_status.unwrap_or(0)),
        };
        let client_ip = body
            .get("client_ip")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        service.log_request(RequestLogEntry {
            id: format!("test_{}", proxy.host),
            timestamp: current_utc_time_str(),
            method: "TEST".to_string(),
            url: target_url.to_string(),
            host: format!("{}:{}", proxy.host, proxy.port),
            action,
            category: "ProxyTest".to_string(),
            reason,
            bytes_saved: 0,
            client_ip,
            upstream_proxy: Some(proxy.id.clone()),
        });
    }

    Ok(result)
}

/// POST /proxies/test (and GET /proxies/test)
pub fn handle_test_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    match execute_proxy_test(body, service) {
        Ok(result) => make_json_resp(
            200,
            json!({
                "status": if result.ok { "ok" } else { "error" },
                "result": result
            }),
        ),
        Err((code, msg)) => make_error_resp(code, &msg),
    }
}
