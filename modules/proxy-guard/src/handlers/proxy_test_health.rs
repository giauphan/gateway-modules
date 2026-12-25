//! Health & Audit Recording Helpers for Upstream Proxy Probes.
//!
//! Clean Architecture: Interface Adapters Layer (`handlers`).
//! Translates live `ProxyProbeResult` outcomes into application-layer pool health
//! transitions, exit-IP cache invalidation/updates, and structured request logs.

use crate::domain::{
    extract_inline_session_token_from_id, is_permanent_tls_cert_error, ProxySelectionQuery,
    RequestLogEntry, UpstreamProxy,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::proxy_server::probe::ProxyProbeResult;
use crate::service::{current_utc_time_str, ProxyGuardService};
use serde_json::Value;

fn format_test_action_label(
    result: &ProxyProbeResult,
    permanent_tls_err: bool,
    group_counts: Option<(usize, usize)>,
    is_disabled: bool,
) -> String {
    let base = match group_counts {
        Some((healthy, total)) if healthy == total => {
            format!("Group Test {healthy}/{total} OK ({}ms)", result.latency_ms)
        }
        Some((healthy, total)) if healthy > 0 => format!("Group Test Partial {healthy}/{total}"),
        Some((_, total)) if result.auth_error => format!("Group Test 407 (0/{total})"),
        Some((_, total)) => format!("Group Test Failed (0/{total})"),
        None if result.ok => format!("Test OK ({}ms)", result.latency_ms),
        None if result.auth_error => "Test 407 (Quarantined)".to_string(),
        None if permanent_tls_err => "Test TLS Cert Invalid (Quarantined)".to_string(),
        None => "Test Failed".to_string(),
    };
    if is_disabled {
        format!("{base} [Disabled]")
    } else {
        base
    }
}

fn non_empty_body_str(body: &Value, key: &str) -> Option<String> {
    body.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(super) fn record_test_health_and_log(
    service: &ProxyGuardService,
    proxy: &UpstreamProxy,
    probed_alias_id: Option<&str>,
    target_url: &str,
    result: &ProxyProbeResult,
    group_counts: Option<(usize, usize)>,
    body: &Value,
) {
    let permanent_tls_err = result
        .error
        .as_deref()
        .is_some_and(is_permanent_tls_cert_error);
    let force_record_disabled = body
        .get("force_record_disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let should_mutate_pool_health = proxy.enabled || force_record_disabled;

    if should_mutate_pool_health {
        if result.ok {
            service.record_proxy_result(&proxy.id, true);
            if let Some(ref ip) = result.exit_ip {
                let explicit_sid = body
                    .get("session_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let inline_tok = probed_alias_id
                    .and_then(extract_inline_session_token_from_id)
                    .or_else(|| extract_inline_session_token_from_id(&proxy.id));
                let session_tok = explicit_sid.or(inline_tok);
                if session_tok.is_some() || !proxy.is_residential_product() {
                    service.cache_proxy_exit_ip(&proxy.id, session_tok, ip, None);
                    if let Some(alias) = probed_alias_id.filter(|a| *a != proxy.id) {
                        service.cache_proxy_exit_ip(alias, session_tok, ip, None);
                    }
                }
            }
        } else if result.auth_error {
            service.record_proxy_auth_failure_with_reason(&proxy.id, result.error.as_deref());
            service.invalidate_proxy_exit_ip(&proxy.id, None);
            if let Some(alias) = probed_alias_id.filter(|a| *a != proxy.id) {
                service.invalidate_proxy_exit_ip(alias, None);
            }
        } else if permanent_tls_err && group_counts.is_none() {
            let query = ProxySelectionQuery {
                client_ip: non_empty_body_str(body, "client_ip"),
                session_id: non_empty_body_str(body, "session_id"),
                provider: non_empty_body_str(body, "provider"),
                ..Default::default()
            };
            let reason = result
                .error
                .as_deref()
                .unwrap_or("permanent TLS peer certificate error");
            service.record_permanent_tls_cert_failure(proxy, &query, reason);
            if let Some(alias) = probed_alias_id.filter(|a| *a != proxy.id) {
                service.invalidate_proxy_exit_ip(alias, None);
            }
        } else {
            service.record_proxy_failure_with_reason(&proxy.id, result.error.as_deref());
        }
    }

    let action = format_test_action_label(result, permanent_tls_err, group_counts, !proxy.enabled);
    let reason = match (&result.exit_ip, &result.error) {
        (Some(ip), Some(err)) => format!(
            "exit_ip={ip} | {}",
            err.chars().take(100).collect::<String>()
        ),
        (Some(ip), None) => format!("exit_ip={ip} status={}", result.http_status.unwrap_or(0)),
        (None, Some(err)) => err.chars().take(160).collect(),
        (None, None) => format!("status={}", result.http_status.unwrap_or(0)),
    };
    let client_ip = non_empty_body_str(body, "client_ip");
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

pub(super) fn sync_requested_alias_exit_ip(
    service: &ProxyGuardService,
    req_id: &str,
    health_proxy: &UpstreamProxy,
    result: &ProxyProbeResult,
    body: &Value,
) {
    if !health_proxy.enabled {
        return;
    }
    if result.auth_error
        || result
            .error
            .as_deref()
            .is_some_and(is_permanent_tls_cert_error)
    {
        service.invalidate_proxy_exit_ip(req_id, None);
        return;
    }
    let Some(ip) = result.exit_ip.as_ref().filter(|_| result.ok) else {
        return;
    };
    let explicit_sid = body
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let tok = explicit_sid.or_else(|| extract_inline_session_token_from_id(req_id));
    if tok.is_some() || !health_proxy.is_residential_product() {
        service.cache_proxy_exit_ip(req_id, tok, ip, None);
    }
}
