//! Proxy Health & Telemetry Report Handler (`POST /proxies/report`).
//!
//! Clean Architecture: Interface Adapters Submodule (`handlers`).
//! Records proxy outcomes, distinguishes HTTP 429 IP rate limits from consecutive HTTP 403
//! fingerprint/WAF blocks (`LEAK-6`), caches verified sticky `exit_ip` values (`LEAK-4`),
//! and deduplicates cumulative session bandwidth reports (RESI-only GB savings & routine logs).

use super::proxy_pool::extract_or_infer_provider_from_json;
use crate::domain::{
    is_static_or_unmetered_pool, ProxyFeedbackSignal, ProxyReportMetrics, RequestLogEntry,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::{current_utc_time_str, ProxyGuardService};
use serde_json::{json, Value};

/// POST /proxies/report
/// Records proxy health feedback (success or failure/block) to guide `lowest_failures` routing
/// and tracks `consecutive_403_by_provider` fail-fast signals (`LEAK-6`).
#[allow(clippy::too_many_lines)]
pub fn handle_report_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let id = match body.get("id").and_then(|v| v.as_str()) {
        Some(i) if !i.trim().is_empty() => i.trim(),
        _ => return make_error_resp(400, "Missing required 'id' field"),
    };
    let success = match body.get("success").and_then(|v| v.as_bool()) {
        Some(b) => b,
        None => return make_error_resp(400, "Missing required boolean 'success' field"),
    };

    let status_code = body.get("status_code").and_then(|v| v.as_u64());
    let is_auth_error = body
        .get("auth_error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || status_code == Some(407);
    let explicit_rate_limited = body
        .get("rate_limited")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_forbidden_403 = !success && status_code == Some(403);
    let is_rate_limited_429 = !success && (explicit_rate_limited || status_code == Some(429));
    let is_rate_limited = is_rate_limited_429 || is_forbidden_403;
    let cooldown_code = status_code
        .and_then(|c| u16::try_from(c).ok())
        .unwrap_or(429);
    let explicit_error = body
        .get("error")
        .or_else(|| body.get("error_message"))
        .or_else(|| body.get("reason"))
        .or_else(|| body.get("message"))
        .or_else(|| body.get("detail"))
        .or_else(|| body.get("err"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let client_ip = body
        .get("client_ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let session_id = body
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let reported_exit_ip = body
        .get("exit_ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let (provider, provider_inferred) = extract_or_infer_provider_from_json(body);
    let explicit_signal = body
        .get("signal")
        .or_else(|| body.get("outcome"))
        .and_then(|v| v.as_str())
        .and_then(ProxyFeedbackSignal::parse);
    let caller_scope = session_id.as_deref().or(client_ip.as_deref());

    let failure_reason = explicit_error.clone().or_else(|| {
        if is_auth_error {
            Some("HTTP 407 Proxy Authentication Required".to_string())
        } else if let Some(code) = status_code {
            Some(format!("Client reported failure (HTTP {code})"))
        } else if let (Some(ref ip), Some(ref prov)) = (&client_ip, &provider) {
            Some(format!(
                "Client {ip} ({prov}) reported failure (no error detail provided)"
            ))
        } else if let Some(ref ip) = client_ip {
            Some(format!(
                "Client {ip} reported failure (no error detail provided)"
            ))
        } else {
            Some("Client reported failure (no error detail provided)".to_string())
        }
    });

    let force_global = body
        .get("global")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_provider_scoped_cooldown =
        !success && !is_auth_error && is_rate_limited && !force_global && provider.is_some();
    let is_client_scoped_failure =
        !success && !is_auth_error && !is_rate_limited && !force_global && client_ip.is_some();

    let (consecutive_403_count, fail_fast_recommended) = if success {
        service.reset_provider_403(provider.as_deref(), caller_scope);
        (0, false)
    } else if is_forbidden_403 {
        service.record_provider_403(provider.as_deref(), caller_scope, Some(id))
    } else {
        (
            service.consecutive_403_for_provider(provider.as_deref(), caller_scope),
            false,
        )
    };

    let loopback_target = crate::proxy_pool::is_loopback_proxy_id(id);
    if !success && is_auth_error {
        service.record_proxy_auth_failure_with_reason(id, failure_reason.as_deref());
        service.invalidate_proxy_exit_ip(id, None);
    } else if !success && explicit_signal.is_some() {
        if let Some(sig) = explicit_signal {
            service.record_proxy_feedback_signal(
                id,
                provider.as_deref(),
                sig,
                client_ip.as_deref(),
                session_id.as_deref(),
            );
        }
        if force_global || (loopback_target && !is_rate_limited) {
            if is_rate_limited {
                service.record_proxy_rate_limit_cooldown(
                    id,
                    cooldown_code,
                    failure_reason.as_deref(),
                );
            } else {
                service.record_proxy_failure_with_reason(id, failure_reason.as_deref());
            }
        }
    } else if is_provider_scoped_cooldown {
        if let Some(ref prov) = provider {
            service.record_provider_rate_limit_cooldown(id, prov);
        }
    } else if !success && is_rate_limited {
        service.record_proxy_rate_limit_cooldown(id, cooldown_code, failure_reason.as_deref());
        if let Some(ref prov) = provider {
            service.record_provider_proxy_outcome(id, prov, false);
        }
    } else if is_client_scoped_failure {
        if let Some(ref cip) = client_ip {
            service.record_proxy_client_failure(
                id,
                cip,
                provider.as_deref(),
                failure_reason.as_deref(),
            );
        }
        if let Some(ref prov) = provider {
            service.record_provider_proxy_outcome(id, prov, false);
        }
        if loopback_target {
            service.record_proxy_failure_with_reason(id, failure_reason.as_deref());
        }
    } else if !success {
        service.record_proxy_failure_with_reason(id, failure_reason.as_deref());
        if let Some(ref prov) = provider {
            service.record_provider_proxy_outcome(id, prov, false);
        }
    }
    if !success {
        if let Some(ref prov) = provider {
            service.invalidate_client_provider_lease(
                client_ip.as_deref(),
                session_id.as_deref(),
                prov,
            );
        }
    }
    if success {
        if let Some(ref cip) = client_ip {
            service.clear_proxy_client_failure(id, cip, provider.as_deref());
        }
        if let Some(ref prov) = provider {
            service.record_provider_proxy_outcome(id, prov, true);
        }
        if let Some(ref ip) = reported_exit_ip {
            let tok = session_id
                .as_deref()
                .or_else(|| crate::domain::extract_inline_session_token_from_id(id));
            service.cache_proxy_exit_ip(id, tok, ip, None);
        }
        service.record_proxy_result(id, true);
    }

    let report_action = if success {
        "Report OK".to_string()
    } else if is_auth_error {
        "Quarantined (407)".to_string()
    } else if fail_fast_recommended {
        "Fail-Fast (403 Fingerprint/WAF)".to_string()
    } else if is_provider_scoped_cooldown {
        let prov = provider.as_deref().unwrap_or("");
        format!("Cooldown ({cooldown_code} · {prov})")
    } else if is_rate_limited {
        format!("Cooldown ({cooldown_code})")
    } else if let Some(cip) = client_ip.as_deref().filter(|_| is_client_scoped_failure) {
        if let Some(ref prov) = provider {
            format!("Client Blocked ({cip} · {prov})")
        } else {
            format!("Client Blocked ({cip})")
        }
    } else {
        "Report Fail".to_string()
    };
    let report_reason = match (explicit_error, status_code) {
        (Some(err), Some(code)) => format!("HTTP {code}: {err}"),
        (Some(err), None) => err,
        (None, Some(code)) => format!("Client health report (HTTP {code})"),
        (None, None) if !success => failure_reason
            .clone()
            .unwrap_or_else(|| "Client health report failure".to_string()),
        (None, None) => "Client health report".to_string(),
    };

    let explicit_pool = body
        .get("pool")
        .or_else(|| body.get("pool_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let resolved_pool = explicit_pool.unwrap_or_else(|| {
        service.find_proxy_pool(id).unwrap_or_else(|| {
            let host_part = id.split(':').next().unwrap_or(id);
            if crate::domain::is_residential_provider_host(host_part)
                || id.to_ascii_lowercase().contains("resi")
            {
                "residential".to_string()
            } else if service.is_static_proxy_id(id) {
                "static_ip".to_string()
            } else {
                "direct-proxy".to_string()
            }
        })
    });
    let is_static_report =
        is_static_or_unmetered_pool(&resolved_pool) || service.is_static_proxy_id(id);
    let report_metrics = ProxyReportMetrics {
        pool_key: resolved_pool,
        blocked_requests: if is_static_report {
            0
        } else {
            body.get("blocked_requests")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
        },
        forwarded_requests: body
            .get("forwarded_requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        direct_bypassed_requests: body
            .get("direct_bypassed_requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        bytes_saved: if is_static_report {
            0
        } else {
            body.get("bytes_saved")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
        },
        upstream_bytes_used: body
            .get("upstream_bytes_used")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        bytes_tx: body.get("bytes_tx").and_then(|v| v.as_u64()).unwrap_or(0),
        bytes_rx: body.get("bytes_rx").and_then(|v| v.as_u64()).unwrap_or(0),
        cache_hits: body.get("cache_hits").and_then(|v| v.as_u64()).unwrap_or(0),
        cache_bytes_saved: if is_static_report {
            0
        } else {
            body.get("cache_bytes_saved")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
        },
    };
    let explicit_cumulative = body
        .get("cumulative")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || body
            .get("metrics_mode")
            .and_then(|v| v.as_str())
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("cumulative"));
    let (effective_report, delta_applied, skip_record) = service.prepare_report_metrics(
        body,
        id,
        session_id.as_deref(),
        explicit_cumulative,
        report_metrics,
    );
    if !skip_record {
        service.record_proxy_report_metrics(&effective_report);
    }
    let upstream_used_bytes = effective_report.effective_upstream_bytes();
    let estimated_upstream_bytes = effective_report.estimated_upstream_bytes();
    let upstream_unmetered = effective_report.is_upstream_unmetered();
    let heavy_resi_reason = effective_report.heavy_residential_reason();
    let is_heavy_resi_usage = heavy_resi_reason.is_some();
    let final_report_action = if success && is_heavy_resi_usage {
        "Report OK (Heavy RESI)".to_string()
    } else {
        report_action
    };
    let final_report_reason = match effective_report.format_telemetry_summary() {
        Some(summary) if delta_applied => format!("{report_reason} · delta {summary}"),
        Some(summary) => format!("{report_reason} · {summary}"),
        None if delta_applied => format!("{report_reason} · duplicate report (delta 0)"),
        None => report_reason,
    };
    let recommendation = if fail_fast_recommended {
        Some("Consecutive HTTP 403 across 2+ Exit IPs indicates TLS/JS fingerprint or flagged payload; fail fast instead of burning RESI retries")
    } else if is_heavy_resi_usage {
        Some("Route residential browser traffic via mode=intercept (:3128) or CDP Media Guard; avoid global context.route('**/*') which disables Chromium HTTP disk cache")
    } else {
        None
    };
    let retry_recommended = !success && !is_auth_error && !fail_fast_recommended;
    if !(is_static_report && success) {
        service.log_request(RequestLogEntry {
            id: format!("report_{id}"),
            timestamp: current_utc_time_str(),
            method: "REPORT".to_string(),
            url: format!("proxy://{id}"),
            host: id.to_string(),
            action: final_report_action,
            category: "ProxyHealth".to_string(),
            reason: final_report_reason,
            bytes_saved: if is_static_report {
                0
            } else {
                effective_report.bytes_saved
            },
            client_ip,
            upstream_proxy: Some(id.to_string()),
        });
    }
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "id": id,
            "success": success,
            "quarantined": !success && is_auth_error,
            "cooldown": !success && !is_auth_error && is_rate_limited,
            "is_rate_limited_429": is_rate_limited_429,
            "is_forbidden_403": is_forbidden_403,
            "consecutive_403_count": consecutive_403_count,
            "fail_fast_recommended": fail_fast_recommended,
            "retry_recommended": retry_recommended,
            "provider_scoped": is_provider_scoped_cooldown,
            "client_scoped": is_client_scoped_failure,
            "provider": provider,
            "provider_inferred": provider_inferred,
            "upstream_bytes_used": upstream_used_bytes,
            "estimated_upstream_bytes": estimated_upstream_bytes,
            "upstream_unmetered": upstream_unmetered,
            "heavy_resi_usage": is_heavy_resi_usage,
            "heavy_resi_reason": heavy_resi_reason,
            "resi_only_savings": true,
            "static_savings_skipped": is_static_report,
            "delta_applied": delta_applied,
            "recommendation": recommendation,
            "metrics_recorded": true,
            "message": "Proxy health result recorded"
        }),
    )
}
