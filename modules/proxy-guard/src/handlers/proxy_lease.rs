//! Proxy Lease, Health Reporting, Strategy, and Module Proxy Connection Handlers.
//!
//! Clean Architecture: Interface Adapters.

use crate::domain::{
    ProxyReportMetrics, ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, UpstreamProxy,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::{current_utc_time_str, ProxyGuardService};
use serde_json::{json, Value};

/// POST /proxies/strategy
pub fn handle_set_strategy(body: &Value, service: &ProxyGuardService) -> Value {
    let strat_str =
        match body.get("strategy").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return make_error_resp(
                400,
                "Missing 'strategy' field (round_robin, random, sticky_session, lowest_failures, dynamic_clean)",
            ),
        };

    let strat = match ProxyRotationStrategy::parse(strat_str) {
        Some(s) => s,
        None => return make_error_resp(400, "Unknown rotation strategy"),
    };

    match service.set_strategy(strat) {
        Ok(_) => make_json_resp(
            200,
            json!({
                "status": "ok",
                "message": format!("Strategy updated to {:?}", strat)
            }),
        ),
        Err(e) => make_error_resp(500, &e),
    }
}

/// POST /proxies/restore-all
/// Clears 407 quarantine and resets failure counts across all registered proxies.
pub fn handle_restore_all_proxies(service: &ProxyGuardService) -> Value {
    match service.restore_unhealthy_proxies() {
        Ok(restored) => make_json_resp(
            200,
            json!({
                "status": "ok",
                "restored_count": restored,
                "message": if restored > 0 {
                    format!("Restored {restored} unhealthy/quarantined proxy record(s)")
                } else {
                    "All proxies are already healthy".to_string()
                }
            }),
        ),
        Err(e) => make_error_resp(500, &e),
    }
}

/// POST /proxies/report
/// Records proxy health feedback (success or failure/block) to guide `lowest_failures` routing.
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
    let is_rate_limited = body
        .get("rate_limited")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || status_code == Some(429)
        || status_code == Some(403);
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
    let provider = body
        .get("provider")
        .or_else(|| body.get("service"))
        .or_else(|| body.get("target_provider"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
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

    if !success && is_auth_error {
        service.record_proxy_auth_failure_with_reason(id, failure_reason.as_deref());
    } else if is_provider_scoped_cooldown {
        if let Some(ref prov) = provider {
            service.record_provider_rate_limit_cooldown(id, prov);
        }
    } else if !success && is_rate_limited {
        service.record_proxy_rate_limit_cooldown(id, cooldown_code, failure_reason.as_deref());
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
    } else if !success {
        service.record_proxy_failure_with_reason(id, failure_reason.as_deref());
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
        service.record_proxy_result(id, true);
    }
    let report_action = if success {
        "Report OK".to_string()
    } else if is_auth_error {
        "Quarantined (407)".to_string()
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
            } else {
                "direct-proxy".to_string()
            }
        })
    });
    let report_metrics = ProxyReportMetrics {
        pool_key: resolved_pool,
        blocked_requests: body
            .get("blocked_requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        forwarded_requests: body
            .get("forwarded_requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        direct_bypassed_requests: body
            .get("direct_bypassed_requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        bytes_saved: body
            .get("bytes_saved")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        upstream_bytes_used: body
            .get("upstream_bytes_used")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        bytes_tx: body.get("bytes_tx").and_then(|v| v.as_u64()).unwrap_or(0),
        bytes_rx: body.get("bytes_rx").and_then(|v| v.as_u64()).unwrap_or(0),
        cache_hits: body.get("cache_hits").and_then(|v| v.as_u64()).unwrap_or(0),
        cache_bytes_saved: body
            .get("cache_bytes_saved")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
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
    let recommendation = is_heavy_resi_usage.then_some(
        "Route residential browser traffic via mode=intercept (:3128) or CDP Media Guard; avoid global context.route('**/*') which disables Chromium HTTP disk cache",
    );
    service.log_request(RequestLogEntry {
        id: format!("report_{id}"),
        timestamp: current_utc_time_str(),
        method: "REPORT".to_string(),
        url: format!("proxy://{id}"),
        host: id.to_string(),
        action: final_report_action,
        category: "ProxyHealth".to_string(),
        reason: final_report_reason,
        bytes_saved: effective_report.bytes_saved,
        client_ip,
        upstream_proxy: Some(id.to_string()),
    });
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "id": id,
            "success": success,
            "quarantined": !success && is_auth_error,
            "cooldown": !success && !is_auth_error && is_rate_limited,
            "provider_scoped": is_provider_scoped_cooldown,
            "client_scoped": is_client_scoped_failure,
            "provider": provider,
            "upstream_bytes_used": upstream_used_bytes,
            "estimated_upstream_bytes": estimated_upstream_bytes,
            "upstream_unmetered": upstream_unmetered,
            "heavy_resi_usage": is_heavy_resi_usage,
            "heavy_resi_reason": heavy_resi_reason,
            "delta_applied": delta_applied,
            "recommendation": recommendation,
            "metrics_recorded": true,
            "message": "Proxy health result recorded"
        }),
    )
}

pub(crate) fn extract_hostname(raw_host: &str) -> Option<&str> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        &trimmed[..=end]
    } else {
        trimmed.split_once(':').map(|(h, _)| h).unwrap_or(trimmed)
    };
    if host.is_empty() || host.contains(['/', ' ', '\t', '@']) {
        return None;
    }
    Some(host)
}

pub(crate) fn resolve_module_proxy_endpoint(
    request_host: Option<&str>,
    listener_port: u16,
    detected_public_ip: Option<&str>,
    behind_cloudflare: bool,
) -> (String, u16, String) {
    let fallback_port = if listener_port > 0 {
        listener_port
    } else {
        3128
    };
    if let Ok(explicit_url) = std::env::var("PROXY_GUARD_INTERCEPTOR_URL") {
        let trimmed = explicit_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return normalize_interceptor_url(trimmed, fallback_port);
        }
    }
    let env_host = std::env::var("PROXY_GUARD_PUBLIC_HOST")
        .ok()
        .and_then(|s| extract_hostname(&s).map(str::to_string));
    let direct_req_host = if behind_cloudflare {
        None
    } else {
        request_host.and_then(extract_hostname).map(str::to_string)
    };
    let detected = detected_public_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let host = env_host
        .or(direct_req_host)
        .or(detected)
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let server = format!("http://{host}:{fallback_port}");
    (host, fallback_port, server)
}

pub(crate) fn apply_server_protocol(query_val: &Value, raw_server: String) -> String {
    let is_socks5 = query_val
        .get("protocol")
        .and_then(|v| v.as_str())
        .is_some_and(|p| {
            let t = p.trim();
            t.eq_ignore_ascii_case("socks5") || t.eq_ignore_ascii_case("socks5h")
        });
    if is_socks5 {
        let rest = raw_server
            .split_once("://")
            .map_or(raw_server.as_str(), |(_, r)| r);
        format!("socks5://{rest}")
    } else {
        raw_server
    }
}

pub(super) fn resolve_interceptor_server(
    query_val: &Value,
    listener_port: u16,
    detected_public_ip: Option<&str>,
) -> String {
    let req_host = query_val.get("request_host").and_then(|v| v.as_str());
    let behind_cf = query_val
        .get("behind_cloudflare")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let raw =
        resolve_module_proxy_endpoint(req_host, listener_port, detected_public_ip, behind_cf).2;
    apply_server_protocol(query_val, raw)
}

fn parse_server_host_port_parts(server: &str, fallback_port: u16) -> (String, u16, bool) {
    let rest = server
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(server)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(server);
    let authority = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
    if authority.starts_with('[') {
        if let Some((h, after)) = authority.split_once(']') {
            if let Some(port) = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
            {
                return (format!("{h}]"), port, true);
            }
            return (format!("{h}]"), fallback_port, false);
        }
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                if port > 0 {
                    return (h.to_string(), port, true);
                }
            }
        }
    }
    (authority.to_string(), fallback_port, false)
}

fn parse_server_host_port(server: &str, fallback_port: u16) -> (String, u16) {
    let (h, p, _) = parse_server_host_port_parts(server, fallback_port);
    (h, p)
}

fn normalize_interceptor_url(trimmed: &str, fallback_port: u16) -> (String, u16, String) {
    let (h, p, has_explicit_port) = parse_server_host_port_parts(trimmed, fallback_port);
    if has_explicit_port {
        return (h, p, trimmed.to_string());
    }
    let (scheme, after_scheme) = match trimmed.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("http", trimmed),
    };
    let split_idx = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (auth, suffix) = after_scheme.split_at(split_idx);
    let normalized = format!("{scheme}://{auth}:{p}{suffix}");
    (h, p, normalized)
}

/// Forces `http://` scheme on an interceptor URL for Playwright / Camoufox HTTP→SOCKS5 bridging
/// (Playwright & Firefox/Camoufox reject authenticated `socks5://` proxy URLs).
pub(crate) fn force_http_bridge_scheme(server: &str) -> String {
    if let Some((_, rest)) = server.split_once("://") {
        format!("http://{rest}")
    } else {
        format!("http://{server}")
    }
}

pub(crate) fn parse_bool_flag(val: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .find_map(|k| val.get(*k))
        .and_then(|v| {
            v.as_bool().or_else(|| {
                v.as_str().map(|s| {
                    matches!(
                        s.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                })
            })
        })
        .unwrap_or(false)
}

pub(crate) fn format_module_proxy_account(
    pool: Option<&str>,
    country: Option<&str>,
    session: Option<&str>,
    provider: Option<&str>,
    round_robin: bool,
    dynamic_clean: bool,
    preferred_id: Option<&str>,
) -> String {
    let pool_str = pool.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("");
    let cc_str = country
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let sess_str = session
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let prov_opt = provider.map(str::trim).filter(|s| !s.is_empty());
    let has_scope = !pool_str.is_empty() || !cc_str.is_empty() || !sess_str.is_empty();

    if round_robin {
        return match (prov_opt, has_scope) {
            (Some(prov), _) => format!("{pool_str}~{cc_str}~{sess_str}~{prov}~rr"),
            (None, true) => format!("{pool_str}~{cc_str}~{sess_str}~rr"),
            (None, false) => "rr".to_string(),
        };
    }
    if dynamic_clean {
        return match (prov_opt, has_scope) {
            (Some(prov), _) => format!("{pool_str}~{cc_str}~{sess_str}~{prov}~clean"),
            (None, true) => format!("{pool_str}~{cc_str}~{sess_str}~clean"),
            (None, false) => "clean".to_string(),
        };
    }
    if let Some(prov) = prov_opt {
        return format!("{pool_str}~{cc_str}~{sess_str}~{prov}");
    }
    if has_scope {
        return format!("{pool_str}~{cc_str}~{sess_str}");
    }
    if let Some(pid) = preferred_id.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("id-{pid}");
    }
    "auto".to_string()
}

pub(crate) fn build_module_proxy_credentials(
    proxy: &UpstreamProxy,
    query: &ProxySelectionQuery,
) -> (String, &'static str) {
    if query.round_robin {
        let pool_opt = if query.session_id.is_some() {
            proxy.pool_name.as_deref().or(query.pool.as_deref())
        } else {
            query.pool.as_deref()
        };
        let cc_opt = if query.session_id.is_some() {
            proxy.country.as_deref().or(query.country.as_deref())
        } else {
            query.country.as_deref()
        };
        let account = format_module_proxy_account(
            pool_opt,
            cc_opt,
            query.session_id.as_deref(),
            query.provider.as_deref(),
            true,
            false,
            None,
        );
        return (account, "x");
    }
    if let Some(ref session) = query.session_id {
        let account = format_module_proxy_account(
            proxy.pool_name.as_deref().or(query.pool.as_deref()),
            proxy.country.as_deref().or(query.country.as_deref()),
            Some(session.as_str()),
            query.provider.as_deref(),
            false,
            query.dynamic_clean,
            None,
        );
        return (account, "x");
    }
    (format!("id-{}", proxy.id), "x")
}

fn percent_encode_userinfo(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

fn build_authenticated_proxy_url(server: &str, username: &str, password: &str) -> String {
    let encoded_user = percent_encode_userinfo(username);
    let encoded_pass = percent_encode_userinfo(password);
    if let Some((scheme, rest)) = server.split_once("://") {
        format!("{scheme}://{encoded_user}:{encoded_pass}@{rest}")
    } else {
        format!("http://{encoded_user}:{encoded_pass}@{server}")
    }
}

pub fn build_module_proxy_json(
    server: &str,
    listener_port: u16,
    account: &str,
    password: &str,
    password_required: bool,
) -> Value {
    let fallback_port = if listener_port > 0 {
        listener_port
    } else {
        3128
    };
    let (host, port) = parse_server_host_port(server, fallback_port);
    let is_socks5 = server.starts_with("socks5://") || server.starts_with("socks5h://");
    let protocol = if is_socks5 { "socks5" } else { "http" };
    let http_server = force_http_bridge_scheme(server);
    let http_authed_url = build_authenticated_proxy_url(&http_server, account, password);
    let authed_url = if is_socks5 {
        build_authenticated_proxy_url(server, account, password)
    } else {
        http_authed_url.clone()
    };
    let local_url =
        build_authenticated_proxy_url(&format!("{protocol}://127.0.0.1:{port}"), account, password);
    let socks5_url =
        build_authenticated_proxy_url(&format!("socks5://{host}:{port}"), account, password);
    let ssh_tunnel = format!("ssh -N -L {port}:127.0.0.1:{port} ubuntu@{host}");
    json!({
        "enabled": listener_port > 0,
        "protocol": protocol,
        "server_address": host,
        "host": host,
        "port": port,
        "account": account,
        "username": account,
        "password": password,
        "password_required": password_required,
        "server": server,
        "http_proxy": http_authed_url,
        "https_proxy": http_authed_url,
        "socks5_proxy": socks5_url,
        "url": authed_url,
        "local_url": local_url,
        "ssh_tunnel": ssh_tunnel,
        "playwright_config": {
            "server": server,
            "username": account,
            "password": password
        }
    })
}

/// GET /module-proxy
pub fn handle_get_module_proxy(query_val: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let listener_port = service.get_proxy_listener_port();
    let behind_cf = query_val
        .get("behind_cloudflare")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let detected_ip = service.get_detected_public_ip();
    let server = resolve_interceptor_server(query_val, listener_port, detected_ip.as_deref());

    let pool = query_val
        .get("pool")
        .or_else(|| query_val.get("pool_name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let country = query_val
        .get("country")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let session = query_val
        .get("session_id")
        .or_else(|| query_val.get("session"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let provider = query_val
        .get("provider")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let preferred_id = query_val
        .get("preferred_id")
        .or_else(|| query_val.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let round_robin = parse_bool_flag(query_val, &["round_robin", "round_robin_proxy"]);
    let dynamic_clean = parse_bool_flag(query_val, &["dynamic_clean", "clean_balance"]);

    let account = format_module_proxy_account(
        pool,
        country.as_deref(),
        session,
        provider.as_deref(),
        round_robin,
        dynamic_clean,
        preferred_id,
    );

    let password_required = service.get_proxy_auth_password().is_some();
    let module_pw = if password_required {
        "<PROXY_PASSWORD>"
    } else {
        "x"
    };
    let mut payload = json!({
        "status": "ok",
        "interceptor_server": server,
        "behind_cloudflare": behind_cf,
        "module_proxy": build_module_proxy_json(
            &server,
            listener_port,
            &account,
            module_pw,
            password_required,
        )
    });
    if behind_cf {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "cloudflare_note".to_string(),
                Value::String(
                    "Gateway hostname is behind Cloudflare CDN, which drops port 3128. Connect using the direct origin IP (with TCP 3128 open in firewall), SSH tunnel (ssh_tunnel), or 127.0.0.1 on the gateway host.".to_string(),
                ),
            );
        }
    }
    make_json_resp(200, payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_interceptor_url_appends_missing_port() {
        let (h, p, server) = normalize_interceptor_url("http://proxy.example", 3128);
        assert_eq!(h, "proxy.example");
        assert_eq!(p, 3128);
        assert_eq!(server, "http://proxy.example:3128");

        let (h2, p2, server2) = normalize_interceptor_url("https://gw.example:8443/path", 3128);
        assert_eq!(h2, "gw.example");
        assert_eq!(p2, 8443);
        assert_eq!(server2, "https://gw.example:8443/path");
    }

    #[test]
    fn test_build_authenticated_proxy_url_encodes_userinfo() {
        let url =
            build_authenticated_proxy_url("http://127.0.0.1:3128", "pool~US:a@b", "p@ss:w/rd#1");
        let expected = format!(
            "{}://{}:{}@127.0.0.1:3128",
            "http", "pool~US%3Aa%40b", "p%40ss%3Aw%2Frd%231"
        );
        assert_eq!(url, expected);
    }

    #[test]
    fn test_resolve_module_proxy_endpoint_uses_loopback_fallback() {
        let (host, port, server) = resolve_module_proxy_endpoint(None, 3128, None, false);
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 3128);
        assert_eq!(server, "http://127.0.0.1:3128");
    }
}
