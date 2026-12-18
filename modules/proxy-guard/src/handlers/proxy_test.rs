//! Live Upstream Proxy Test Request Handler.
//!
//! Clean Architecture: Interface Adapters Layer.
//! Handles `POST /proxies/test` (and `GET /proxies/test`) to verify live upstream proxy
//! connectivity, authentication (including HTTP 407), TLS SNI, latency, and exit IP.

use super::proxy_test_batch::probe_group_proxy_hosts;
pub use super::proxy_test_batch::{handle_test_all_proxies, ProxyGroupHostTest};
use crate::domain::{
    extract_suggested_san_hostname_from_tls_error, is_permanent_tls_cert_error, ProxyProtocol,
    ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, UpstreamProxy,
    UpstreamProxyUpdate,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::proxy_server::probe::{
    probe_upstream_proxy, ProxyProbeResult, DEFAULT_PROBE_TARGET_URL, DEFAULT_PROBE_TIMEOUT_SECS,
};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::{current_utc_time_str, ProxyGuardService};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct ProxyTestReport {
    pub result: ProxyProbeResult,
    pub group_test: bool,
    pub group_size: usize,
    pub healthy_count: usize,
    pub group_results: Vec<ProxyGroupHostTest>,
    pub learned_tls_sni: Option<String>,
}

impl ProxyTestReport {
    pub fn to_json_payload(&self, ok_status_word: &str) -> Value {
        let status = if self.result.ok {
            ok_status_word
        } else {
            "error"
        };
        let mut payload = if self.group_test {
            json!({
                "status": status,
                "result": self.result,
                "group_test": true,
                "group_size": self.group_size,
                "healthy_count": self.healthy_count,
                "group_results": self.group_results
            })
        } else {
            json!({
                "status": status,
                "result": self.result
            })
        };
        if let (Some(ref sni), Some(obj)) = (&self.learned_tls_sni, payload.as_object_mut()) {
            obj.insert("learned_tls_sni".to_string(), Value::String(sni.clone()));
        }
        payload
    }
}

fn resolve_proxy_for_test_id(
    proxies: Vec<UpstreamProxy>,
    requested_id: &str,
) -> Option<UpstreamProxy> {
    if let Some(exact) = proxies.iter().find(|p| p.id == requested_id) {
        return Some(exact.clone());
    }
    if let Some(by_identity) = proxies
        .iter()
        .find(|p| crate::proxy_pool::same_proxy_identity(p, requested_id))
    {
        return Some(by_identity.clone());
    }
    if requested_id.splitn(3, ':').nth(2).is_none() {
        if let Some(by_host_port) = proxies
            .into_iter()
            .find(|p| format!("{}:{}", p.host, p.port).eq_ignore_ascii_case(requested_id))
        {
            return Some(by_host_port);
        }
    }
    None
}

fn materialize_sticky_test_target(
    base: &UpstreamProxy,
    requested_id: &str,
    body: &Value,
) -> UpstreamProxy {
    let req_country = body
        .get("country")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let req_session = body
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut target = base.clone();
    if let Some(cc) = req_country {
        let already_matches = target
            .country
            .as_deref()
            .is_some_and(|pc| crate::domain::countries_match(pc, cc));
        if !already_matches {
            if let Some(adapted) = target.adapt_country(cc) {
                target = adapted;
            }
        }
    }
    if let Some(sid) = req_session {
        target = target.with_sticky_session_for(sid, req_country);
    } else if let Some(inline_tok) =
        crate::domain::extract_inline_session_token_from_id(requested_id)
    {
        target = target.with_pinned_session_token(inline_tok, req_country);
    }
    target.with_concrete_lease_id()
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
    if result.ok {
        service.record_proxy_result(&proxy.id, true);
        if let Some(ref ip) = result.exit_ip {
            let explicit_sid = body
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let inline_tok = probed_alias_id
                .and_then(crate::domain::extract_inline_session_token_from_id)
                .or_else(|| crate::domain::extract_inline_session_token_from_id(&proxy.id));
            let session_tok = explicit_sid.or(inline_tok);
            if session_tok.is_some() || !proxy.is_residential_product() {
                service.cache_proxy_exit_ip(&proxy.id, session_tok, ip, None);
                if let Some(alias) = probed_alias_id.filter(|a| *a != proxy.id) {
                    service.cache_proxy_exit_ip(alias, session_tok, ip, None);
                }
            }
        }
    } else if result.auth_error || permanent_tls_err {
        service.record_proxy_auth_failure_with_reason(&proxy.id, result.error.as_deref());
        service.invalidate_proxy_exit_ip(&proxy.id, None);
        if let Some(alias) = probed_alias_id.filter(|a| *a != proxy.id) {
            service.invalidate_proxy_exit_ip(alias, None);
        }
    } else {
        service.record_proxy_failure_with_reason(&proxy.id, result.error.as_deref());
    }

    let action = match group_counts {
        Some((healthy, total)) if healthy == total => {
            format!("Group Test {healthy}/{total} OK ({}ms)", result.latency_ms)
        }
        Some((healthy, total)) if healthy > 0 => format!("Group Test Partial {healthy}/{total}"),
        Some((_, total)) if result.auth_error => format!("Group Test 407 (0/{total})"),
        Some((_, total)) => format!("Group Test Failed (0/{total})"),
        None => {
            if result.ok {
                format!("Test OK ({}ms)", result.latency_ms)
            } else if result.auth_error {
                "Test 407 (Quarantined)".to_string()
            } else if permanent_tls_err {
                "Test TLS Cert Invalid (Quarantined)".to_string()
            } else {
                "Test Failed".to_string()
            }
        }
    };
    let reason = match (&result.exit_ip, &result.error) {
        (Some(ip), Some(err)) => format!(
            "exit_ip={ip} | {}",
            err.chars().take(100).collect::<String>()
        ),
        (Some(ip), None) => format!("exit_ip={ip} status={}", result.http_status.unwrap_or(0)),
        (None, Some(err)) => err.chars().take(160).collect(),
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

/// Executes a proxy probe against an explicit `id` (probing all concrete hosts if it is a Group Proxy),
/// an ad-hoc `url`, or the next selected pool proxy.
pub fn execute_proxy_test_report(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<ProxyTestReport, (u16, String)> {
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
    let auto_learn_tls_sni = super::proxy_lease::parse_bool_flag(
        body,
        &["auto_learn_tls_sni", "auto_fix_tls_sni", "auto_heal_sni"],
    );

    let requested_id_opt = body
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (mut health_proxy, mut probe_proxy, is_registered) = if let Some(raw_url) = body
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut parsed = UpstreamProxy::parse(raw_url, None, None, None)
            .map_err(|e| (400, format!("Invalid proxy URL: {e}")))?;
        if let Some(sni_raw) = body
            .get("tls_sni")
            .or_else(|| body.get("sni"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parsed = parsed
                .with_tls_sni(Some(sni_raw.to_string()), true)
                .map_err(|e| (400, e))?;
        }
        let host_clean = parsed
            .host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let is_metadata_or_link_local = host_clean == "metadata.google.internal"
            || host_clean.ends_with(".internal")
            || host_clean
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| match ip {
                    std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
                    std::net::IpAddr::V6(v6) => {
                        let seg0 = v6.segments()[0];
                        (seg0 & 0xffc0) == 0xfe80 || v6.is_unspecified()
                    }
                });
        if is_metadata_or_link_local {
            return Err((
                400,
                "Proxy URL host blocked by SSRF protection (metadata/link-local)".to_string(),
            ));
        }
        let listener_port = service.get_proxy_listener_port();
        if listener_port > 0
            && parsed.port == listener_port
            && matches!(host_clean.as_str(), "127.0.0.1" | "localhost" | "::1")
        {
            if let (Some(ref mut auth), Some(saved_pw)) =
                (&mut parsed.auth, service.get_proxy_auth_password())
            {
                if auth.password == "<PROXY_PASSWORD>" {
                    auth.password = saved_pw;
                }
            }
        }
        (parsed.clone(), parsed, false)
    } else if let Some(id) = requested_id_opt {
        let found = resolve_proxy_for_test_id(service.list_proxies(), id)
            .ok_or_else(|| (404, format!("Proxy with ID '{id}' not found in pool")))?;
        let group_size = found.group_size();
        if group_size > 1 {
            let (result, healthy_count, group_results) =
                probe_group_proxy_hosts(&found, target_url, timeout_secs)?;
            if record_health {
                let host_outcomes: Vec<(String, bool, u64)> = group_results
                    .iter()
                    .map(|r| {
                        let ttl = if r.probe.auth_error { 3600 } else { 900 };
                        (r.host.clone(), r.probe.ok, ttl)
                    })
                    .collect();
                service.record_group_host_health(&found.id, &host_outcomes);
                record_test_health_and_log(
                    service,
                    &found,
                    Some(id),
                    target_url,
                    &result,
                    Some((healthy_count, group_results.len())),
                    body,
                );
            }
            return Ok(ProxyTestReport {
                result,
                group_test: true,
                group_size,
                healthy_count,
                group_results,
                learned_tls_sni: None,
            });
        }
        let materialized = materialize_sticky_test_target(&found, id, body);
        (found, materialized, true)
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
            region: body
                .get("region")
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
            dynamic_clean: super::proxy_lease::parse_bool_flag(
                body,
                &["dynamic_clean", "clean_balance"],
            ),
            round_robin: super::proxy_lease::parse_bool_flag(
                body,
                &["round_robin", "round_robin_proxy"],
            ),
            ..Default::default()
        };
        let selected = service.select_proxy(&query).ok_or_else(|| {
            (
                404,
                "No healthy upstream proxy available in pool".to_string(),
            )
        })?;
        (selected.clone(), selected.with_concrete_lease_id(), true)
    };

    let mut learned_tls_sni = None;
    let mut result =
        probe_upstream_proxy(&probe_proxy, target_url, timeout_secs).map_err(|e| (400, e))?;
    if !result.ok
        && auto_learn_tls_sni
        && probe_proxy.protocol == ProxyProtocol::Https
        && probe_proxy.is_raw_ip_host()
        && !probe_proxy.has_custom_tls_sni()
    {
        if let Some(suggested) = result
            .error
            .as_deref()
            .and_then(extract_suggested_san_hostname_from_tls_error)
        {
            if is_registered {
                if let Ok(patch) = UpstreamProxyUpdate::from_json(&json!({
                    "id": health_proxy.id,
                    "tls_sni": suggested,
                    "reset_health": true
                })) {
                    if let Ok(updated) = service.update_proxy(patch) {
                        health_proxy = updated.clone();
                        probe_proxy = if let Some(id) = requested_id_opt {
                            materialize_sticky_test_target(&updated, id, body)
                        } else {
                            updated.with_concrete_lease_id()
                        };
                        if let Ok(retried) =
                            probe_upstream_proxy(&probe_proxy, target_url, timeout_secs)
                        {
                            learned_tls_sni = Some(suggested);
                            result = retried;
                        }
                    }
                }
            } else if let Ok(updated_adhoc) = probe_proxy
                .clone()
                .with_tls_sni(Some(suggested.clone()), true)
            {
                if let Ok(retried) = probe_upstream_proxy(&updated_adhoc, target_url, timeout_secs)
                {
                    learned_tls_sni = Some(suggested);
                    probe_proxy = updated_adhoc;
                    result = retried;
                }
            }
        }
    }

    if is_registered && record_health {
        record_test_health_and_log(
            service,
            &health_proxy,
            Some(probe_proxy.id.as_str()),
            target_url,
            &result,
            None,
            body,
        );
        if let Some(req_id) =
            requested_id_opt.filter(|r| *r != health_proxy.id && *r != probe_proxy.id)
        {
            if result.auth_error
                || result
                    .error
                    .as_deref()
                    .is_some_and(is_permanent_tls_cert_error)
            {
                service.invalidate_proxy_exit_ip(req_id, None);
            } else if let Some(ip) = result.exit_ip.as_ref().filter(|_| result.ok) {
                let explicit_sid = body
                    .get("session_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let tok = explicit_sid
                    .or_else(|| crate::domain::extract_inline_session_token_from_id(req_id));
                if tok.is_some() || !health_proxy.is_residential_product() {
                    service.cache_proxy_exit_ip(req_id, tok, ip, None);
                }
            }
        }
    }

    Ok(ProxyTestReport {
        healthy_count: usize::from(result.ok),
        result,
        group_test: false,
        group_size: 1,
        group_results: Vec::new(),
        learned_tls_sni,
    })
}

/// Executes a proxy probe against an explicit `id`, ad-hoc `url`, or next selected pool proxy.
pub fn execute_proxy_test(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<ProxyProbeResult, (u16, String)> {
    execute_proxy_test_report(body, service).map(|report| report.result)
}

/// POST /proxies/test (and GET /proxies/test)
pub fn handle_test_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    match execute_proxy_test_report(body, service) {
        Ok(report) => make_json_resp(200, report.to_json_payload("ok")),
        Err((code, msg)) => make_error_resp(code, &msg),
    }
}
