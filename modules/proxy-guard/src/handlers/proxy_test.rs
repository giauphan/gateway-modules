//! Live Upstream Proxy Test Request Handler.
//!
//! Clean Architecture: Interface Adapters Layer.
//! Handles `POST /proxies/test` (and `GET /proxies/test`) to verify live upstream proxy
//! connectivity, authentication (including HTTP 407), TLS SNI, latency ceilings, and exit IP.

use super::proxy_lease_clean::parse_u64_loose;
use super::proxy_test_batch::probe_group_proxy_hosts;
pub use super::proxy_test_batch::{handle_test_all_proxies, ProxyGroupHostTest};
pub(super) use super::proxy_test_health::record_test_health_and_log;
use super::proxy_test_health::sync_requested_alias_exit_ip;
use crate::domain::{
    extract_country_query_from_json, extract_exclude_countries_from_json,
    extract_suggested_san_hostname_from_tls_error, extract_tls_sni_from_json_obj,
    is_permanent_tls_cert_error, ProxyProtocol, ProxyRotationStrategy, ProxySelectionQuery,
    UpstreamProxy, UpstreamProxyUpdate,
};
use crate::ports::ProxyPoolManagementPort;
use crate::proxy_server::probe::{
    probe_upstream_proxy, probe_upstream_proxy_ms, ProxyProbeResult, DEFAULT_PROBE_TARGET_URL,
    DEFAULT_PROBE_TIMEOUT_SECS,
};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::ProxyGuardService;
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

struct AutoLearnSniContext<'a> {
    is_registered: bool,
    requested_id_opt: Option<&'a str>,
    body: &'a Value,
    target_url: &'a str,
    timeout_secs: u64,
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
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let req_session = body
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut target = base.clone();
    if let Some(cc) = req_country {
        let already_matches = target
            .country
            .as_deref()
            .is_some_and(|pc| crate::domain::countries_match(pc, cc))
            && !target.has_auth_country_mismatch(cc);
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

fn is_metadata_or_link_local_host(host_clean: &str) -> bool {
    host_clean == "metadata.google.internal"
        || host_clean.ends_with(".internal")
        || host_clean
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| match ip {
                std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
                std::net::IpAddr::V6(v6) => {
                    let seg0 = v6.segments()[0];
                    (seg0 & 0xffc0) == 0xfe80 || v6.is_unspecified()
                }
            })
}

fn resolve_adhoc_url_test_target(
    raw_url: &str,
    body: &Value,
    service: &ProxyGuardService,
) -> Result<(UpstreamProxy, UpstreamProxy, bool), (u16, String)> {
    let mut parsed = UpstreamProxy::parse(raw_url, None, None, None)
        .map_err(|e| (400, format!("Invalid proxy URL: {e}")))?;
    if let Some(obj) = body.as_object() {
        if let Some(sni_patch) = extract_tls_sni_from_json_obj(obj).map_err(|e| (400, e))? {
            parsed = parsed.with_tls_sni(sni_patch, true).map_err(|e| (400, e))?;
        }
    }
    let host_clean = parsed
        .host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if is_metadata_or_link_local_host(&host_clean) {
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
    Ok((parsed.clone(), parsed, false))
}

fn select_pool_test_target(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<(UpstreamProxy, UpstreamProxy, bool), (u16, String)> {
    let strategy = body
        .get("strategy")
        .and_then(Value::as_str)
        .and_then(ProxyRotationStrategy::parse);
    let query = ProxySelectionQuery {
        country: extract_country_query_from_json(body),
        region: body
            .get("region")
            .and_then(Value::as_str)
            .map(str::to_string),
        pool: body
            .get("pool")
            .or_else(|| body.get("pool_name"))
            .and_then(Value::as_str)
            .map(str::to_string),
        tag: body.get("tag").and_then(Value::as_str).map(str::to_string),
        session_id: body
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        strategy,
        dynamic_clean: super::proxy_lease::parse_bool_flag(
            body,
            &["dynamic_clean", "clean_balance"],
        ),
        round_robin: super::proxy_lease::parse_bool_flag(
            body,
            &["round_robin", "round_robin_proxy"],
        ),
        exclude_countries: extract_exclude_countries_from_json(body),
        ..Default::default()
    };
    let selected = service.select_proxy(&query).ok_or_else(|| {
        (
            404,
            "No healthy upstream proxy available in pool".to_string(),
        )
    })?;
    Ok((selected.clone(), selected.with_concrete_lease_id(), true))
}

fn maybe_auto_learn_raw_ip_tls_sni(
    service: &ProxyGuardService,
    health_proxy: &mut UpstreamProxy,
    probe_proxy: &mut UpstreamProxy,
    result: &mut ProxyProbeResult,
    ctx: &AutoLearnSniContext<'_>,
) -> Option<String> {
    if result.ok
        || probe_proxy.protocol != ProxyProtocol::Https
        || !probe_proxy.is_raw_ip_host()
        || probe_proxy.has_custom_tls_sni()
    {
        return None;
    }
    let suggested = result
        .error
        .as_deref()
        .and_then(extract_suggested_san_hostname_from_tls_error)?;
    if ctx.is_registered {
        let patch = UpstreamProxyUpdate::from_json(&json!({
            "id": health_proxy.id,
            "tls_sni": suggested,
            "reset_health": true
        }))
        .ok()?;
        let updated = service.update_proxy(patch).ok()?;
        *health_proxy = updated.clone();
        *probe_proxy = match ctx.requested_id_opt {
            Some(id) => materialize_sticky_test_target(&updated, id, ctx.body),
            None => updated.with_concrete_lease_id(),
        };
        let retried = probe_upstream_proxy(probe_proxy, ctx.target_url, ctx.timeout_secs).ok()?;
        *result = retried;
        return Some(suggested);
    }
    let updated_adhoc = probe_proxy
        .clone()
        .with_tls_sni(Some(suggested.clone()), true)
        .ok()?;
    let retried = probe_upstream_proxy(&updated_adhoc, ctx.target_url, ctx.timeout_secs).ok()?;
    *probe_proxy = updated_adhoc;
    *result = retried;
    Some(suggested)
}

fn execute_group_proxy_test(
    found: &UpstreamProxy,
    requested_id: &str,
    target_url: &str,
    timeout_secs: u64,
    record_health: bool,
    body: &Value,
    service: &ProxyGuardService,
) -> Result<ProxyTestReport, (u16, String)> {
    let group_size = found.group_size();
    let (result, healthy_count, group_results) =
        probe_group_proxy_hosts(found, target_url, timeout_secs)?;
    if record_health {
        let host_outcomes: Vec<(String, bool, u64)> = group_results
            .iter()
            .map(|r| {
                let is_perm_tls = r
                    .probe
                    .error
                    .as_deref()
                    .is_some_and(is_permanent_tls_cert_error);
                let ttl = if r.probe.auth_error || is_perm_tls {
                    3600
                } else {
                    900
                };
                (r.host.clone(), r.probe.ok, ttl)
            })
            .collect();
        service.record_group_host_health(&found.id, &host_outcomes);
        record_test_health_and_log(
            service,
            found,
            Some(requested_id),
            target_url,
            &result,
            Some((healthy_count, group_results.len())),
            body,
        );
    }
    Ok(ProxyTestReport {
        result,
        group_test: true,
        group_size,
        healthy_count,
        group_results,
        learned_tls_sni: None,
    })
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
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROBE_TARGET_URL);
    let timeout_secs = body
        .get("timeout_secs")
        .and_then(parse_u64_loose)
        .unwrap_or(DEFAULT_PROBE_TIMEOUT_SECS);
    let max_latency_ms = body
        .get("max_latency_ms")
        .and_then(parse_u64_loose)
        .filter(|&ms| ms > 0);
    let record_health = body
        .get("record_health")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let auto_learn_tls_sni = super::proxy_lease::parse_bool_flag(
        body,
        &["auto_learn_tls_sni", "auto_fix_tls_sni", "auto_heal_sni"],
    );
    let requested_id_opt = body
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (mut health_proxy, mut probe_proxy, is_registered) = if let Some(raw_url) = body
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        resolve_adhoc_url_test_target(raw_url, body, service)?
    } else if let Some(id) = requested_id_opt {
        let found = resolve_proxy_for_test_id(service.list_proxies(), id)
            .ok_or_else(|| (404, format!("Proxy with ID '{id}' not found in pool")))?;
        if found.group_size() > 1 {
            return execute_group_proxy_test(
                &found,
                id,
                target_url,
                timeout_secs,
                record_health,
                body,
                service,
            );
        }
        let materialized = materialize_sticky_test_target(&found, id, body);
        (found, materialized, true)
    } else {
        select_pool_test_target(body, service)?
    };

    let effective_timeout_ms = match max_latency_ms {
        Some(limit_ms) => timeout_secs
            .saturating_mul(1_000)
            .min(limit_ms.saturating_add(250)),
        None => timeout_secs.saturating_mul(1_000),
    };
    let mut result = probe_upstream_proxy_ms(&probe_proxy, target_url, effective_timeout_ms)
        .map_err(|e| (400, e))?;
    let learned_tls_sni = if auto_learn_tls_sni {
        let ctx = AutoLearnSniContext {
            is_registered,
            requested_id_opt,
            body,
            target_url,
            timeout_secs,
        };
        maybe_auto_learn_raw_ip_tls_sni(
            service,
            &mut health_proxy,
            &mut probe_proxy,
            &mut result,
            &ctx,
        )
    } else {
        None
    };

    if let Some(limit_ms) = max_latency_ms {
        if result.ok && result.latency_ms > limit_ms {
            result.ok = false;
            result.error = Some(format!(
                "Proxy probe latency {}ms exceeded max_latency_ms ({limit_ms}ms)",
                result.latency_ms
            ));
        }
    }

    if is_registered && record_health {
        if !result.ok && !result.auth_error && health_proxy.can_rotate_exit_session() {
            let req_session = body
                .get("session_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            service.rotate_dirty_resi_session(
                req_session,
                Some(probe_proxy.id.as_str()),
                result.exit_ip.as_deref(),
            );
        }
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
            sync_requested_alias_exit_ip(service, req_id, &health_proxy, &result, body);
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
