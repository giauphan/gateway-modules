//! HTTP Header Rewriting, Upstream Dialing, and Failover Helpers.
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::http_dial`).

use super::upstream_stream::UpstreamStream;
use super::utils::{
    base64_encode, perform_socks5_connect, split_host_port, try_connect_socket,
    try_connect_target_socket,
};
use super::ProxySlotGuard;
use crate::domain::{
    is_permanent_tls_cert_error, is_proxy_ingress_unreachable_error, ProxyProtocol,
    ProxySelectionQuery, UpstreamProxy,
};
use crate::ports::ProxyPoolManagementPort;
use crate::proxy_pool::format_dead_ingress_exclusion;
use crate::request_optimizer::optimize_request_headers_for_target;
use crate::service::ProxyGuardService;
use std::time::Duration;

pub(super) const MAX_HTTP_FAILOVER_ATTEMPTS: usize = 5;
const RESI_HTTP_SOCKS5_FAST_CUT_TIMEOUT: Duration = Duration::from_millis(3_200);

fn ensure_absolute_form_for_http_proxy(headers: &[u8], target: &str) -> Vec<u8> {
    let Ok(s) = std::str::from_utf8(headers) else {
        return headers.to_vec();
    };
    let Some((req_line, rest)) = s.split_once("\r\n") else {
        return headers.to_vec();
    };
    let mut parts = req_line.splitn(3, ' ');
    let (Some(method), Some(raw_uri), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return headers.to_vec();
    };
    if raw_uri.starts_with('/') && (target.starts_with("http://") || target.starts_with("https://"))
    {
        format!("{method} {target} {version}\r\n{rest}").into_bytes()
    } else {
        headers.to_vec()
    }
}

pub(super) fn strip_header_case_insensitive(headers: Vec<u8>, name_lower: &str) -> Vec<u8> {
    let Ok(s) = std::str::from_utf8(&headers) else {
        return headers;
    };
    let mut out = String::with_capacity(s.len());
    for (idx, line) in s.split("\r\n").enumerate() {
        if idx > 0 {
            if let Some((k, _)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case(name_lower) {
                    continue;
                }
            }
        }
        if !out.is_empty() {
            out.push_str("\r\n");
        }
        out.push_str(line);
    }
    out.into_bytes()
}

pub(super) fn build_upstream_request_headers(
    headers: &[u8],
    target: &str,
    proxy_opt: Option<&UpstreamProxy>,
) -> Vec<u8> {
    let via_http_proxy = matches!(
        proxy_opt.map(|p| p.protocol),
        Some(ProxyProtocol::Http | ProxyProtocol::Https)
    );
    let prepared = if via_http_proxy {
        ensure_absolute_form_for_http_proxy(headers, target)
    } else {
        headers.to_vec()
    };
    let mut optimized = optimize_request_headers_for_target(&prepared, via_http_proxy);
    if let Some(a) = proxy_opt
        .filter(|p| matches!(p.protocol, ProxyProtocol::Http | ProxyProtocol::Https))
        .and_then(|p| p.auth.as_ref())
    {
        let creds = format!("{}:{}", a.username, a.password);
        let auth_line = format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(creds.as_bytes())
        );
        optimized = inject_header_before_end(optimized, &auth_line);
    }
    optimized
}

pub(super) fn inject_header_before_end(headers: Vec<u8>, header_line: &str) -> Vec<u8> {
    if headers.ends_with(b"\r\n\r\n") {
        let mut out = Vec::with_capacity(headers.len() + header_line.len());
        out.extend_from_slice(&headers[..headers.len() - 2]);
        out.extend_from_slice(header_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        return out;
    }
    if headers.ends_with(b"\n\n") {
        let clean = header_line.trim_end_matches(['\r', '\n']);
        let mut out = Vec::with_capacity(headers.len() + clean.len() + 1);
        out.extend_from_slice(&headers[..headers.len() - 1]);
        out.extend_from_slice(clean.as_bytes());
        out.extend_from_slice(b"\n\n");
        return out;
    }
    headers
}

pub(super) fn record_http_upstream_failure(
    service: &ProxyGuardService,
    proxy_id: &str,
    query: &ProxySelectionQuery,
    reason: &str,
) {
    if is_permanent_tls_cert_error(reason) {
        service.record_permanent_tls_cert_failure_by_id(proxy_id, query, reason);
        return;
    }
    let ingress_dead = is_proxy_ingress_unreachable_error(Some(reason));
    if !ingress_dead && crate::domain::extract_inline_session_token_from_id(proxy_id).is_some() {
        service.rotate_dirty_resi_session(query.effective_session_id(), Some(proxy_id), None);
    }
    if let Some(ref prov) = query.provider {
        if !ingress_dead {
            if let Some(ref cip) = query.client_ip {
                service.record_proxy_client_failure(proxy_id, cip, Some(prov), Some(reason));
            }
        }
        service.record_provider_proxy_outcome(proxy_id, prov, false);
        if ingress_dead || crate::proxy_pool::is_loopback_proxy_id(proxy_id) {
            service.record_proxy_failure_with_reason(proxy_id, Some(reason));
        }
        service.invalidate_client_provider_lease(
            query.client_ip.as_deref(),
            query.session_id.as_deref(),
            prov,
        );
    } else {
        service.record_proxy_failure_with_reason(proxy_id, Some(reason));
    }
}

pub(super) fn record_http_rate_limit(
    service: &ProxyGuardService,
    proxy_id: &str,
    code: u16,
    query: &ProxySelectionQuery,
) {
    if crate::domain::extract_inline_session_token_from_id(proxy_id).is_some() {
        service.rotate_dirty_resi_session(query.effective_session_id(), Some(proxy_id), None);
    }
    if let Some(ref prov) = query.provider {
        service.record_provider_rate_limit_cooldown(proxy_id, prov);
        service.invalidate_client_provider_lease(
            query.client_ip.as_deref(),
            query.session_id.as_deref(),
            prov,
        );
    } else {
        service.record_proxy_rate_limit_cooldown(
            proxy_id,
            code,
            Some(&format!("HTTP {code} rate-limit / anti-bot block")),
        );
    }
}

/// Dials strictly from the requested named pool (fail-closed) with per-proxy concurrency slot checks.
pub(super) fn dial_named_pool_upstream<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    target_host_port: &str,
) -> Option<(UpstreamStream, UpstreamProxy, ProxySlotGuard<'a>)> {
    let mut local_query = query.clone();
    for _ in 0..MAX_HTTP_FAILOVER_ATTEMPTS {
        let proxy = service.select_proxy(&local_query)?;
        let Some(slot_guard) = ProxySlotGuard::try_acquire(service, &proxy.id) else {
            local_query.exclude_ids.push(proxy.id.clone());
            continue;
        };
        let dial_started = std::time::Instant::now();
        match try_dial_proxy(&proxy, target_host_port) {
            Ok(stream) => {
                let rtt_us = u64::try_from(dial_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                service.record_proxy_latency_us(&proxy.concrete_id(), rtt_us, true);
                return Some((stream, proxy, slot_guard));
            }
            Err(reason) => {
                let rtt_us = u64::try_from(dial_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                let concrete_id = proxy.concrete_id();
                service.record_proxy_latency_us(&concrete_id, rtt_us, false);
                drop(slot_guard);
                if local_query.preferred_id.is_some()
                    && local_query.country.is_none()
                    && !proxy.is_region_only()
                {
                    local_query.country.clone_from(&proxy.country);
                }
                local_query.preferred_id = None;
                let ingress_dead = is_proxy_ingress_unreachable_error(Some(&reason));
                if is_permanent_tls_cert_error(&reason) {
                    service.record_permanent_tls_cert_failure(&proxy, &local_query, &reason);
                    if !proxy.is_group_proxy_member() {
                        local_query.exclude_ids.push(proxy.id.clone());
                    }
                } else if proxy.is_group_proxy_member() {
                    service
                        .record_group_host_health(&proxy.id, &[(proxy.host.clone(), false, 300)]);
                    if let Some(ref prov) = local_query.provider {
                        service.invalidate_client_provider_lease(
                            local_query.client_ip.as_deref(),
                            local_query.session_id.as_deref(),
                            prov,
                        );
                    }
                } else if ingress_dead {
                    service.invalidate_proxy_exit_ip(&proxy.id, None);
                    record_http_upstream_failure(service, &proxy.id, &local_query, &reason);
                    local_query
                        .exclude_ids
                        .push(format_dead_ingress_exclusion(&proxy.host, proxy.port));
                    local_query.exclude_ids.push(proxy.id.clone());
                } else if proxy.can_rotate_exit_session()
                    || service.is_single_rotating_session_gateway(&proxy, &local_query)
                {
                    service.rotate_dirty_resi_session(
                        local_query.effective_session_id(),
                        Some(&concrete_id),
                        None,
                    );
                    service.invalidate_proxy_exit_ip(&proxy.id, None);
                    if proxy.is_loopback_host() {
                        service.record_proxy_failure_with_reason(&proxy.id, Some(&reason));
                    }
                    local_query.exclude_ids.push(concrete_id);
                } else {
                    record_http_upstream_failure(service, &proxy.id, &local_query, &reason);
                    local_query.exclude_ids.push(proxy.id.clone());
                }
            }
        }
    }
    None
}

fn try_dial_proxy(proxy: &UpstreamProxy, target_host_port: &str) -> Result<UpstreamStream, String> {
    if let Some(prewarmed) = super::upstream_pool::try_checkout_prewarmed(proxy) {
        match (proxy.protocol, prewarmed) {
            (ProxyProtocol::Http | ProxyProtocol::Https, stream) => {
                stream.set_read_timeout(Some(Duration::from_secs(15)));
                stream.set_write_timeout(Some(Duration::from_secs(15)));
                return Ok(stream);
            }
            (ProxyProtocol::Socks5, UpstreamStream::Plain(pre_tcp)) => {
                let (th, port_num) = split_host_port(target_host_port, 80);
                if let Ok(s) = super::utils::perform_socks5_connect_with_greeting(
                    pre_tcp,
                    th,
                    port_num,
                    proxy.auth.as_ref(),
                    true,
                ) {
                    return Ok(UpstreamStream::Plain(s));
                }
            }
            _ => {}
        }
    }
    let addr = format!("{}:{}", proxy.host, proxy.port);
    let stream =
        try_connect_socket(&addr).ok_or_else(|| "Upstream proxy TCP dial failed".to_string())?;
    if proxy.can_rotate_exit_session() {
        let _ = stream.set_read_timeout(Some(RESI_HTTP_SOCKS5_FAST_CUT_TIMEOUT));
        let _ = stream.set_write_timeout(Some(RESI_HTTP_SOCKS5_FAST_CUT_TIMEOUT));
    }
    let res = match proxy.protocol {
        ProxyProtocol::Socks5 => {
            let (th, port_num) = split_host_port(target_host_port, 80);
            perform_socks5_connect(stream, th, port_num, proxy.auth.as_ref())
                .map(UpstreamStream::Plain)
                .ok_or_else(|| "Upstream SOCKS5 handshake failed".to_string())
        }
        ProxyProtocol::Https => {
            UpstreamStream::connect_tls_with_sni(stream, &proxy.host, proxy.tls_server_name())
        }
        ProxyProtocol::Http => Ok(UpstreamStream::Plain(stream)),
    };
    if res.is_ok() {
        super::upstream_pool::schedule_background_prewarm(proxy);
    }
    res
}

pub(super) fn dial_upstream<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_url: Option<&str>,
    target_host_port: &str,
) -> Option<(
    UpstreamStream,
    Option<UpstreamProxy>,
    Option<ProxySlotGuard<'a>>,
)> {
    if let Some((stream, proxy, slot_guard)) =
        dial_named_pool_upstream(service, query, target_host_port)
    {
        return Some((stream, Some(proxy), Some(slot_guard)));
    }

    if !service.has_proxies() {
        if let Some(up) = fallback_url {
            if let Ok(parsed) = UpstreamProxy::parse(up, None, None, None) {
                if let Ok(stream) = try_dial_proxy(&parsed, target_host_port) {
                    return Some((stream, Some(parsed), None));
                }
            }
        }

        return try_connect_target_socket(target_host_port)
            .map(|s| (UpstreamStream::Plain(s), None, None));
    }
    None
}
