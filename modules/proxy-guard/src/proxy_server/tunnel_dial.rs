//! HTTPS CONNECT Upstream Dialing, Handshake, and Multi-Hop Failover.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`proxy_server`).
//! Evaluates Proxy Guard routing rules and establishes upstream HTTP/HTTPS/SOCKS5 or direct
//! tunnels with multi-hop failover and concurrency slot guarding.

use super::upstream_stream::UpstreamStream;
use super::utils::{
    base64_encode, find_header_end, split_host_port, try_connect_socket, try_connect_target_socket,
};
use super::ProxySlotGuard;
use crate::domain::{
    is_explicit_non_resi_pool, is_residential_pool_or_tag, is_shared_captcha_host,
    resolve_effective_target_provider, resolve_route_pool_target, CleanProxyTier, ProxyAuth,
    ProxyProtocol, ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, RuleAction,
    UpstreamProxy,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::service::{current_utc_time_str, ProxyGuardService};
use std::borrow::Cow;
use std::io::{Read, Write};

pub(super) struct EstablishedTunnel<'a> {
    pub upstream: UpstreamStream,
    pub leftover: Vec<u8>,
    pub pool_label: String,
    pub host_port: String,
    pub is_residential: bool,
    pub allow_heavy: bool,
    pub session_id: Option<String>,
    pub client_ip: Option<String>,
    _slot_guard: Option<ProxySlotGuard<'a>>,
}

pub(super) enum TunnelOpenError {
    Blocked,
    NoCleanProxy,
    UpstreamFailed,
}

fn query_allows_heavy_payload(query: &ProxySelectionQuery) -> bool {
    query.tag.as_deref().is_some_and(|t| {
        matches!(
            t.trim().to_ascii_lowercase().as_str(),
            "allow_heavy" | "allowheavy" | "allow-heavy" | "unmetered"
        )
    })
}

fn log_connect_error(
    service: &ProxyGuardService,
    id: String,
    host_port: &str,
    reason: String,
    client_ip: Option<&str>,
) {
    service.log_request(RequestLogEntry {
        id,
        timestamp: current_utc_time_str(),
        method: "CONNECT".to_string(),
        url: format!("https://{host_port}/"),
        host: host_port.to_string(),
        action: "Upstream Failed (502)".to_string(),
        category: "ProxyError".to_string(),
        reason,
        bytes_saved: 0,
        client_ip: client_ip.map(str::to_string),
        upstream_proxy: None,
    });
}

/// Evaluates Proxy Guard rules and establishes an upstream (or SSRF-protected direct) tunnel.
pub(super) fn open_connect_tunnel<'a>(
    client_ip: Option<&str>,
    host_port: &str,
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<&str>,
) -> Result<EstablishedTunnel<'a>, TunnelOpenError> {
    open_connect_tunnel_with_eval(
        client_ip,
        host_port,
        host_port,
        false,
        service,
        query,
        fallback_upstream,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn open_connect_tunnel_with_eval<'a>(
    client_ip: Option<&str>,
    direct_host_port: &str,
    eval_host_port: &str,
    reject_unverified_resi: bool,
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<&str>,
) -> Result<EstablishedTunnel<'a>, TunnelOpenError> {
    let fake_url = format!("https://{eval_host_port}/");
    let decision = service.preview_url_decision(&fake_url, "CONNECT", None);
    if decision.is_blocked() {
        service.commit_live_proxy_decision(&decision, client_ip, None);
        return Err(TunnelOpenError::Blocked);
    }

    let mut resolved_query = query.clone();
    if resolved_query.client_ip.is_none() {
        resolved_query.client_ip = client_ip.map(str::to_string);
    }
    let client_requested_non_resi = is_explicit_non_resi_pool(resolved_query.pool.as_deref());
    let mut allow_heavy = query_allows_heavy_payload(&resolved_query);
    let forbid_resi = reject_unverified_resi && !allow_heavy;
    let force_round_robin = resolved_query.round_robin
        || resolved_query.strategy == Some(ProxyRotationStrategy::RoundRobin);
    resolved_query.lease_affinity = !force_round_robin;
    if resolved_query.provider.is_none()
        && !force_round_robin
        && is_shared_captcha_host(eval_host_port)
    {
        resolved_query.provider = service.resolve_active_lease_provider(
            resolved_query.client_ip.as_deref(),
            resolved_query.session_id.as_deref(),
        );
    }
    resolved_query.provider = resolve_effective_target_provider(
        resolved_query.provider.as_deref(),
        eval_host_port,
        &service.get_resi_allowed_providers(),
    );

    let log_err =
        |id: String, msg: String| log_connect_error(service, id, eval_host_port, msg, client_ip);
    let (upstream, leftover, pool_label, is_resi, selected_proxy_id, slot_guard) = match &decision
        .action
    {
        RuleAction::BypassDirect => match try_connect_target_socket(direct_host_port) {
            Some(s) => (
                UpstreamStream::Plain(s),
                Vec::new(),
                "direct".to_string(),
                false,
                None,
                None,
            ),
            None => {
                log_err(
                    format!("err_connect_{direct_host_port}"),
                    format!("Direct CONNECT failed to {direct_host_port}"),
                );
                return Err(TunnelOpenError::UpstreamFailed);
            }
        },
        RuleAction::RoutePool(pool_name) => {
            let (effective_pool, rule_forced_resi) =
                resolve_route_pool_target(resolved_query.pool.as_deref(), pool_name);
            let effective_forbid_resi = forbid_resi || (reject_unverified_resi && rule_forced_resi);
            if effective_forbid_resi && is_residential_pool_or_tag(&effective_pool) {
                service.record_raw_ip_resi_block(&fake_url, client_ip);
                return Err(TunnelOpenError::Blocked);
            }
            let mut pool_query = resolved_query.clone();
            pool_query.pool = Some(effective_pool.clone());
            if pool_query.preferred_id.as_deref().is_some_and(|pid| {
                !service
                    .find_proxy_pool(pid)
                    .is_some_and(|p| p.eq_ignore_ascii_case(&effective_pool))
            }) {
                pool_query.preferred_id = None;
            }
            if pool_query.clean_tier() == CleanProxyTier::CleanStrict
                && service.select_proxy(&pool_query).is_none()
            {
                log_err(
                    format!("err_clean_{effective_pool}"),
                    format!(
                        "No clean proxy (CleanScore >= 85) available in pool '{effective_pool}'"
                    ),
                );
                return Err(TunnelOpenError::NoCleanProxy);
            }
            match dial_named_pool_connect_tunnel(
                service,
                &pool_query,
                eval_host_port,
                effective_forbid_resi,
            ) {
                Some((s, l, is_r, _lbl, pid, guard)) => {
                    let final_is_resi = is_r || is_residential_pool_or_tag(&effective_pool);
                    if final_is_resi && (rule_forced_resi || client_requested_non_resi) {
                        allow_heavy = false;
                    }
                    (s, l, effective_pool, final_is_resi, Some(pid), Some(guard))
                }
                None if effective_forbid_resi => {
                    service.record_raw_ip_resi_block(&fake_url, client_ip);
                    return Err(TunnelOpenError::Blocked);
                }
                None => {
                    log_err(
                            format!("err_connect_{effective_pool}"),
                            format!(
                                "All CONNECT upstream proxies in pool '{effective_pool}' failed or quarantined"
                            ),
                        );
                    return Err(TunnelOpenError::UpstreamFailed);
                }
            }
        }
        _ => {
            let req_label = resolved_query
                .pool
                .clone()
                .unwrap_or_else(|| "default".to_string());
            if forbid_resi && is_residential_pool_or_tag(&req_label) {
                service.record_raw_ip_resi_block(&fake_url, client_ip);
                return Err(TunnelOpenError::Blocked);
            }
            if resolved_query.clean_tier() == CleanProxyTier::CleanStrict
                && service.has_proxies()
                && service.select_proxy(&resolved_query).is_none()
            {
                log_err(
                    format!("err_clean_{eval_host_port}"),
                    format!("No clean proxy (CleanScore >= 85) available for {eval_host_port}"),
                );
                return Err(TunnelOpenError::NoCleanProxy);
            }
            match dial_connect_tunnel(
                service,
                &resolved_query,
                fallback_upstream,
                eval_host_port,
                forbid_resi,
            ) {
                Some((s, l, is_r, actual_label, pid_opt, guard)) => (
                    s,
                    l,
                    actual_label.clone(),
                    is_r || is_residential_pool_or_tag(&actual_label),
                    pid_opt,
                    guard,
                ),
                None if forbid_resi => {
                    service.record_raw_ip_resi_block(&fake_url, client_ip);
                    return Err(TunnelOpenError::Blocked);
                }
                None => {
                    log_err(
                            format!("err_connect_{eval_host_port}"),
                            format!(
                                "Upstream CONNECT tunnel failed for {eval_host_port} (pool={req_label})"
                            ),
                        );
                    return Err(TunnelOpenError::UpstreamFailed);
                }
            }
        }
    };
    service.commit_live_proxy_decision(&decision, client_ip, selected_proxy_id);

    if is_resi && client_requested_non_resi {
        allow_heavy = false;
    }

    Ok(EstablishedTunnel {
        upstream,
        leftover,
        pool_label,
        host_port: eval_host_port.to_string(),
        is_residential: is_resi,
        allow_heavy,
        session_id: resolved_query.effective_session_id().map(str::to_string),
        client_ip: resolved_query.client_ip.clone(),
        _slot_guard: slot_guard,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ConnectError {
    Auth407,
    TlsFailed(String),
    Other,
}

const MAX_CONNECT_FAILOVER_ATTEMPTS: usize = 5;

fn perform_connect_handshake(
    mut stream: UpstreamStream,
    host_port: &str,
    auth: Option<&ProxyAuth>,
) -> Result<(UpstreamStream, Vec<u8>), ConnectError> {
    let auth_hdr = auth.map_or_else(String::new, |a| {
        let creds = format!("{}:{}", a.username, a.password);
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(creds.as_bytes())
        )
    });

    let connect_req =
        format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n{auth_hdr}\r\n");
    if stream
        .write_all(connect_req.as_bytes())
        .and_then(|()| stream.flush())
        .is_err()
    {
        return Err(ConnectError::Other);
    }

    let mut resp_header_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let mut total_consumed = 0usize;
    loop {
        while find_header_end(&resp_header_buf).is_none() {
            if total_consumed.saturating_add(resp_header_buf.len()) >= 16384 {
                return Err(ConnectError::Other);
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return Err(ConnectError::Other),
                Ok(n) => resp_header_buf.extend_from_slice(&chunk[..n]),
            }
        }
        let resp_end = find_header_end(&resp_header_buf).ok_or(ConnectError::Other)?;
        let header_str = String::from_utf8_lossy(&resp_header_buf[..resp_end]);
        let mut status_parts = header_str.lines().next().unwrap_or("").split_whitespace();
        let proto = status_parts.next().unwrap_or("");
        let status_code = status_parts.next().unwrap_or("");
        if !proto.starts_with("HTTP/") {
            return Err(ConnectError::Other);
        }
        let is_1xx = status_code.len() == 3
            && status_code.starts_with('1')
            && status_code.bytes().all(|b| b.is_ascii_digit());
        if is_1xx {
            total_consumed = total_consumed.saturating_add(resp_end);
            resp_header_buf.drain(..resp_end);
            continue;
        }
        if status_code == "407" {
            return Err(ConnectError::Auth407);
        }
        let is_2xx = status_code.len() == 3
            && status_code.starts_with('2')
            && status_code.bytes().all(|b| b.is_ascii_digit());
        if is_2xx {
            stream.set_read_timeout(Some(std::time::Duration::from_secs(15)));
            stream.set_write_timeout(Some(std::time::Duration::from_secs(15)));
            return Ok((stream, resp_header_buf[resp_end..].to_vec()));
        }
        return Err(ConnectError::Other);
    }
}

pub(super) fn try_dial_connect_proxy(
    proxy: &UpstreamProxy,
    host_port: &str,
) -> Result<(UpstreamStream, Vec<u8>), ConnectError> {
    if let Some(prewarmed) = super::upstream_pool::try_checkout_prewarmed(proxy) {
        match (proxy.protocol, prewarmed) {
            (ProxyProtocol::Socks5, UpstreamStream::Plain(pre_tcp)) => {
                let (th, port_num) = split_host_port(host_port, 443);
                match super::utils::perform_socks5_connect_with_greeting(
                    pre_tcp,
                    th,
                    port_num,
                    proxy.auth.as_ref(),
                    true,
                ) {
                    Ok(s) => return Ok((UpstreamStream::Plain(s), Vec::new())),
                    Err((true, _)) => return Err(ConnectError::Auth407),
                    // Stale pre-greeted socket close race: transparently dial fresh below
                    Err((false, _)) => {}
                }
            }
            (ProxyProtocol::Http | ProxyProtocol::Https, pre_stream) => {
                match perform_connect_handshake(pre_stream, host_port, proxy.auth.as_ref()) {
                    Ok(established) => return Ok(established),
                    Err(ConnectError::Auth407) => return Err(ConnectError::Auth407),
                    Err(_) => {}
                }
            }
            _ => {}
        }
    }

    let addr = format!("{}:{}", proxy.host, proxy.port);
    let stream = try_connect_socket(&addr).ok_or(ConnectError::Other)?;
    let res = match proxy.protocol {
        ProxyProtocol::Socks5 => {
            let (th, port_num) = split_host_port(host_port, 443);
            match super::utils::perform_socks5_connect_detailed(
                stream,
                th,
                port_num,
                proxy.auth.as_ref(),
            ) {
                Ok(s) => Ok((UpstreamStream::Plain(s), Vec::new())),
                Err((true, _)) => Err(ConnectError::Auth407),
                Err((false, _)) => Err(ConnectError::Other),
            }
        }
        ProxyProtocol::Https => {
            let tls_stream = UpstreamStream::connect_tls(stream, &proxy.host)
                .map_err(ConnectError::TlsFailed)?;
            perform_connect_handshake(tls_stream, host_port, proxy.auth.as_ref())
        }
        ProxyProtocol::Http => perform_connect_handshake(
            UpstreamStream::Plain(stream),
            host_port,
            proxy.auth.as_ref(),
        ),
    };
    if res.is_ok() {
        super::upstream_pool::schedule_background_prewarm(proxy);
    }
    res
}

const GROUP_HOST_FAILURE_QUARANTINE_SECS: u64 = 300;

fn record_connect_failure(
    service: &ProxyGuardService,
    proxy: &UpstreamProxy,
    err: ConnectError,
    query: &ProxySelectionQuery,
) {
    match err {
        ConnectError::Auth407 => service.record_proxy_auth_failure_with_reason(
            &proxy.id,
            Some("HTTP 407 Proxy Authentication Required (CONNECT)"),
        ),
        other if proxy.is_group_proxy_member() => {
            // Quarantine only the single failed concrete host inside the Group Proxy so healthy
            // sibling hosts in the same group remain immediately available for failover instead
            // of blacklisting the entire Group ID for 5 minutes.
            let _ = other;
            service.record_group_host_health(
                &proxy.id,
                &[(
                    proxy.host.clone(),
                    false,
                    GROUP_HOST_FAILURE_QUARANTINE_SECS,
                )],
            );
            let concrete_id = proxy.concrete_id();
            if let Some(ref prov) = query.provider {
                if let Some(ref cip) = query.client_ip {
                    service.record_proxy_client_failure(
                        &concrete_id,
                        cip,
                        Some(prov),
                        Some("Upstream group host CONNECT dial/handshake failed"),
                    );
                }
                service.record_provider_proxy_outcome(&concrete_id, prov, false);
            }
        }
        other => {
            let reason = match other {
                ConnectError::TlsFailed(msg) => Cow::Owned(msg),
                ConnectError::Other | ConnectError::Auth407 => {
                    Cow::Borrowed("Upstream CONNECT tunnel dial/handshake failed")
                }
            };
            let single_rotatable_gw = service.is_single_rotating_session_gateway(proxy, query);
            service.invalidate_proxy_exit_ip(&proxy.id, None);
            if single_rotatable_gw {
                // Single rotating residential gateway (e.g. Bifrost/Oxylabs): an individual exit
                // peer going offline must rotate the session token without blacklisting the sole gateway!
                if let Some(ref prov) = query.provider {
                    service.record_provider_proxy_outcome(&proxy.concrete_id(), prov, false);
                }
            } else if let Some(ref prov) = query.provider {
                if let Some(ref cip) = query.client_ip {
                    service.record_proxy_client_failure(&proxy.id, cip, Some(prov), Some(&reason));
                }
                service.record_provider_proxy_outcome(&proxy.id, prov, false);
            } else {
                service.record_proxy_failure_with_reason(&proxy.id, Some(&reason));
            }
        }
    }
    if let Some(ref prov) = query.provider {
        service.invalidate_client_provider_lease(
            query.client_ip.as_deref(),
            query.session_id.as_deref(),
            prov,
        );
    }
}

type NamedConnectDial<'a> = (
    UpstreamStream,
    Vec<u8>,
    bool,
    String,
    String,
    ProxySlotGuard<'a>,
);

type ConnectDial<'a> = (
    UpstreamStream,
    Vec<u8>,
    bool,
    String,
    Option<String>,
    Option<ProxySlotGuard<'a>>,
);

/// Dials strictly through the configured proxy pool with multi-hop failover.
fn dial_named_pool_connect_tunnel<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    host_port: &str,
    forbid_resi: bool,
) -> Option<NamedConnectDial<'a>> {
    let mut attempt_query = query.clone();
    let mut current = service.select_proxy(&attempt_query)?;

    for attempt_idx in 0..MAX_CONNECT_FAILOVER_ATTEMPTS {
        if forbid_resi && current.is_residential_product() {
            attempt_query.exclude_ids.push(current.id.clone());
            current = service.select_fallback(&current.id, &attempt_query)?;
            continue;
        }
        let Some(slot_guard) = ProxySlotGuard::try_acquire(service, &current.id) else {
            attempt_query.exclude_ids.push(current.id.clone());
            current = service.select_fallback(&current.id, &attempt_query)?;
            continue;
        };

        // Attempt 0 uses Happy-Eyeballs Hedged Dialing: zero extra threads on fast primaries,
        // automatic parallel backup race if primary stalls past `2.2 * PeakEWMA`!
        if attempt_idx == 0 {
            match super::hedged_dial::dial_primary_with_happy_eyeballs_hedge(
                service,
                current,
                slot_guard,
                &attempt_query,
                host_port,
                forbid_resi,
            ) {
                super::hedged_dial::FirstAttemptOutcome::Established {
                    proxy: winner,
                    stream,
                    leftover,
                    rtt_us,
                    slot_guard: win_guard,
                } => {
                    service.record_proxy_latency_us(&winner.concrete_id(), rtt_us, true);
                    service.record_proxy_result(&winner.id, true);
                    if let Some(ref prov) = attempt_query.provider {
                        service.record_provider_proxy_outcome(&winner.concrete_id(), prov, true);
                    }
                    let pool_lbl = winner.effective_pool_label(query.pool.as_deref());
                    return Some((
                        stream,
                        leftover,
                        winner.is_residential_product(),
                        pool_lbl,
                        winner.id.clone(),
                        win_guard,
                    ));
                }
                super::hedged_dial::FirstAttemptOutcome::BothFailed {
                    primary,
                    primary_err,
                    primary_rtt_us,
                    backup,
                } => {
                    service.record_proxy_latency_us(&primary.concrete_id(), primary_rtt_us, false);
                    let is_group_host_failure =
                        primary.is_group_proxy_member() && primary_err != ConnectError::Auth407;
                    record_connect_failure(service, &primary, primary_err, &attempt_query);
                    attempt_query.preferred_id = None;
                    if !is_group_host_failure {
                        attempt_query.exclude_ids.push(primary.id.clone());
                    }
                    let mut last_failed_id = primary.id;
                    if let Some(boxed_backup) = backup {
                        let (b_proxy, b_err, b_rtt) = *boxed_backup;
                        service.record_proxy_latency_us(&b_proxy.concrete_id(), b_rtt, false);
                        let b_group =
                            b_proxy.is_group_proxy_member() && b_err != ConnectError::Auth407;
                        record_connect_failure(service, &b_proxy, b_err, &attempt_query);
                        if !b_group {
                            attempt_query.exclude_ids.push(b_proxy.id.clone());
                        }
                        last_failed_id = b_proxy.id;
                    }
                    current = service.select_fallback(&last_failed_id, &attempt_query)?;
                    continue;
                }
            }
        }

        let dial_started = std::time::Instant::now();
        match try_dial_connect_proxy(&current, host_port) {
            Ok((stream, leftover)) => {
                let rtt_us = u64::try_from(dial_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                service.record_proxy_latency_us(&current.concrete_id(), rtt_us, true);
                service.record_proxy_result(&current.id, true);
                if let Some(ref prov) = attempt_query.provider {
                    service.record_provider_proxy_outcome(&current.concrete_id(), prov, true);
                }
                let pool_lbl = current.effective_pool_label(query.pool.as_deref());
                return Some((
                    stream,
                    leftover,
                    current.is_residential_product(),
                    pool_lbl,
                    current.id.clone(),
                    slot_guard,
                ));
            }
            Err(err) => {
                let rtt_us = u64::try_from(dial_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                service.record_proxy_latency_us(&current.concrete_id(), rtt_us, false);
                drop(slot_guard);
                let is_group_host_failure =
                    current.is_group_proxy_member() && err != ConnectError::Auth407;
                record_connect_failure(service, &current, err, &attempt_query);
                attempt_query.preferred_id = None;
                if !is_group_host_failure {
                    attempt_query.exclude_ids.push(current.id.clone());
                }
                current = service.select_fallback(&current.id, &attempt_query)?;
            }
        }
    }
    None
}

fn dial_connect_tunnel<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_url: Option<&str>,
    host_port: &str,
    forbid_resi: bool,
) -> Option<ConnectDial<'a>> {
    if let Some((stream, leftover, is_resi, pool_lbl, pid, guard)) =
        dial_named_pool_connect_tunnel(service, query, host_port, forbid_resi)
    {
        return Some((stream, leftover, is_resi, pool_lbl, Some(pid), Some(guard)));
    }

    if !service.has_proxies() {
        if let Some(up) = fallback_url {
            if let Ok(parsed) = UpstreamProxy::parse(up, None, None, None) {
                if forbid_resi && parsed.is_residential_product() {
                    return None;
                }
                if let Ok((s, leftover)) = try_dial_connect_proxy(&parsed, host_port) {
                    let pool_lbl = parsed.effective_pool_label(query.pool.as_deref());
                    return Some((
                        s,
                        leftover,
                        parsed.is_residential_product(),
                        pool_lbl,
                        Some(parsed.id),
                        None,
                    ));
                }
            }
        }
        let fallback_lbl = query.pool.clone().unwrap_or_else(|| "default".to_string());
        return try_connect_target_socket(host_port).map(|s| {
            (
                UpstreamStream::Plain(s),
                Vec::new(),
                false,
                fallback_lbl,
                None,
                None,
            )
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn run_mock_connect_handshake(raw_response: &'static [u8]) -> Result<Vec<u8>, ConnectError> {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req);
            sock.write_all(raw_response).expect("write");
            sock.flush().expect("flush");
        });
        let client = TcpStream::connect(addr).expect("connect");
        let res = perform_connect_handshake(UpstreamStream::Plain(client), "example.com:443", None)
            .map(|(_, leftover)| leftover);
        let _ = handle.join();
        res
    }

    #[test]
    fn test_connect_handshake_consumes_1xx_and_accepts_any_2xx() {
        let leftover = run_mock_connect_handshake(
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.js>\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\nTLSBYTES",
        )
        .expect("103 then 200 must succeed");
        assert_eq!(leftover, b"TLSBYTES");

        let leftover_204 =
            run_mock_connect_handshake(b"HTTP/1.1 204 No Content\r\n\r\nNEXT").expect("204 ok");
        assert_eq!(leftover_204, b"NEXT");

        let err_407 = run_mock_connect_handshake(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(err_407, Err(ConnectError::Auth407));
    }

    #[test]
    fn test_group_proxy_single_host_failure_quarantines_only_bad_host_and_keeps_group_alive() {
        let tmp = std::env::temp_dir().join(format!(
            "pg_group_failover_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let storage = std::sync::Arc::new(crate::storage::FileStorageAdapter::new(&tmp));
        let pool = std::sync::Arc::new(crate::proxy_pool::ProxyPool::new(
            std::sync::Arc::clone(&storage) as std::sync::Arc<_>,
            ProxyRotationStrategy::RoundRobin,
        ));
        let service = ProxyGuardService::new(
            std::sync::Arc::clone(&storage) as std::sync::Arc<_>,
            std::sync::Arc::clone(&storage) as std::sync::Arc<_>,
            pool,
            3.5,
        );
        let group = UpstreamProxy::parse(
            "https://user1:pass1@ch-[001-002].totallyacdn.com:443",
            None,
            None,
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse totallyacdn range group proxy");
        assert_eq!(group.country.as_deref(), Some("CH"));
        assert_eq!(group.group_size(), 2);
        service
            .add_proxy(group.clone())
            .expect("register group proxy");

        let query = ProxySelectionQuery {
            pool: Some("static_ip".to_string()),
            client_ip: Some("203.0.113.10".to_string()),
            provider: Some("muse".to_string()),
            ..Default::default()
        };
        let failed_host_proxy = group.materialize_host("ch-001.totallyacdn.com");
        assert!(failed_host_proxy.is_group_proxy_member());
        record_connect_failure(&service, &failed_host_proxy, ConnectError::Other, &query);

        // Group must remain available for the same (client_ip, provider) and route to healthy sibling host.
        let selected = service
            .select_proxy(&query)
            .expect("group proxy must not be blacklisted on single-host failure");
        assert_eq!(selected.host, "ch-002.totallyacdn.com");

        let fallback = service
            .select_fallback(&group.id, &query)
            .expect("same-group failover must pick healthy sibling host");
        assert_eq!(fallback.host, "ch-002.totallyacdn.com");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_totallyacdn_host_country_inference() {
        let cases = [
            ("https://u:p@jp-010.totallyacdn.com:443", Some("JP")),
            ("https://u:p@fr-032.totallyacdn.com:443", Some("FR")),
            ("https://u:p@uk-029.totallyacdn.com:443", Some("GB")),
            ("https://u:p@us-central-160.totallyacdn.com:443", Some("US")),
        ];
        for (url, expected) in cases {
            let p = UpstreamProxy::parse(url, Some("static_ip"), None, None).expect("parse");
            assert_eq!(p.country.as_deref(), expected, "url={url}");
        }
    }
}
