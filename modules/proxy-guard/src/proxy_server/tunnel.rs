//! HTTPS CONNECT Tunneling and Failover Splicing.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

pub use super::upstream_stream::is_raw_ip_host_port;
use super::upstream_stream::{
    bidirectional_splice_tls_with_policy, flush_tcp_quiet, peek_tls_client_hello,
    should_defer_raw_ip_sni_dial, shutdown_tcp_quiet, HelloFeedResult, TlsClientHelloBuffer,
    TunnelBudgetPolicy, UpstreamStream,
};
use super::utils::{
    base64_encode, extract_tls_client_hello_sni, find_header_end, perform_socks5_connect,
    split_host_port, try_connect_socket, try_connect_target_socket,
};
use super::ProxySlotGuard;
use crate::domain::{
    is_residential_pool_or_tag, is_shared_captcha_host, resolve_effective_target_provider,
    CleanProxyTier, ProxyProtocol, ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry,
    RuleAction, UpstreamProxy,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::service::{current_utc_time_str, ProxyGuardService};
use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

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

fn set_client_nodelay(client: &TcpStream) {
    if let Err(e) = client.set_nodelay(true) {
        eprintln!("[proxy-guard] Warning: Failed to set TCP_NODELAY on CONNECT client: {e}");
    }
}

/// Evaluates Proxy Guard rules and establishes an upstream (or SSRF-protected direct) tunnel.
pub(super) fn open_connect_tunnel<'a>(
    client_ip: Option<&str>,
    host_port: &str,
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<&str>,
) -> Result<EstablishedTunnel<'a>, TunnelOpenError> {
    let fake_url = format!("https://{host_port}/");
    let decision = service.evaluate_url_for_live_proxy(&fake_url, "CONNECT", None, client_ip);
    if decision.is_blocked() {
        return Err(TunnelOpenError::Blocked);
    }

    let mut resolved_query = query.clone();
    if resolved_query.client_ip.is_none() {
        resolved_query.client_ip = client_ip.map(str::to_string);
    }
    let force_round_robin = resolved_query.round_robin
        || resolved_query.strategy == Some(ProxyRotationStrategy::RoundRobin);
    resolved_query.lease_affinity = !force_round_robin;
    if resolved_query.provider.is_none() && !force_round_robin && is_shared_captcha_host(host_port)
    {
        resolved_query.provider = service.resolve_active_lease_provider(
            resolved_query.client_ip.as_deref(),
            resolved_query.session_id.as_deref(),
        );
    }
    resolved_query.provider = resolve_effective_target_provider(
        resolved_query.provider.as_deref(),
        host_port,
        &service.get_resi_allowed_providers(),
    );

    let log_err =
        |id: String, msg: String| log_connect_error(service, id, host_port, msg, client_ip);
    let (upstream, leftover, pool_label, is_resi, slot_guard) = match &decision.action {
        RuleAction::BypassDirect => match try_connect_target_socket(host_port) {
            Some(s) => (
                UpstreamStream::Plain(s),
                Vec::new(),
                "direct".to_string(),
                false,
                None,
            ),
            None => {
                log_err(
                    format!("err_connect_{host_port}"),
                    format!("Direct CONNECT failed to {host_port}"),
                );
                return Err(TunnelOpenError::UpstreamFailed);
            }
        },
        RuleAction::RoutePool(pool_name) => {
            let mut pool_query = resolved_query.clone();
            pool_query.pool = Some(pool_name.clone());
            pool_query.lease_affinity = false;
            if pool_query.preferred_id.as_deref().is_some_and(|pid| {
                !service
                    .find_proxy_pool(pid)
                    .is_some_and(|p| p.eq_ignore_ascii_case(pool_name))
            }) {
                pool_query.preferred_id = None;
            }
            if pool_query.clean_tier() == CleanProxyTier::CleanStrict
                && service.select_proxy(&pool_query).is_none()
            {
                log_err(
                    format!("err_clean_{pool_name}"),
                    format!("No clean proxy (CleanScore >= 85) available in pool '{pool_name}'"),
                );
                return Err(TunnelOpenError::NoCleanProxy);
            }
            match dial_named_pool_connect_tunnel(service, &pool_query, host_port) {
                Some((s, l, is_r, guard)) => (
                    s,
                    l,
                    pool_name.clone(),
                    is_r || is_residential_pool_or_tag(pool_name),
                    Some(guard),
                ),
                None => {
                    log_err(
                        format!("err_connect_{pool_name}"),
                        format!("All CONNECT upstream proxies in pool '{pool_name}' failed or quarantined"),
                    );
                    return Err(TunnelOpenError::UpstreamFailed);
                }
            }
        }
        _ => {
            let label = resolved_query
                .pool
                .clone()
                .unwrap_or_else(|| "default".to_string());
            if resolved_query.clean_tier() == CleanProxyTier::CleanStrict
                && service.has_proxies()
                && service.select_proxy(&resolved_query).is_none()
            {
                log_err(
                    format!("err_clean_{host_port}"),
                    format!("No clean proxy (CleanScore >= 85) available for {host_port}"),
                );
                return Err(TunnelOpenError::NoCleanProxy);
            }
            match dial_connect_tunnel(service, &resolved_query, fallback_upstream, host_port) {
                Some((s, l, is_r, guard)) => (
                    s,
                    l,
                    label.clone(),
                    is_r || is_residential_pool_or_tag(&label),
                    guard,
                ),
                None => {
                    log_err(
                        format!("err_connect_{host_port}"),
                        format!("Upstream CONNECT tunnel failed for {host_port} (pool={label})"),
                    );
                    return Err(TunnelOpenError::UpstreamFailed);
                }
            }
        }
    };

    Ok(EstablishedTunnel {
        upstream,
        leftover,
        pool_label,
        host_port: host_port.to_string(),
        is_residential: is_resi,
        allow_heavy: query_allows_heavy_payload(&resolved_query),
        session_id: resolved_query.effective_session_id().map(str::to_string),
        client_ip: resolved_query.client_ip.clone(),
        _slot_guard: slot_guard,
    })
}

fn record_tunnel_abort(
    service: &ProxyGuardService,
    host_port: &str,
    pool_label: &str,
    client_ip: Option<&str>,
    reason: &str,
    total_rx: u64,
    total_tx: u64,
) {
    service.record_aborted_heavy_stream(10_485_760);
    service.log_request(RequestLogEntry {
        id: format!("abort_stream_{host_port}"),
        timestamp: current_utc_time_str(),
        method: "CONNECT".to_string(),
        url: format!("https://{host_port}/"),
        host: host_port.to_string(),
        action: "Aborted Heavy Stream".to_string(),
        category: "StreamBudgetGuard".to_string(),
        reason: format!(
            "{reason} after {total_rx} rx / {total_tx} tx bytes on RESI pool '{pool_label}'"
        ),
        bytes_saved: 10_485_760,
        client_ip: client_ip.map(str::to_string),
        upstream_proxy: None,
    });
}

/// Forwards any buffered leftover/prefix bytes, splices client <-> upstream bidirectionally,
/// and records metered wire transfer bytes on completion.
pub(super) fn splice_established_tunnel(
    client: &mut TcpStream,
    mut tunnel: EstablishedTunnel<'_>,
    client_prefix: &[u8],
    service: &ProxyGuardService,
) {
    let mut total_tx = 0u64;
    let mut total_rx = 0u64;

    let budget_policy = if tunnel.is_residential && !tunnel.allow_heavy {
        let quota = service
            .resi_session_quota_bucket(tunnel.session_id.as_deref(), tunnel.client_ip.as_deref());
        let ip_quota = service.resi_ip_quota_bucket(tunnel.client_ip.as_deref());
        Some(TunnelBudgetPolicy::residential_default(Some(quota)).with_ip_quota(ip_quota))
    } else {
        None
    };

    // Forward buffered leftover bytes from upstream handshake if any
    if !tunnel.leftover.is_empty() {
        if client.write_all(&tunnel.leftover).is_err() {
            return;
        }
        total_rx = total_rx.saturating_add(tunnel.leftover.len() as u64);
    }

    let tunnel_host = split_host_port(&tunnel.host_port, 443).0.to_string();

    // Zero-MITM TLS SNI guard on pipelined/peeked ClientHello (catches mismatched SNI at 0 upstream bytes)
    if !client_prefix.is_empty() {
        if let Some(sni_host) = extract_tls_client_hello_sni(client_prefix) {
            if !sni_host.eq_ignore_ascii_case(&tunnel_host) {
                let sni_url = format!("https://{sni_host}/");
                let sni_dec = service.evaluate_url_for_live_proxy(
                    &sni_url,
                    "CONNECT",
                    None,
                    tunnel.client_ip.as_deref(),
                );
                if sni_dec.is_blocked() {
                    shutdown_tcp_quiet(client, Shutdown::Both);
                    return;
                }
            }
        }
        let prefix_len = client_prefix.len() as u64;
        if let Some(ref pol) = budget_policy {
            if let Err(reason) = pol.account_tx(prefix_len, prefix_len) {
                service.record_upstream_transfer(&tunnel.pool_label, total_tx, total_rx);
                record_tunnel_abort(
                    service,
                    &tunnel.host_port,
                    &tunnel.pool_label,
                    tunnel.client_ip.as_deref(),
                    reason,
                    total_rx,
                    total_tx,
                );
                shutdown_tcp_quiet(client, Shutdown::Both);
                return;
            }
        }
        if tunnel
            .upstream
            .write_all(client_prefix)
            .and_then(|()| tunnel.upstream.flush())
            .is_err()
        {
            return;
        }
        total_tx = total_tx.saturating_add(prefix_len);
    }

    let idle_timeout = Some(Duration::from_secs(120));
    if let Err(e) = client
        .set_read_timeout(idle_timeout)
        .and_then(|()| client.set_write_timeout(idle_timeout))
    {
        eprintln!("[proxy-guard] Warning: Failed to set client timeouts: {e}");
    }
    tunnel.upstream.set_read_timeout(idle_timeout);
    tunnel.upstream.set_write_timeout(idle_timeout);

    let sni_client_ip = tunnel.client_ip.clone();
    let check_sni_blocked = |sni_host: &str| -> bool {
        if sni_host.eq_ignore_ascii_case(&tunnel_host) {
            return false;
        }
        let sni_url = format!("https://{sni_host}/");
        service
            .evaluate_url_for_live_proxy(&sni_url, "CONNECT", None, sni_client_ip.as_deref())
            .is_blocked()
    };
    let sni_guard: Option<&(dyn Fn(&str) -> bool + Sync)> = client_prefix
        .is_empty()
        .then_some(&check_sni_blocked as &(dyn Fn(&str) -> bool + Sync));

    let (spliced_tx, spliced_rx, abort_reason) = match &mut tunnel.upstream {
        UpstreamStream::Plain(tcp) => {
            bidirectional_splice_with_policy(client, tcp, budget_policy.as_ref(), sni_guard)
        }
        UpstreamStream::Tls(tls) => {
            bidirectional_splice_tls_with_policy(client, tls, budget_policy.as_ref(), sni_guard)
        }
    };
    total_tx = total_tx.saturating_add(spliced_tx);
    total_rx = total_rx.saturating_add(spliced_rx);
    service.record_upstream_transfer(&tunnel.pool_label, total_tx, total_rx);
    if let Some(reason) = abort_reason {
        record_tunnel_abort(
            service,
            &tunnel.host_port,
            &tunnel.pool_label,
            tunnel.client_ip.as_deref(),
            reason,
            total_rx,
            total_tx,
        );
    }
}

/// Completes a deferred raw-IP TLS tunnel after `200 Connection Established` or SOCKS5
/// `REP_SUCCEEDED` was sent: peeks & reassembles the TLS `ClientHello` SNI, then evaluates rules
/// and dials upstream on the real SNI host at 0 upstream bytes before forwarding.
pub(super) fn complete_deferred_raw_ip_tunnel(
    client: &mut TcpStream,
    host_port: &str,
    client_prefix: &[u8],
    client_ip: Option<&str>,
    service: &ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<&str>,
) {
    let Some((peeked, sni_host)) = peek_tls_client_hello(client, client_prefix) else {
        return;
    };
    let (_, port) = split_host_port(host_port, 443);
    let target = sni_host.map_or_else(|| host_port.to_string(), |sni| format!("{sni}:{port}"));
    let Ok(tunnel) = open_connect_tunnel(client_ip, &target, service, query, fallback_upstream)
    else {
        shutdown_tcp_quiet(client, Shutdown::Both);
        return;
    };
    tunnel.upstream.set_nodelay(true);
    splice_established_tunnel(client, tunnel, &peeked, service);
}

pub fn handle_https_connect(
    client: &mut TcpStream,
    host_port: &str,
    client_prefix: &[u8],
    service: &ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<String>,
) {
    let client_ip = client.peer_addr().ok().map(|a| a.ip().to_string());
    if should_defer_raw_ip_sni_dial(host_port) {
        set_client_nodelay(client);
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .and_then(|()| client.flush())
            .is_err()
        {
            return;
        }
        complete_deferred_raw_ip_tunnel(
            client,
            host_port,
            client_prefix,
            client_ip.as_deref(),
            service,
            query,
            fallback_upstream.as_deref(),
        );
        return;
    }

    let tunnel = match open_connect_tunnel(
        client_ip.as_deref(),
        host_port,
        service,
        query,
        fallback_upstream.as_deref(),
    ) {
        Ok(t) => t,
        Err(err) => {
            let resp: &[u8] = match err {
                TunnelOpenError::Blocked => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 23\r\nConnection: close\r\n\r\nBlocked by Proxy Guard\n",
                TunnelOpenError::NoCleanProxy => b"HTTP/1.1 503 Service Unavailable\r\nX-Proxy-Guard-Reason: no-clean-proxy\r\nContent-Length: 25\r\nConnection: close\r\n\r\nNo Clean Proxy Available\n",
                TunnelOpenError::UpstreamFailed => b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            };
            if let Err(e) = client.write_all(resp) {
                eprintln!("[proxy-guard] Warning: Failed to write CONNECT error response: {e}");
            }
            return;
        }
    };

    // Disable Nagle's algorithm to avoid 40ms delayed-ACK stalls during TLS handshakes
    set_client_nodelay(client);
    tunnel.upstream.set_nodelay(true);

    // RFC 9110: Write complete success response to client FIRST
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }

    splice_established_tunnel(client, tunnel, client_prefix, service);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConnectError {
    Auth407,
    TlsFailed(String),
    Other,
}

const MAX_CONNECT_FAILOVER_ATTEMPTS: usize = 5;

fn perform_connect_handshake(
    mut stream: UpstreamStream,
    host_port: &str,
    auth: Option<&crate::domain::ProxyAuth>,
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
    let mut resp_header_end = None;
    while resp_header_buf.len() < 16384 {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(ConnectError::Other),
            Ok(n) => {
                resp_header_buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&resp_header_buf) {
                    resp_header_end = Some(pos);
                    break;
                }
            }
        }
    }

    let resp_end = resp_header_end.ok_or(ConnectError::Other)?;
    let header_str = String::from_utf8_lossy(&resp_header_buf[..resp_end]);
    let mut status_parts = header_str.lines().next().unwrap_or("").split_whitespace();
    let proto = status_parts.next().unwrap_or("");
    let status_code = status_parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/") {
        return Err(ConnectError::Other);
    }
    match status_code {
        "407" => Err(ConnectError::Auth407),
        "200" => Ok((stream, resp_header_buf[resp_end..].to_vec())),
        _ => Err(ConnectError::Other),
    }
}

fn try_dial_connect_proxy(
    proxy: &UpstreamProxy,
    host_port: &str,
) -> Result<(UpstreamStream, Vec<u8>), ConnectError> {
    let addr = format!("{}:{}", proxy.host, proxy.port);
    let stream = try_connect_socket(&addr).ok_or(ConnectError::Other)?;
    match proxy.protocol {
        ProxyProtocol::Socks5 => {
            let (th, port_num) = split_host_port(host_port, 443);
            perform_socks5_connect(stream, th, port_num, proxy.auth.as_ref())
                .map(|s| (UpstreamStream::Plain(s), Vec::new()))
                .ok_or(ConnectError::Other)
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
    }
}

fn record_connect_failure(
    service: &ProxyGuardService,
    proxy_id: &str,
    err: ConnectError,
    query: &ProxySelectionQuery,
) {
    match err {
        ConnectError::Auth407 => service.record_proxy_auth_failure_with_reason(
            proxy_id,
            Some("HTTP 407 Proxy Authentication Required (CONNECT)"),
        ),
        other => {
            let reason = match other {
                ConnectError::TlsFailed(msg) => Cow::Owned(msg),
                ConnectError::Other | ConnectError::Auth407 => {
                    Cow::Borrowed("Upstream CONNECT tunnel dial/handshake failed")
                }
            };
            if let Some(ref prov) = query.provider {
                if let Some(ref cip) = query.client_ip {
                    service.record_proxy_client_failure(proxy_id, cip, Some(prov), Some(&reason));
                }
                service.record_provider_proxy_outcome(proxy_id, prov, false);
            } else {
                service.record_proxy_failure_with_reason(proxy_id, Some(&reason));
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

/// Dials strictly through the configured proxy pool with multi-hop failover.
fn dial_named_pool_connect_tunnel<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    host_port: &str,
) -> Option<(UpstreamStream, Vec<u8>, bool, ProxySlotGuard<'a>)> {
    let mut attempt_query = query.clone();
    let mut current = service.select_proxy(&attempt_query)?;

    for _ in 0..MAX_CONNECT_FAILOVER_ATTEMPTS {
        let Some(slot_guard) = ProxySlotGuard::try_acquire(service, &current.id) else {
            attempt_query.exclude_ids.push(current.id.clone());
            current = service.select_fallback(&current.id, &attempt_query)?;
            continue;
        };
        match try_dial_connect_proxy(&current, host_port) {
            Ok((stream, leftover)) => {
                service.record_proxy_result(&current.id, true);
                if let Some(ref prov) = attempt_query.provider {
                    service.record_provider_proxy_outcome(&current.id, prov, true);
                }
                return Some((
                    stream,
                    leftover,
                    current.is_residential_product(),
                    slot_guard,
                ));
            }
            Err(err) => {
                drop(slot_guard);
                record_connect_failure(service, &current.id, err, &attempt_query);
                attempt_query.exclude_ids.push(current.id.clone());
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
) -> Option<(UpstreamStream, Vec<u8>, bool, Option<ProxySlotGuard<'a>>)> {
    // 1. Try pool proxy selection with multi-hop failover across all remaining healthy proxies
    if let Some((stream, leftover, is_resi, guard)) =
        dial_named_pool_connect_tunnel(service, query, host_port)
    {
        return Some((stream, leftover, is_resi, Some(guard)));
    }

    // 2. Try static fallback CLI proxy ONLY when no pool proxies are configured
    if !service.has_proxies() {
        if let Some(up) = fallback_url {
            if let Ok(parsed) = UpstreamProxy::parse(up, None, None, None) {
                if let Ok((s, leftover)) = try_dial_connect_proxy(&parsed, host_port) {
                    return Some((s, leftover, parsed.is_residential_product(), None));
                }
            }
        }
        // 3. Direct connection to target with SSRF protection (only when pool is empty)
        return try_connect_target_socket(host_port)
            .map(|s| (UpstreamStream::Plain(s), Vec::new(), false, None));
    }
    None
}

const SPLICE_BUF_SIZE: usize = 32 * 1024;

/// Splices two TCP streams bidirectionally without TLS termination, returning `(bytes_a_to_b, bytes_b_to_a)`.
pub fn bidirectional_splice(stream_a: &mut TcpStream, stream_b: &mut TcpStream) -> (u64, u64) {
    let (tx, rx, _) = bidirectional_splice_with_budget(stream_a, stream_b, None);
    (tx, rx)
}

pub fn bidirectional_splice_with_budget(
    stream_a: &mut TcpStream,
    stream_b: &mut TcpStream,
    budget: Option<&TunnelBudgetPolicy>,
) -> (u64, u64, Option<&'static str>) {
    bidirectional_splice_with_policy(stream_a, stream_b, budget, None)
}

fn splice_tx_half(
    mut a_reader: TcpStream,
    mut b_writer: TcpStream,
    budget: Option<&TunnelBudgetPolicy>,
    sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
) -> (u64, Option<&'static str>) {
    let mut buf = [0u8; SPLICE_BUF_SIZE];
    let mut tx_bytes = 0u64;
    let mut hello_buf = TlsClientHelloBuffer::new();
    let mut send = |data: &[u8], tx: &mut u64| -> Result<(), Option<&'static str>> {
        let next = tx.saturating_add(data.len() as u64);
        if let Some(pol) = budget {
            pol.account_tx(data.len() as u64, next).map_err(Some)?;
        }
        b_writer.write_all(data).map_err(|_| None)?;
        *tx = next;
        Ok(())
    };
    loop {
        match a_reader.read(&mut buf) {
            Ok(0) => {
                if let HelloFeedResult::Forward(tail) = hello_buf.finish_and_check(sni_blocker) {
                    if let Err(Some(reason)) = send(&tail, &mut tx_bytes) {
                        shutdown_tcp_quiet(&a_reader, Shutdown::Both);
                        shutdown_tcp_quiet(&b_writer, Shutdown::Both);
                        return (tx_bytes, Some(reason));
                    }
                }
                shutdown_tcp_quiet(&b_writer, Shutdown::Write);
                return (tx_bytes, None);
            }
            Err(_) => {
                shutdown_tcp_quiet(&b_writer, Shutdown::Both);
                return (tx_bytes, None);
            }
            Ok(n) => match hello_buf.feed(&buf[..n], sni_blocker) {
                HelloFeedResult::Buffering => {}
                HelloFeedResult::Blocked => {
                    shutdown_tcp_quiet(&a_reader, Shutdown::Both);
                    shutdown_tcp_quiet(&b_writer, Shutdown::Both);
                    return (tx_bytes, None);
                }
                HelloFeedResult::Forward(data) => {
                    if let Err(reason) = send(&data, &mut tx_bytes) {
                        shutdown_tcp_quiet(&a_reader, Shutdown::Both);
                        if reason.is_some() {
                            shutdown_tcp_quiet(&b_writer, Shutdown::Both);
                        }
                        return (tx_bytes, reason);
                    }
                }
            },
        }
    }
}

pub(super) fn bidirectional_splice_with_policy(
    stream_a: &mut TcpStream,
    stream_b: &mut TcpStream,
    budget: Option<&TunnelBudgetPolicy>,
    sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
) -> (u64, u64, Option<&'static str>) {
    let (Ok(a_reader), Ok(b_writer), Ok(mut a_writer), Ok(mut b_reader)) = (
        stream_a.try_clone(),
        stream_b.try_clone(),
        stream_a.try_clone(),
        stream_b.try_clone(),
    ) else {
        return (0, 0, None);
    };

    let mut rx_bytes = 0u64;
    let mut abort_reason: Option<&'static str> = None;

    let (tx_bytes, tx_abort) = thread::scope(|scope| {
        let t1 = scope.spawn(move || splice_tx_half(a_reader, b_writer, budget, sni_blocker));

        let mut buf = [0u8; SPLICE_BUF_SIZE];
        let mut win_started = Instant::now();
        let mut win_rx = 0u64;
        let mut streak = 0u8;

        loop {
            match b_reader.read(&mut buf) {
                Ok(0) => {
                    flush_tcp_quiet(&mut a_writer);
                    shutdown_tcp_quiet(&a_writer, Shutdown::Write);
                    break;
                }
                Err(_) => {
                    shutdown_tcp_quiet(&a_writer, Shutdown::Both);
                    break;
                }
                Ok(n) => {
                    rx_bytes = rx_bytes.saturating_add(n as u64);
                    if let Some(pol) = budget {
                        if let Err(reason) = pol.account_rx(
                            n as u64,
                            rx_bytes,
                            &mut win_started,
                            &mut win_rx,
                            &mut streak,
                        ) {
                            abort_reason = Some(reason);
                            shutdown_tcp_quiet(&a_writer, Shutdown::Both);
                            shutdown_tcp_quiet(&b_reader, Shutdown::Both);
                            break;
                        }
                    }
                    if a_writer.write_all(&buf[..n]).is_err() {
                        shutdown_tcp_quiet(&b_reader, Shutdown::Both);
                        break;
                    }
                }
            }
        }

        shutdown_tcp_quiet(stream_a, Shutdown::Both);
        shutdown_tcp_quiet(stream_b, Shutdown::Both);
        t1.join().unwrap_or((0, None))
    });
    (tx_bytes, rx_bytes, abort_reason.or(tx_abort))
}
