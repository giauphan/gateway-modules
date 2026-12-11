//! HTTPS CONNECT Tunneling and Failover Splicing.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

use super::upstream_stream::{bidirectional_splice_tls, UpstreamStream};
use super::utils::{
    base64_encode, find_header_end, perform_socks5_connect, split_host_port, try_connect_socket,
    try_connect_target_socket,
};
use super::ProxySlotGuard;
use crate::domain::{
    infer_provider_from_host, is_shared_captcha_host, ProxyProtocol, ProxyRotationStrategy,
    ProxySelectionQuery, RequestLogEntry, RuleAction, UpstreamProxy,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::service::{current_utc_time_str, ProxyGuardService};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::thread;
use std::time::Duration;

pub(super) struct EstablishedTunnel<'a> {
    pub upstream: UpstreamStream,
    pub leftover: Vec<u8>,
    pub pool_label: String,
    _slot_guard: Option<ProxySlotGuard<'a>>,
}

pub(super) enum TunnelOpenError {
    Blocked,
    UpstreamFailed,
}

fn log_connect_error(
    service: &ProxyGuardService,
    id: String,
    url: String,
    host: &str,
    reason: String,
    client_ip: Option<&str>,
) {
    service.log_request(RequestLogEntry {
        id,
        timestamp: current_utc_time_str(),
        method: "CONNECT".to_string(),
        url,
        host: host.to_string(),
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
    let fake_url = format!("https://{host_port}/");
    let decision = service.evaluate_url_with_client(&fake_url, "CONNECT", None, client_ip);

    if decision.is_blocked() {
        // Drop connection immediately! Zero bytes to upstream paid proxy.
        return Err(TunnelOpenError::Blocked);
    }

    let mut resolved_query = query.clone();
    if resolved_query.client_ip.is_none() {
        resolved_query.client_ip = client_ip.map(str::to_string);
    }
    let force_round_robin = resolved_query.round_robin
        || resolved_query.strategy == Some(ProxyRotationStrategy::RoundRobin);
    resolved_query.lease_affinity = !force_round_robin;
    if resolved_query.provider.is_none() {
        if !force_round_robin && is_shared_captcha_host(host_port) {
            resolved_query.provider = service.resolve_active_lease_provider(
                resolved_query.client_ip.as_deref(),
                resolved_query.session_id.as_deref(),
            );
        }
        if resolved_query.provider.is_none() {
            if let Some(inferred) = infer_provider_from_host(host_port) {
                resolved_query.provider = Some(inferred.into_owned());
            }
        }
    }

    let (upstream, leftover, pool_label, slot_guard): (
        UpstreamStream,
        Vec<u8>,
        String,
        Option<ProxySlotGuard<'a>>,
    ) = match &decision.action {
        RuleAction::BypassDirect => match try_connect_target_socket(host_port) {
            Some(s) => (
                UpstreamStream::Plain(s),
                Vec::new(),
                "direct".to_string(),
                None,
            ),
            None => {
                log_connect_error(
                    service,
                    format!("err_connect_{host_port}"),
                    fake_url,
                    host_port,
                    format!("Direct CONNECT failed to {host_port}"),
                    client_ip,
                );
                return Err(TunnelOpenError::UpstreamFailed);
            }
        },
        RuleAction::RoutePool(pool_name) => {
            let mut pool_query = resolved_query.clone();
            pool_query.pool = Some(pool_name.clone());
            match dial_named_pool_connect_tunnel(service, &pool_query, host_port) {
                Some((s, l, guard)) => (s, l, pool_name.clone(), Some(guard)),
                None => {
                    log_connect_error(
                        service,
                        format!("err_connect_{pool_name}"),
                        fake_url,
                        host_port,
                        format!(
                            "All CONNECT upstream proxies in pool '{pool_name}' failed or quarantined"
                        ),
                        client_ip,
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
            match dial_connect_tunnel(service, &resolved_query, fallback_upstream, host_port) {
                Some((s, l, guard)) => (s, l, label, guard),
                None => {
                    log_connect_error(
                        service,
                        format!("err_connect_{host_port}"),
                        fake_url,
                        host_port,
                        format!("Upstream CONNECT tunnel failed for {host_port} (pool={label})"),
                        client_ip,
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
        _slot_guard: slot_guard,
    })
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

    // Forward buffered leftover bytes from upstream handshake if any
    if !tunnel.leftover.is_empty() {
        if client.write_all(&tunnel.leftover).is_err() {
            return;
        }
        total_rx = total_rx.saturating_add(tunnel.leftover.len() as u64);
    }

    // Forward pipelined client data (e.g. TLS ClientHello) to upstream
    if !client_prefix.is_empty() {
        if tunnel
            .upstream
            .write_all(client_prefix)
            .and_then(|()| tunnel.upstream.flush())
            .is_err()
        {
            return;
        }
        total_tx = total_tx.saturating_add(client_prefix.len() as u64);
    }

    // Set a reasonable idle timeout (120s) to prevent permanent thread/socket leaks
    let idle_timeout = Some(Duration::from_secs(120));
    let _ = client.set_read_timeout(idle_timeout);
    let _ = client.set_write_timeout(idle_timeout);
    tunnel.upstream.set_read_timeout(idle_timeout);
    tunnel.upstream.set_write_timeout(idle_timeout);

    let (spliced_tx, spliced_rx) = match &mut tunnel.upstream {
        UpstreamStream::Plain(tcp) => bidirectional_splice(client, tcp),
        UpstreamStream::Tls(tls) => bidirectional_splice_tls(client, tls),
    };
    total_tx = total_tx.saturating_add(spliced_tx);
    total_rx = total_rx.saturating_add(spliced_rx);
    service.record_upstream_transfer(&tunnel.pool_label, total_tx, total_rx);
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
    let tunnel = match open_connect_tunnel(
        client_ip.as_deref(),
        host_port,
        service,
        query,
        fallback_upstream.as_deref(),
    ) {
        Ok(t) => t,
        Err(TunnelOpenError::Blocked) => {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 26\r\nConnection: close\r\n\r\nBlocked by Proxy Guard\n");
            return;
        }
        Err(TunnelOpenError::UpstreamFailed) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
    };

    // Disable Nagle's algorithm to avoid 40ms delayed-ACK stalls during TLS handshakes
    let _ = client.set_nodelay(true);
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
    let auth_hdr = match auth {
        Some(a) => {
            let creds = format!("{}:{}", a.username, a.password);
            format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64_encode(creds.as_bytes())
            )
        }
        None => String::new(),
    };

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
    let first_line = header_str.lines().next().unwrap_or("");
    let mut status_parts = first_line.split_whitespace();
    let proto = status_parts.next().unwrap_or("");
    let status_code = status_parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/") {
        return Err(ConnectError::Other);
    }
    if status_code == "407" {
        return Err(ConnectError::Auth407);
    }
    if status_code != "200" {
        return Err(ConnectError::Other);
    }

    let leftover = resp_header_buf[resp_end..].to_vec();
    Ok((stream, leftover))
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
        ConnectError::Auth407 => {
            service.record_proxy_auth_failure_with_reason(
                proxy_id,
                Some("HTTP 407 Proxy Authentication Required (CONNECT)"),
            );
            if let Some(ref prov) = query.provider {
                service.invalidate_client_provider_lease(
                    query.client_ip.as_deref(),
                    query.session_id.as_deref(),
                    prov,
                );
            }
        }
        ConnectError::TlsFailed(msg) => {
            if let Some(ref prov) = query.provider {
                if let Some(ref cip) = query.client_ip {
                    service.record_proxy_client_failure(proxy_id, cip, Some(prov), Some(&msg));
                }
                service.record_provider_proxy_outcome(proxy_id, prov, false);
                service.invalidate_client_provider_lease(
                    query.client_ip.as_deref(),
                    query.session_id.as_deref(),
                    prov,
                );
            } else {
                service.record_proxy_failure_with_reason(proxy_id, Some(&msg));
            }
        }
        ConnectError::Other => {
            let reason = "Upstream CONNECT tunnel dial/handshake failed";
            if let Some(ref prov) = query.provider {
                if let Some(ref cip) = query.client_ip {
                    service.record_proxy_client_failure(proxy_id, cip, Some(prov), Some(reason));
                }
                service.record_provider_proxy_outcome(proxy_id, prov, false);
                service.invalidate_client_provider_lease(
                    query.client_ip.as_deref(),
                    query.session_id.as_deref(),
                    prov,
                );
            } else {
                service.record_proxy_failure_with_reason(proxy_id, Some(reason));
            }
        }
    }
}

/// Dials strictly through the requested named pool with multi-hop failover (fail-closed: never falls back to direct).
fn dial_named_pool_connect_tunnel<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    host_port: &str,
) -> Option<(UpstreamStream, Vec<u8>, ProxySlotGuard<'a>)> {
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
                return Some((stream, leftover, slot_guard));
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
) -> Option<(UpstreamStream, Vec<u8>, Option<ProxySlotGuard<'a>>)> {
    // 1. Try pool proxy selection with multi-hop failover across all remaining healthy proxies
    let mut attempt_query = query.clone();
    if let Some(mut current) = service.select_proxy(&attempt_query) {
        for _ in 0..MAX_CONNECT_FAILOVER_ATTEMPTS {
            let Some(slot_guard) = ProxySlotGuard::try_acquire(service, &current.id) else {
                attempt_query.exclude_ids.push(current.id.clone());
                match service.select_fallback(&current.id, &attempt_query) {
                    Some(next_proxy) => {
                        current = next_proxy;
                        continue;
                    }
                    None => break,
                }
            };
            match try_dial_connect_proxy(&current, host_port) {
                Ok((stream, leftover)) => {
                    service.record_proxy_result(&current.id, true);
                    if let Some(ref prov) = attempt_query.provider {
                        service.record_provider_proxy_outcome(&current.id, prov, true);
                    }
                    return Some((stream, leftover, Some(slot_guard)));
                }
                Err(err) => {
                    drop(slot_guard);
                    record_connect_failure(service, &current.id, err, &attempt_query);
                    attempt_query.exclude_ids.push(current.id.clone());
                    match service.select_fallback(&current.id, &attempt_query) {
                        Some(next_proxy) => current = next_proxy,
                        None => break,
                    }
                }
            }
        }
    }

    // 2. Try static fallback CLI proxy ONLY when no pool proxies are configured
    if !service.has_proxies() {
        if let Some(up) = fallback_url {
            if let Ok(parsed) = UpstreamProxy::parse(up, None, None, None) {
                if let Ok((s, leftover)) = try_dial_connect_proxy(&parsed, host_port) {
                    return Some((s, leftover, None));
                }
            }
        }
    }

    // 3. Direct connection to target with SSRF protection (only when pool is empty)
    if !service.has_proxies() {
        return try_connect_target_socket(host_port)
            .map(|s| (UpstreamStream::Plain(s), Vec::new(), None));
    }
    None
}

const SPLICE_BUF_SIZE: usize = 32 * 1024;

/// Splices two TCP streams bidirectionally without TLS termination, returning `(bytes_a_to_b, bytes_b_to_a)`.
pub fn bidirectional_splice(stream_a: &mut TcpStream, stream_b: &mut TcpStream) -> (u64, u64) {
    let mut a_reader = match stream_a.try_clone() {
        Ok(c) => c,
        Err(_) => return (0, 0),
    };
    let mut b_writer = match stream_b.try_clone() {
        Ok(c) => c,
        Err(_) => return (0, 0),
    };
    let mut a_writer = match stream_a.try_clone() {
        Ok(c) => c,
        Err(_) => return (0, 0),
    };
    let mut b_reader = match stream_b.try_clone() {
        Ok(c) => c,
        Err(_) => return (0, 0),
    };

    let t1 = thread::spawn(move || -> u64 {
        let mut buf = [0u8; SPLICE_BUF_SIZE];
        let mut tx_bytes = 0u64;
        loop {
            match a_reader.read(&mut buf) {
                Ok(0) => {
                    let _ = b_writer.shutdown(Shutdown::Write);
                    break;
                }
                Err(_) => {
                    let _ = b_writer.shutdown(Shutdown::Both);
                    break;
                }
                Ok(n) => {
                    if b_writer.write_all(&buf[..n]).is_err() {
                        let _ = a_reader.shutdown(Shutdown::Both);
                        break;
                    }
                    tx_bytes = tx_bytes.saturating_add(n as u64);
                }
            }
        }
        tx_bytes
    });

    let mut buf = [0u8; SPLICE_BUF_SIZE];
    let mut rx_bytes = 0u64;
    loop {
        match b_reader.read(&mut buf) {
            Ok(0) => {
                let _ = a_writer.flush();
                let _ = a_writer.shutdown(Shutdown::Write);
                break;
            }
            Err(_) => {
                let _ = a_writer.shutdown(Shutdown::Both);
                break;
            }
            Ok(n) => {
                if a_writer.write_all(&buf[..n]).is_err() {
                    let _ = b_reader.shutdown(Shutdown::Both);
                    break;
                }
                rx_bytes = rx_bytes.saturating_add(n as u64);
            }
        }
    }

    let _ = stream_a.shutdown(Shutdown::Both);
    let _ = stream_b.shutdown(Shutdown::Both);
    let tx_bytes = t1.join().unwrap_or(0);
    (tx_bytes, rx_bytes)
}
