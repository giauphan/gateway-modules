//! HTTPS CONNECT Tunneling, SNI/ECH Guard, and Bidirectional Splicing.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

pub(super) use super::tunnel_dial::{
    open_connect_tunnel, open_connect_tunnel_with_eval, EstablishedTunnel, TunnelOpenError,
};
pub use super::upstream_stream::{
    bidirectional_splice, bidirectional_splice_with_budget, is_raw_ip_host_port,
};
use super::upstream_stream::{
    bidirectional_splice_measure_ttfb, bidirectional_splice_tls_with_policy, peek_tls_client_hello,
    should_defer_raw_ip_sni_dial, shutdown_tcp_quiet, TunnelBudgetPolicy, UpstreamStream,
};
use super::utils::split_host_port;
use crate::domain::{
    is_ech_outer_sni_for_named_tunnel, is_metered_residential_pool_or_tag,
    is_resi_allowed_for_provider, is_shared_captcha_host, resolve_effective_target_provider,
    ProxySelectionQuery, RequestLogEntry, RuleAction,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::service::{current_utc_time_str, ProxyGuardService};
use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

const RESI_CONGESTED_TOTAL_TTFB_MS: u64 = 4_500;
const RESI_ZERO_RX_STALL_MS: u64 = 3_500;

fn set_client_nodelay(client: &TcpStream) {
    if let Err(e) = client.set_nodelay(true) {
        eprintln!("[proxy-guard] Warning: Failed to set TCP_NODELAY on CONNECT client: {e}");
    }
}

fn record_deferred_loopback_bridge_outcome(
    service: &ProxyGuardService,
    tunnel: &EstablishedTunnel<'_>,
    success: bool,
    latency_ms: u64,
    error_reason: Option<&str>,
) {
    let Some(base_id) = tunnel
        .base_proxy_id
        .as_deref()
        .or(tunnel.selected_proxy_id.as_deref())
    else {
        return;
    };
    let concrete_id = tunnel.selected_proxy_id.as_deref().unwrap_or(base_id);
    service.record_proxy_latency_us(concrete_id, latency_ms.saturating_mul(1_000), success);
    if success {
        service.record_proxy_result(base_id, true);
        if let Some(ref prov) = tunnel.caller_provider {
            service.record_provider_proxy_outcome(concrete_id, prov, true);
        }
    } else {
        service.record_proxy_failure_with_reason(base_id, error_reason);
        if let Some(ref prov) = tunnel.caller_provider {
            service.record_provider_proxy_outcome(concrete_id, prov, false);
            service.invalidate_client_provider_lease(
                tunnel.client_ip.as_deref(),
                tunnel.session_id.as_deref(),
                prov,
            );
        }
    }
}

fn estimate_tunnel_abort_saved_bytes(reason: &str, hard_cap_rx_bytes: u64, total_rx: u64) -> u64 {
    if matches!(
        reason,
        "RESI_SESSION_QUOTA_EXHAUSTED" | "RESI_IP_QUOTA_EXHAUSTED"
    ) {
        return 0;
    }
    hard_cap_rx_bytes.saturating_sub(total_rx)
}

#[allow(clippy::too_many_arguments)]
fn record_tunnel_abort(
    service: &ProxyGuardService,
    host_port: &str,
    pool_label: &str,
    client_ip: Option<&str>,
    reason: &str,
    hard_cap_rx_bytes: u64,
    total_rx: u64,
    total_tx: u64,
) {
    let saved_bytes = estimate_tunnel_abort_saved_bytes(reason, hard_cap_rx_bytes, total_rx);
    service.record_aborted_heavy_stream(saved_bytes);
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
        bytes_saved: saved_bytes,
        client_ip: client_ip.map(str::to_string),
        upstream_proxy: None,
    });
}

/// Forwards any buffered leftover/prefix bytes, splices client <-> upstream bidirectionally,
/// auto-rotates congested residential sessions (`>= 4.5s` end-to-end TTFB), verifies actual
/// upstream bytes (`total_rx > 0`) on deferred loopback bridges, and records wire bytes.
pub(super) fn splice_established_tunnel(
    client: &mut TcpStream,
    mut tunnel: EstablishedTunnel<'_>,
    client_prefix: &[u8],
    service: &ProxyGuardService,
) {
    let mut total_tx = 0u64;
    let mut total_rx = 0u64;
    let splice_started = Instant::now();

    let is_metered_resi =
        tunnel.is_residential && is_metered_residential_pool_or_tag(&tunnel.pool_label);
    let budget_policy = if is_metered_resi && !tunnel.allow_heavy {
        let quota = service
            .resi_session_quota_bucket(tunnel.session_id.as_deref(), tunnel.client_ip.as_deref());
        let ip_quota = service.resi_ip_quota_bucket(tunnel.client_ip.as_deref());
        Some(TunnelBudgetPolicy::residential_default(Some(quota)).with_ip_quota(ip_quota))
    } else {
        None
    };

    if !tunnel.leftover.is_empty() {
        if client.write_all(&tunnel.leftover).is_err() {
            return;
        }
        total_rx = total_rx.saturating_add(tunnel.leftover.len() as u64);
    }

    let tunnel_host = split_host_port(&tunnel.host_port, 443).0.to_string();
    let mut sent_tx_prefix = false;

    if !client_prefix.is_empty() {
        let Some((initial_bytes, peeked_sni)) = peek_tls_client_hello(client, client_prefix) else {
            return;
        };
        if let Some(sni_host) = peeked_sni {
            if is_mismatched_sni_disallowed(
                service,
                &sni_host,
                &tunnel_host,
                tunnel.is_residential,
                tunnel.allow_heavy,
                tunnel.caller_provider.as_deref(),
                tunnel.client_ip.as_deref(),
            ) {
                shutdown_tcp_quiet(client, Shutdown::Both);
                return;
            }
        }
        let prefix_len = initial_bytes.len() as u64;
        if let Some(ref pol) = budget_policy {
            if let Err(reason) = pol.account_tx(prefix_len, prefix_len) {
                service.record_upstream_transfer(&tunnel.pool_label, total_tx, total_rx);
                if is_metered_resi {
                    service.record_resi_host_transfer(&tunnel.host_port, total_tx, total_rx);
                }
                record_tunnel_abort(
                    service,
                    &tunnel.host_port,
                    &tunnel.pool_label,
                    tunnel.client_ip.as_deref(),
                    reason,
                    pol.hard_cap_rx_bytes,
                    total_rx,
                    total_tx,
                );
                shutdown_tcp_quiet(client, Shutdown::Both);
                return;
            }
        }
        if tunnel
            .upstream
            .write_all(&initial_bytes)
            .and_then(|()| tunnel.upstream.flush())
            .is_err()
        {
            if tunnel.defer_loopback_health && total_rx == 0 {
                let elapsed_ms =
                    u64::try_from(splice_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                record_deferred_loopback_bridge_outcome(
                    service,
                    &tunnel,
                    false,
                    tunnel.dial_rtt_ms.saturating_add(elapsed_ms),
                    Some("Local bridge closed tunnel on client write (remote exit node unreachable or dead)"),
                );
            }
            if tunnel.can_rotate_resi {
                service.rotate_dirty_resi_session(
                    tunnel.session_id.as_deref(),
                    tunnel.selected_proxy_id.as_deref(),
                    None,
                );
            }
            return;
        }
        total_tx = total_tx.saturating_add(prefix_len);
        sent_tx_prefix = prefix_len > 0;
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
    let sni_caller_provider = tunnel.caller_provider.clone();
    let is_resi = tunnel.is_residential;
    let allow_heavy = tunnel.allow_heavy;
    let check_sni_blocked = |sni_host: &str| -> bool {
        is_mismatched_sni_disallowed(
            service,
            sni_host,
            &tunnel_host,
            is_resi,
            allow_heavy,
            sni_caller_provider.as_deref(),
            sni_client_ip.as_deref(),
        )
    };
    let sni_guard: Option<&(dyn Fn(&str) -> bool + Sync)> = client_prefix
        .is_empty()
        .then_some(&check_sni_blocked as &(dyn Fn(&str) -> bool + Sync));

    let (spliced_tx, spliced_rx, abort_reason, first_rx_ttfb_ms) = match &mut tunnel.upstream {
        UpstreamStream::Plain(tcp) => bidirectional_splice_measure_ttfb(
            client,
            tcp,
            budget_policy.as_ref(),
            sni_guard,
            sent_tx_prefix,
        ),
        UpstreamStream::Tls(tls) => {
            let (tx, rx, ab) = bidirectional_splice_tls_with_policy(
                client,
                tls,
                budget_policy.as_ref(),
                sni_guard,
            );
            (tx, rx, ab, None)
        }
    };
    total_tx = total_tx.saturating_add(spliced_tx);
    total_rx = total_rx.saturating_add(spliced_rx);

    let elapsed_ms = u64::try_from(splice_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if tunnel.defer_loopback_health {
        let total_rtt_ms = tunnel
            .dial_rtt_ms
            .saturating_add(first_rx_ttfb_ms.unwrap_or(elapsed_ms));
        if total_rx > 0 {
            record_deferred_loopback_bridge_outcome(service, &tunnel, true, total_rtt_ms, None);
        } else if total_tx > 0 && abort_reason.is_none() {
            record_deferred_loopback_bridge_outcome(
                service,
                &tunnel,
                false,
                total_rtt_ms,
                Some("Local bridge closed tunnel with 0 bytes from upstream (remote exit node unreachable or dead)"),
            );
        }
    }

    if tunnel.can_rotate_resi {
        let congested_ttfb = first_rx_ttfb_ms.is_some_and(|ttfb| {
            tunnel.dial_rtt_ms.saturating_add(ttfb) >= RESI_CONGESTED_TOTAL_TTFB_MS
        });
        let zero_rx_stall = total_tx > 0
            && total_rx == 0
            && tunnel.dial_rtt_ms.saturating_add(elapsed_ms) >= RESI_ZERO_RX_STALL_MS;
        if congested_ttfb || zero_rx_stall {
            if let Some(ref pid) = tunnel.selected_proxy_id {
                let penalty_us = tunnel
                    .dial_rtt_ms
                    .saturating_add(first_rx_ttfb_ms.unwrap_or(elapsed_ms))
                    .saturating_mul(1_000);
                service.record_proxy_latency_us(pid, penalty_us, false);
            }
            service.rotate_dirty_resi_session(
                tunnel.session_id.as_deref(),
                tunnel.selected_proxy_id.as_deref(),
                None,
            );
        }
    }

    service.record_upstream_transfer(&tunnel.pool_label, total_tx, total_rx);
    if is_metered_resi {
        service.record_resi_host_transfer(&tunnel.host_port, total_tx, total_rx);
    }
    if let Some(reason) = abort_reason {
        let cap_rx = budget_policy.as_ref().map_or(0, |p| p.hard_cap_rx_bytes);
        record_tunnel_abort(
            service,
            &tunnel.host_port,
            &tunnel.pool_label,
            tunnel.client_ip.as_deref(),
            reason,
            cap_rx,
            total_rx,
            total_tx,
        );
    }
}

fn is_mismatched_sni_disallowed(
    service: &ProxyGuardService,
    sni_host: &str,
    tunnel_host: &str,
    is_residential: bool,
    _allow_heavy: bool,
    caller_provider: Option<&str>,
    client_ip: Option<&str>,
) -> bool {
    if sni_host.eq_ignore_ascii_case(tunnel_host)
        || is_ech_outer_sni_for_named_tunnel(sni_host, tunnel_host)
    {
        return false;
    }
    let sni_url = format!("https://{sni_host}/");
    let dec = service.evaluate_url_for_live_proxy(&sni_url, "CONNECT", None, client_ip);
    if dec.is_blocked() {
        return true;
    }
    if is_residential {
        if dec.action == RuleAction::BypassDirect {
            return true;
        }
        let allowed = service.get_resi_allowed_providers();
        if !allowed.is_empty() && !is_shared_captcha_host(sni_host) {
            let effective = resolve_effective_target_provider(caller_provider, sni_host, &allowed);
            if !is_resi_allowed_for_provider(effective.as_deref(), &allowed) {
                return true;
            }
        }
    }
    false
}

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
    let reject_unverified_resi = sni_host.is_none();
    let eval_target = sni_host.map_or_else(|| host_port.to_string(), |sni| format!("{sni}:{port}"));
    let Ok(tunnel) = open_connect_tunnel_with_eval(
        client_ip,
        host_port,
        &eval_target,
        reject_unverified_resi,
        service,
        query,
        fallback_upstream,
    ) else {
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

    set_client_nodelay(client);
    tunnel.upstream.set_nodelay(true);

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }

    splice_established_tunnel(client, tunnel, client_prefix, service);
}
