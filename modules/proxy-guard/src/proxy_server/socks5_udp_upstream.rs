//! Upstream SOCKS5 UDP ASSOCIATE (RFC 1928) Dialer, Failover, and Return Reader.
//!
//! Clean Architecture: Infrastructure Adapter Layer (Submodule of `socks5_udp`).

use super::socks5::{
    negotiate_upstream_socks5_auth, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, CMD_UDP_ASSOCIATE,
    REP_SUCCEEDED, SOCKS5_VERSION,
};
use super::socks5_udp_codec::{
    current_epoch_millis, normalize_ip, UdpRelayState, UDP_MAX_DATAGRAM_BYTES, UDP_POLL_INTERVAL,
};
use super::upstream_stream::deduct_quota_buckets;
use super::utils::{is_private_or_restricted, resolve_cached_addrs, try_connect_socket};
use super::ProxySlotGuard;
use crate::domain::{ProxyProtocol, ProxySelectionQuery, RequestLogEntry, UpstreamProxy};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::service::{current_utc_time_str, ProxyGuardService, SlidingQuotaBucket};
use std::io::{ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

const MAX_UDP_FAILOVER_ATTEMPTS: usize = 5;

pub(super) struct UpstreamUdpAssociation<'a> {
    pub control_tcp: TcpStream,
    pub udp_socket: UdpSocket,
    pub relay_addr: SocketAddr,
    pub pool_label: String,
    pub is_residential: bool,
    pub is_metered_residential: bool,
    pub _slot_guard: Option<ProxySlotGuard<'a>>,
}

enum UdpReplyAddrResult {
    Ready(SocketAddr),
    CommandRejected,
    TransportError,
}

enum UdpDialResult<'a> {
    Connected(UpstreamUdpAssociation<'a>),
    UdpUnsupported,
    TransportFailed,
}

fn read_socks5_reply_addr(stream: &mut TcpStream) -> UdpReplyAddrResult {
    let mut hdr = [0u8; 4];
    if stream.read_exact(&mut hdr).is_err() {
        return UdpReplyAddrResult::TransportError;
    }
    if hdr[0] != SOCKS5_VERSION {
        return UdpReplyAddrResult::TransportError;
    }
    if hdr[1] != REP_SUCCEEDED {
        return UdpReplyAddrResult::CommandRejected;
    }

    let peer_ip = stream.peer_addr().ok().map(|a| normalize_ip(a.ip()));
    let addr = match hdr[3] {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            if stream.read_exact(&mut buf).is_err() {
                return UdpReplyAddrResult::TransportError;
            }
            let ip = Ipv4Addr::from([buf[0], buf[1], buf[2], buf[3]]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            if port == 0 {
                return UdpReplyAddrResult::TransportError;
            }
            let resolved_ip = if ip.is_unspecified() {
                peer_ip.unwrap_or(IpAddr::V4(ip))
            } else {
                IpAddr::V4(ip)
            };
            Some(SocketAddr::new(resolved_ip, port))
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            if stream.read_exact(&mut len_buf).is_err() {
                return UdpReplyAddrResult::TransportError;
            }
            let dlen = usize::from(len_buf[0]);
            if dlen == 0 {
                return UdpReplyAddrResult::TransportError;
            }
            let mut buf = vec![0u8; dlen + 2];
            if stream.read_exact(&mut buf).is_err() {
                return UdpReplyAddrResult::TransportError;
            }
            let Ok(domain) = std::str::from_utf8(&buf[..dlen]) else {
                return UdpReplyAddrResult::TransportError;
            };
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            if port == 0 {
                return UdpReplyAddrResult::TransportError;
            }
            resolve_cached_addrs(&format!("{domain}:{port}"))
                .and_then(|addrs| addrs.into_iter().next())
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            if stream.read_exact(&mut buf).is_err() {
                return UdpReplyAddrResult::TransportError;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            if port == 0 {
                return UdpReplyAddrResult::TransportError;
            }
            let resolved_ip = if ip.is_unspecified() {
                peer_ip.unwrap_or(IpAddr::V6(ip))
            } else {
                IpAddr::V6(ip)
            };
            Some(SocketAddr::new(resolved_ip, port))
        }
        _ => None,
    };

    match addr {
        Some(a) => {
            if peer_ip.is_some_and(|p| !is_private_or_restricted(&p))
                && is_private_or_restricted(&a.ip())
            {
                return UdpReplyAddrResult::TransportError;
            }
            UdpReplyAddrResult::Ready(a)
        }
        None => UdpReplyAddrResult::TransportError,
    }
}

fn perform_socks5_udp_associate<'a>(
    proxy: &UpstreamProxy,
    pool_label: String,
    slot_guard: Option<ProxySlotGuard<'a>>,
) -> UdpDialResult<'a> {
    let addr = format!("{}:{}", proxy.host, proxy.port);
    let Some(mut tcp) = try_connect_socket(&addr) else {
        return UdpDialResult::TransportFailed;
    };
    if negotiate_upstream_socks5_auth(&mut tcp, proxy.auth.as_ref()).is_none() {
        return UdpDialResult::TransportFailed;
    }

    if tcp
        .write_all(&[
            SOCKS5_VERSION,
            CMD_UDP_ASSOCIATE,
            0x00,
            ATYP_IPV4,
            0,
            0,
            0,
            0,
            0,
            0,
        ])
        .is_err()
        || tcp.flush().is_err()
    {
        return UdpDialResult::TransportFailed;
    }

    let relay_addr = match read_socks5_reply_addr(&mut tcp) {
        UdpReplyAddrResult::Ready(a) => a,
        UdpReplyAddrResult::CommandRejected => return UdpDialResult::UdpUnsupported,
        UdpReplyAddrResult::TransportError => return UdpDialResult::TransportFailed,
    };

    let bind_ip = if relay_addr.is_ipv6() {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    };
    let Ok(udp_socket) = UdpSocket::bind(bind_ip) else {
        return UdpDialResult::TransportFailed;
    };
    let is_residential =
        proxy.is_residential_product() || crate::domain::is_residential_pool_or_tag(&pool_label);
    let is_metered_residential =
        is_residential && crate::domain::is_metered_residential_pool_or_tag(&pool_label);
    UdpDialResult::Connected(UpstreamUdpAssociation {
        control_tcp: tcp,
        udp_socket,
        relay_addr,
        pool_label,
        is_residential,
        is_metered_residential,
        _slot_guard: slot_guard,
    })
}

pub(super) fn select_and_dial_upstream_udp<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<&str>,
) -> Option<UpstreamUdpAssociation<'a>> {
    if service.has_proxies() {
        let mut attempt_query = query.clone();
        let max_candidates = service.list_proxies().len().max(1);
        let mut current = service.select_proxy(&attempt_query)?;
        let mut dial_attempts = 0usize;

        for _ in 0..max_candidates {
            if dial_attempts >= MAX_UDP_FAILOVER_ATTEMPTS {
                break;
            }
            if current.protocol != ProxyProtocol::Socks5 {
                attempt_query.exclude_ids.push(current.id.clone());
                current = service.select_fallback(&current.id, &attempt_query)?;
                continue;
            }

            let Some(slot_guard) = ProxySlotGuard::try_acquire(service, &current.id) else {
                attempt_query.exclude_ids.push(current.id.clone());
                current = service.select_fallback(&current.id, &attempt_query)?;
                continue;
            };

            let actual_pool_label = current.effective_pool_label(attempt_query.pool.as_deref());
            match perform_socks5_udp_associate(&current, actual_pool_label, Some(slot_guard)) {
                UdpDialResult::Connected(assoc) => {
                    service.record_proxy_result(&current.id, true);
                    if let Some(ref prov) = attempt_query.provider {
                        service.record_provider_proxy_outcome(&current.id, prov, true);
                    }
                    return Some(assoc);
                }
                UdpDialResult::UdpUnsupported => {
                    // Do not degrade TCP CONNECT health when an upstream rejects CMD_UDP_ASSOCIATE.
                    attempt_query.exclude_ids.push(current.id.clone());
                    current = service.select_fallback(&current.id, &attempt_query)?;
                }
                UdpDialResult::TransportFailed => {
                    dial_attempts += 1;
                    service.record_proxy_failure_with_reason(
                        &current.id,
                        Some("Upstream SOCKS5 UDP ASSOCIATE transport/auth failed"),
                    );
                    attempt_query.exclude_ids.push(current.id.clone());
                    current = service.select_fallback(&current.id, &attempt_query)?;
                }
            }
        }
        return None;
    }

    if let Some(up) = fallback_upstream {
        if let Ok(parsed) = UpstreamProxy::parse(up, None, None, None) {
            if parsed.protocol == ProxyProtocol::Socks5 {
                if let UdpDialResult::Connected(assoc) =
                    perform_socks5_udp_associate(&parsed, parsed.effective_pool_label(None), None)
                {
                    return Some(assoc);
                }
            }
        }
    }
    None
}

/// Hard per-association UDP RX/TX byte caps on pay-per-GB Residential pools (`4 MiB`),
/// preventing QUIC / HTTP/3 video streams and uploads from bypassing TCP `TunnelBudgetPolicy`.
pub(super) const RESI_UDP_MAX_RX_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const RESI_UDP_MAX_TX_BYTES: u64 = 4 * 1024 * 1024;

pub(super) struct UdpResiBudget {
    pub max_rx_bytes: u64,
    pub session_quota: Option<Arc<SlidingQuotaBucket>>,
    pub ip_quota: Option<Arc<SlidingQuotaBucket>>,
}

/// Detects RFC 9000 / RFC 9369 QUIC Long-Header handshakes on UDP port 443 so residential
/// proxies drop HTTP/3 QUIC (forcing browsers to fall back to HTTPS TCP with SNI/BypassDirect)
/// without breaking non-QUIC UDP/443 probes.
pub(super) fn is_quic_udp_443(target_port: u16, payload: &[u8]) -> bool {
    if target_port != 443 || payload.len() < 7 || (payload[0] & 0x80) == 0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let is_known_quic_version = version == 0x0000_0001 // QUIC v1 (RFC 9000)
        || version == 0x6b33_43cf // QUIC v2 (RFC 9369)
        || (version & 0xffff_ff00) == 0xff00_0000 // IETF QUIC drafts
        || (version & 0x0f0f_0f0f) == 0x0a0a_0a0a; // QUIC GREASE version
    let is_padded_initial = payload.len() >= 1200 && (payload[0] & 0x40) != 0;
    is_known_quic_version || is_padded_initial
}

pub(super) struct ActivePoolRelay<'a> {
    pub assoc: UpstreamUdpAssociation<'a>,
    pub last_target_host: Option<String>,
    pub tx_bytes: u64,
    pub rx_bytes: Arc<AtomicU64>,
    pub relay_stop: Arc<AtomicBool>,
    pub budget_aborted: Arc<AtomicBool>,
    pub budget_abort_was_quota: Arc<AtomicBool>,
    pub max_tx_bytes: Option<u64>,
    pub session_quota: Option<Arc<SlidingQuotaBucket>>,
    pub ip_quota: Option<Arc<SlidingQuotaBucket>>,
    pub reader_thread: Option<JoinHandle<()>>,
}

impl ActivePoolRelay<'_> {
    pub(super) fn send_outbound_datagram(&mut self, packet: &[u8], target_host_port: &str) {
        if self.last_target_host.is_none() && !target_host_port.is_empty() {
            self.last_target_host = Some(target_host_port.to_string());
        }
        if self.relay_stop.load(Ordering::Acquire) {
            return;
        }
        let delta = packet.len() as u64;
        let next_tx = self.tx_bytes.saturating_add(delta);
        let cap_hit = self.max_tx_bytes.is_some_and(|cap| next_tx > cap);
        let quota_hit = !cap_hit
            && deduct_quota_buckets(self.session_quota.as_ref(), self.ip_quota.as_ref(), delta)
                .is_err();
        if cap_hit || quota_hit {
            if quota_hit {
                self.budget_abort_was_quota.store(true, Ordering::Release);
            }
            self.budget_aborted.store(true, Ordering::Release);
            self.relay_stop.store(true, Ordering::Release);
            return;
        }
        if self
            .assoc
            .udp_socket
            .send_to(packet, self.assoc.relay_addr)
            .is_ok()
        {
            self.tx_bytes = next_tx;
        }
    }

    pub(super) fn finish_and_record(
        mut self,
        service: &ProxyGuardService,
        client_ip: Option<&str>,
    ) {
        self.relay_stop.store(true, Ordering::Release);
        if let Some(handle) = self.reader_thread.take() {
            if let Err(e) = handle.join() {
                eprintln!("[proxy-guard] Warning: Upstream UDP relay thread panicked: {e:?}");
            }
        }
        let rx = self.rx_bytes.load(Ordering::Acquire);
        if self.tx_bytes > 0 || rx > 0 {
            service.record_upstream_transfer(&self.assoc.pool_label, self.tx_bytes, rx);
            if self.assoc.is_metered_residential {
                if let Some(ref host) = self.last_target_host {
                    service.record_resi_host_transfer(host, self.tx_bytes, rx);
                }
            }
        }
        if self.budget_aborted.load(Ordering::Acquire) {
            let saved_bytes = if self.budget_abort_was_quota.load(Ordering::Acquire) {
                0
            } else {
                RESI_UDP_MAX_RX_BYTES.saturating_sub(rx)
            };
            service.record_aborted_heavy_stream(saved_bytes);
            log_udp_budget_aborted(
                service,
                &self.assoc.pool_label,
                rx,
                self.tx_bytes,
                saved_bytes,
                client_ip,
            );
        }
    }
}

pub(super) fn log_udp_budget_aborted(
    service: &ProxyGuardService,
    pool_label: &str,
    rx_bytes: u64,
    tx_bytes: u64,
    saved_bytes: u64,
    client_ip: Option<&str>,
) {
    service.log_request(RequestLogEntry {
        id: format!("abort_udp_{}", current_epoch_millis()),
        timestamp: current_utc_time_str(),
        method: "UDP".to_string(),
        url: "socks5://udp-associate".to_string(),
        host: "udp-associate".to_string(),
        action: "Aborted Heavy UDP Stream".to_string(),
        category: "StreamBudgetGuard".to_string(),
        reason: format!(
            "RESI_UDP_BUDGET_EXCEEDED after {rx_bytes} rx / {tx_bytes} tx bytes on RESI pool '{pool_label}'"
        ),
        bytes_saved: saved_bytes,
        client_ip: client_ip.map(str::to_string),
        upstream_proxy: None,
    });
}

pub(super) fn log_udp_quic_blocked(
    service: &ProxyGuardService,
    client_ip: Option<&str>,
    host_port: &str,
    pool_label: &str,
) {
    service.log_request(RequestLogEntry {
        id: format!("block_quic_{}", current_epoch_millis()),
        timestamp: current_utc_time_str(),
        method: "UDP".to_string(),
        url: format!("quic://{host_port}/"),
        host: host_port.to_string(),
        action: "Blocked QUIC (TCP Fallback)".to_string(),
        category: "QuicGuard".to_string(),
        reason: format!(
            "Dropped UDP/443 QUIC handshake on RESI pool '{pool_label}' to enforce HTTPS TCP SNI/BypassDirect"
        ),
        bytes_saved: 0,
        client_ip: client_ip.map(str::to_string),
        upstream_proxy: None,
    });
}

pub(super) fn log_udp_upstream_error(
    service: &ProxyGuardService,
    client_ip: Option<&str>,
    reason: &str,
) {
    service.log_request(RequestLogEntry {
        id: format!("err_udp_{}", current_epoch_millis()),
        timestamp: current_utc_time_str(),
        method: "UDP".to_string(),
        url: "socks5://udp-associate".to_string(),
        host: "udp-associate".to_string(),
        action: "Upstream Failed (502)".to_string(),
        category: "ProxyError".to_string(),
        reason: reason.to_string(),
        bytes_saved: 0,
        client_ip: client_ip.map(str::to_string),
        upstream_proxy: None,
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_upstream_udp_reader(
    up: &mut UpstreamUdpAssociation<'_>,
    client_udp: &UdpSocket,
    relay_state: &UdpRelayState,
    pool_rx: &Arc<AtomicU64>,
    local_stop: &Arc<AtomicBool>,
    resi_budget: Option<UdpResiBudget>,
    budget_aborted: &Arc<AtomicBool>,
    budget_abort_was_quota: &Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    if let Err(e) = up.control_tcp.set_nonblocking(true) {
        eprintln!("[proxy-guard] Warning: Failed to set upstream control TCP nonblocking: {e}");
    }
    if let Err(e) = up.udp_socket.set_read_timeout(Some(UDP_POLL_INTERVAL)) {
        eprintln!("[proxy-guard] Warning: Failed to set upstream UDP read timeout: {e}");
    }
    let up_reader = up.udp_socket.try_clone().ok()?;
    let cl_writer = client_udp.try_clone().ok()?;
    let up_relay_addr = up.relay_addr;
    let state = relay_state.clone();
    let rx_counter = Arc::clone(pool_rx);
    let relay_stop = Arc::clone(local_stop);
    let aborted_flag = Arc::clone(budget_aborted);
    let quota_flag = Arc::clone(budget_abort_was_quota);

    Some(thread::spawn(move || {
        let mut buf = vec![0u8; UDP_MAX_DATAGRAM_BYTES];
        let expected_ip = normalize_ip(up_relay_addr.ip());
        while !state.stop_flag.load(Ordering::Acquire) && !relay_stop.load(Ordering::Acquire) {
            match up_reader.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if normalize_ip(src.ip()) != expected_ip || src.port() != up_relay_addr.port() {
                        continue;
                    }
                    let target_client = state.client_peer.lock().ok().and_then(|g| *g);
                    let Some(dst_client) = target_client else {
                        continue;
                    };
                    let next_rx = rx_counter.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
                    if let Some(ref budget) = resi_budget {
                        let cap_hit = next_rx > budget.max_rx_bytes;
                        let quota_hit = !cap_hit
                            && deduct_quota_buckets(
                                budget.session_quota.as_ref(),
                                budget.ip_quota.as_ref(),
                                n as u64,
                            )
                            .is_err();
                        if cap_hit || quota_hit {
                            if quota_hit {
                                quota_flag.store(true, Ordering::Release);
                            }
                            aborted_flag.store(true, Ordering::Release);
                            relay_stop.store(true, Ordering::Release);
                            break;
                        }
                    }
                    if cl_writer.send_to(&buf[..n], dst_client).is_ok() {
                        state
                            .last_activity_ms
                            .store(current_epoch_millis(), Ordering::Relaxed);
                    }
                }
                Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
    }))
}
