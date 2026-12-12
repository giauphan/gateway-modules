//! Inbound & Outbound SOCKS5 UDP ASSOCIATE (RFC 1928 Section 6 & 7) Relay Adapter.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.
//! Enforces rule evaluation, SSRF protection, upstream SOCKS5 failover,
//! per-pool RoutePool routing, client source validation, and separated transfer accounting.

use super::socks5::{
    send_socks5_reply, send_socks5_reply_addr, REP_CONNECTION_REFUSED, REP_SUCCEEDED,
};
use super::socks5_udp_codec::{
    bind_client_udp_socket, build_socks5_udp_packet, current_epoch_millis,
    is_expected_client_udp_source, normalize_ip, parse_socks5_udp_packet, UdpClientEndpointHint,
    UdpRelayState, UDP_MAX_DATAGRAM_BYTES, UDP_POLL_INTERVAL,
};
use super::socks5_udp_upstream::{
    select_and_dial_upstream_udp, spawn_upstream_udp_reader, UpstreamUdpAssociation,
    RESI_UDP_MAX_RX_BYTES,
};
use super::utils::{is_private_or_restricted, resolve_cached_addrs};
use crate::domain::{
    is_resi_allowed_for_provider, resolve_effective_target_provider, DefaultRoute,
    ProxySelectionQuery, RequestLogEntry, RuleAction,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort, RuleManagementPort};
use crate::service::{current_utc_time_str, ProxyGuardService};
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const FAILED_DIAL_RETRY_BACKOFF_MS: u64 = 2_000;
/// Caps upstream relays (TCP control, UDP socket, reader thread and pool slot) per
/// association once relays are partitioned by provider.
const MAX_RELAYS_PER_ASSOCIATION: usize = 8;

fn is_tcp_control_closed(stream: &mut TcpStream) -> bool {
    let mut probe = [0u8; 1];
    match stream.read(&mut probe) {
        Ok(0) => true,
        Ok(_) => false,
        Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => false,
        Err(_) => true,
    }
}

/// Provider-policy bucket for an upstream relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RelayScope {
    /// Dialed for a provider permitted under the RESI allowlist (or with no allowlist).
    /// Safe to reuse for any other permitted provider.
    Default,
    /// Dialed for a disallowed provider, so upstream selection excluded RESI proxies.
    /// Never reused by RESI-eligible datagrams.
    Unrestricted,
}

/// Upstream relay identity: pool plus the policy bucket it was dialed for.
///
/// The scope keeps the RESI allowlist enforced per datagram target: a relay carrying a
/// residential (RESI) upstream must never serve a datagram whose provider is disallowed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RelayKey {
    Unscoped(RelayScope),
    NamedPool(String, RelayScope),
}

impl RelayKey {
    fn new(pool: Option<&str>, scope: RelayScope) -> Self {
        match pool.map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => Self::NamedPool(p.to_string(), scope),
            None => Self::Unscoped(scope),
        }
    }

    fn label(&self) -> &str {
        match self {
            Self::Unscoped(_) => "default",
            Self::NamedPool(name, _) => name.as_str(),
        }
    }

    fn is_default_scope(&self) -> bool {
        matches!(
            self,
            Self::Unscoped(RelayScope::Default) | Self::NamedPool(_, RelayScope::Default)
        )
    }

    /// True when both keys select the same pool, ignoring their policy scope.
    fn same_pool(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Unscoped(_), Self::Unscoped(_)) => true,
            (Self::NamedPool(a, _), Self::NamedPool(b, _)) => a == b,
            _ => false,
        }
    }
}

struct ActivePoolRelay<'a> {
    assoc: UpstreamUdpAssociation<'a>,
    tx_bytes: u64,
    rx_bytes: Arc<AtomicU64>,
    relay_stop: Arc<AtomicBool>,
    budget_aborted: Arc<AtomicBool>,
    reader_thread: Option<JoinHandle<()>>,
}

struct UpstreamPoolRouter<'a> {
    default_key: RelayKey,
    default_query: ProxySelectionQuery,
    relays: HashMap<RelayKey, ActivePoolRelay<'a>>,
    failed_dial_at_ms: HashMap<RelayKey, u64>,
    logged_missing_error: bool,
}

impl<'a> UpstreamPoolRouter<'a> {
    fn new(default_query: ProxySelectionQuery) -> Self {
        let default_key = RelayKey::new(default_query.pool.as_deref(), RelayScope::Default);
        Self {
            default_key,
            default_query,
            relays: HashMap::with_capacity(2),
            failed_dial_at_ms: HashMap::with_capacity(2),
            logged_missing_error: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_dial(
        &mut self,
        pool_key: Option<&str>,
        target_host_port: &str,
        service: &'a ProxyGuardService,
        fallback_upstream: Option<&str>,
        client_udp: &UdpSocket,
        relay_state: &UdpRelayState,
        client_ip: Option<&str>,
    ) -> Option<&mut ActivePoolRelay<'a>> {
        // Pick the relay policy bucket from the provider used for the RESI allowlist check.
        // Relays of permitted providers stay shared; only traffic that may not reuse a RESI
        // upstream gets a separate bucket. Without an allowlist everything shares one relay.
        let allowed_providers = service.get_resi_allowed_providers();
        let provider = resolve_effective_target_provider(
            self.default_query.provider.as_deref(),
            target_host_port,
            &allowed_providers,
        );
        let scope = if !allowed_providers.is_empty()
            && !is_resi_allowed_for_provider(provider.as_deref(), &allowed_providers)
        {
            RelayScope::Unrestricted
        } else {
            RelayScope::Default
        };
        let pool = pool_key
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .or(self.default_query.pool.as_deref());
        let key = RelayKey::new(pool, scope);

        if !self.relays.contains_key(&key) {
            let now_ms = current_epoch_millis();
            if let Some(&failed_at) = self.failed_dial_at_ms.get(&key) {
                if now_ms.saturating_sub(failed_at) < FAILED_DIAL_RETRY_BACKOFF_MS {
                    return None;
                }
            }
            if self.failed_dial_at_ms.len() >= MAX_RELAYS_PER_ASSOCIATION {
                self.failed_dial_at_ms.retain(|_, failed_at| {
                    now_ms.saturating_sub(*failed_at) < FAILED_DIAL_RETRY_BACKOFF_MS
                });
            }
            if self.relays.len() >= MAX_RELAYS_PER_ASSOCIATION
                || self.failed_dial_at_ms.len() >= MAX_RELAYS_PER_ASSOCIATION
            {
                return None;
            }
            let mut pool_query = self.default_query.clone();
            if let Some(explicit_pool) = pool_key.map(str::trim).filter(|p| !p.is_empty()) {
                pool_query.pool = Some(explicit_pool.to_string());
            }
            pool_query.provider = provider;
            if let Some(mut assoc) =
                select_and_dial_upstream_udp(service, &pool_query, fallback_upstream)
            {
                if scope == RelayScope::Unrestricted && assoc.is_residential {
                    // The allowlist changed between bucket selection and dial: never cache a
                    // RESI relay that disallowed-provider datagrams could reuse. Dropping the
                    // association also releases its proxy slot.
                    self.failed_dial_at_ms.insert(key, now_ms);
                    return None;
                }
                let rx_bytes = Arc::new(AtomicU64::new(0));
                let relay_stop = Arc::new(AtomicBool::new(false));
                let budget_aborted = Arc::new(AtomicBool::new(false));
                let allow_heavy = self.default_query.tag.as_deref().is_some_and(|t| {
                    matches!(
                        t.trim().to_ascii_lowercase().as_str(),
                        "allow_heavy" | "allowheavy" | "allow-heavy" | "unmetered"
                    )
                });
                let max_rx_bytes =
                    (assoc.is_residential && !allow_heavy).then_some(RESI_UDP_MAX_RX_BYTES);
                let reader_thread = spawn_upstream_udp_reader(
                    &mut assoc,
                    client_udp,
                    relay_state,
                    &rx_bytes,
                    &relay_stop,
                    max_rx_bytes,
                    &budget_aborted,
                );
                self.failed_dial_at_ms.remove(&key);
                self.relays.insert(
                    key.clone(),
                    ActivePoolRelay {
                        assoc,
                        tx_bytes: 0,
                        rx_bytes,
                        relay_stop,
                        budget_aborted,
                        reader_thread,
                    },
                );
            } else {
                self.failed_dial_at_ms.insert(key, now_ms);
                if !self.logged_missing_error {
                    self.logged_missing_error = true;
                    let label = pool_key.unwrap_or(self.default_key.label());
                    log_udp_upstream_error(
                        service,
                        client_ip,
                        &format!(
                            "No healthy SOCKS5 upstream proxy available for UDP ASSOCIATE (pool={label})"
                        ),
                    );
                }
                return None;
            }
        }
        self.relays.get_mut(&key)
    }

    fn any_control_closed(&mut self, service: &ProxyGuardService) -> bool {
        let mut closed_keys = Vec::new();
        for (k, relay) in &mut self.relays {
            if is_tcp_control_closed(&mut relay.assoc.control_tcp) {
                closed_keys.push(k.clone());
            }
        }
        // Only a closed default-scope relay ends the association; an Unrestricted relay is
        // re-dialed on the next datagram without dropping the healthy residential relay.
        let default_closed = closed_keys
            .iter()
            .any(|k| k.same_pool(&self.default_key) && k.is_default_scope());
        for k in closed_keys {
            if let Some(mut relay) = self.relays.remove(&k) {
                relay.relay_stop.store(true, Ordering::Release);
                if let Some(handle) = relay.reader_thread.take() {
                    if let Err(e) = handle.join() {
                        eprintln!(
                            "[proxy-guard] Warning: Upstream UDP relay thread panicked: {e:?}"
                        );
                    }
                }
                let rx = relay.rx_bytes.load(Ordering::Acquire);
                if relay.tx_bytes > 0 || rx > 0 {
                    service.record_upstream_transfer(&relay.assoc.pool_label, relay.tx_bytes, rx);
                }
                if relay.budget_aborted.load(Ordering::Acquire) {
                    service.record_aborted_heavy_stream(10_485_760);
                    log_udp_budget_aborted(service, &relay.assoc.pool_label, rx);
                }
            }
        }
        default_closed
    }

    fn finish_and_record(self, service: &ProxyGuardService) {
        for (_, relay) in self.relays {
            relay.relay_stop.store(true, Ordering::Release);
            if let Some(handle) = relay.reader_thread {
                if let Err(e) = handle.join() {
                    eprintln!("[proxy-guard] Warning: Upstream UDP relay thread panicked: {e:?}");
                }
            }
            let rx = relay.rx_bytes.load(Ordering::Acquire);
            if relay.tx_bytes > 0 || rx > 0 {
                service.record_upstream_transfer(&relay.assoc.pool_label, relay.tx_bytes, rx);
            }
            if relay.budget_aborted.load(Ordering::Acquire) {
                service.record_aborted_heavy_stream(10_485_760);
                log_udp_budget_aborted(service, &relay.assoc.pool_label, rx);
            }
        }
    }
}

struct DirectUdpRelay {
    v4_socket: Option<UdpSocket>,
    v6_socket: Option<UdpSocket>,
    allowed_peers: Arc<RwLock<HashSet<SocketAddr>>>,
    threads: Vec<JoinHandle<()>>,
    tx_bytes: u64,
    rx_bytes: Arc<AtomicU64>,
}

impl DirectUdpRelay {
    fn new() -> Self {
        Self {
            v4_socket: None,
            v6_socket: None,
            allowed_peers: Arc::new(RwLock::new(HashSet::with_capacity(8))),
            threads: Vec::new(),
            tx_bytes: 0,
            rx_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    fn spawn_reader(
        socket: &UdpSocket,
        client_udp: &UdpSocket,
        allowed_peers: Arc<RwLock<HashSet<SocketAddr>>>,
        relay_state: &UdpRelayState,
        direct_rx: &Arc<AtomicU64>,
    ) -> Option<JoinHandle<()>> {
        let reader = socket.try_clone().ok()?;
        let writer = client_udp.try_clone().ok()?;
        let state = relay_state.clone();
        let rx_counter = Arc::clone(direct_rx);
        if let Err(e) = reader.set_read_timeout(Some(UDP_POLL_INTERVAL)) {
            eprintln!("[proxy-guard] Warning: Failed to set direct UDP read timeout: {e}");
        }
        Some(thread::spawn(move || {
            let mut buf = vec![0u8; UDP_MAX_DATAGRAM_BYTES];
            while !state.stop_flag.load(Ordering::Acquire) {
                match reader.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        if is_private_or_restricted(&src.ip()) {
                            continue;
                        }
                        let is_allowed = allowed_peers
                            .read()
                            .map(|guard| guard.contains(&src))
                            .unwrap_or(false);
                        if !is_allowed {
                            continue;
                        }
                        let target_client = state.client_peer.lock().ok().and_then(|g| *g);
                        let Some(dst_client) = target_client else {
                            continue;
                        };
                        let framed = build_socks5_udp_packet(src, &buf[..n]);
                        if writer.send_to(&framed, dst_client).is_ok() {
                            rx_counter.fetch_add(n as u64, Ordering::Relaxed);
                            state
                                .last_activity_ms
                                .store(current_epoch_millis(), Ordering::Relaxed);
                        }
                    }
                    Err(ref e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Err(_) => break,
                }
            }
        }))
    }

    fn send_ssrf_checked(
        &mut self,
        host_port: &str,
        payload: &[u8],
        client_udp: &UdpSocket,
        relay_state: &UdpRelayState,
    ) {
        let Some(addrs) = resolve_cached_addrs(host_port) else {
            return;
        };
        let Some(target_addr) = addrs
            .into_iter()
            .find(|addr| !is_private_or_restricted(&addr.ip()))
        else {
            return;
        };

        if let Ok(mut guard) = self.allowed_peers.write() {
            guard.insert(target_addr);
        }

        let sock = if target_addr.is_ipv6() {
            if self.v6_socket.is_none() {
                let Ok(bound) = UdpSocket::bind(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::UNSPECIFIED,
                    0,
                    0,
                    0,
                ))) else {
                    return;
                };
                if let Some(handle) = Self::spawn_reader(
                    &bound,
                    client_udp,
                    Arc::clone(&self.allowed_peers),
                    relay_state,
                    &self.rx_bytes,
                ) {
                    self.threads.push(handle);
                }
                self.v6_socket = Some(bound);
            }
            self.v6_socket.as_ref()
        } else {
            if self.v4_socket.is_none() {
                let Ok(bound) =
                    UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
                else {
                    return;
                };
                if let Some(handle) = Self::spawn_reader(
                    &bound,
                    client_udp,
                    Arc::clone(&self.allowed_peers),
                    relay_state,
                    &self.rx_bytes,
                ) {
                    self.threads.push(handle);
                }
                self.v4_socket = Some(bound);
            }
            self.v4_socket.as_ref()
        };

        if let Some(s) = sock {
            if let Ok(sent) = s.send_to(payload, target_addr) {
                self.tx_bytes = self.tx_bytes.saturating_add(sent as u64);
            }
        }
    }

    fn finish_and_record(self, service: &ProxyGuardService) {
        for handle in self.threads {
            if let Err(e) = handle.join() {
                eprintln!("[proxy-guard] Warning: Direct UDP relay thread panicked: {e:?}");
            }
        }
        let rx = self.rx_bytes.load(Ordering::Acquire);
        if self.tx_bytes > 0 || rx > 0 {
            service.record_upstream_transfer("direct", self.tx_bytes, rx);
        }
    }
}

fn log_udp_budget_aborted(service: &ProxyGuardService, pool_label: &str, rx_bytes: u64) {
    service.log_request(RequestLogEntry {
        id: format!("abort_udp_{}", current_epoch_millis()),
        timestamp: current_utc_time_str(),
        method: "UDP".to_string(),
        url: "socks5://udp-associate".to_string(),
        host: "udp-associate".to_string(),
        action: "Aborted Heavy UDP Stream".to_string(),
        category: "StreamBudgetGuard".to_string(),
        reason: format!(
            "RESI_UDP_HARD_CAP_EXCEEDED after {rx_bytes} rx bytes on RESI pool '{pool_label}'"
        ),
        bytes_saved: 10_485_760,
        client_ip: None,
        upstream_proxy: None,
    });
}

fn log_udp_upstream_error(service: &ProxyGuardService, client_ip: Option<&str>, reason: &str) {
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

/// Handles an inbound SOCKS5 `CMD_UDP_ASSOCIATE` (`0x03`) association until the TCP control socket closes or times out.
pub(super) fn handle_socks5_udp_associate(
    client_tcp: &mut TcpStream,
    hint: UdpClientEndpointHint,
    service: &ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<&str>,
) {
    let client_peer_ip = client_tcp.peer_addr().ok().map(|a| a.ip());
    let client_ip_str = client_peer_ip.map(|ip| ip.to_string());

    let has_proxies = service.has_proxies();
    let default_route = service.get_default_route();
    let direct_allowed_by_default =
        (!has_proxies && fallback_upstream.is_none()) || default_route == DefaultRoute::Direct;

    let mut effective_query = query.clone();
    if effective_query.pool.is_none() {
        if let DefaultRoute::Pool(ref pool_name) = default_route {
            effective_query.pool = Some(pool_name.clone());
        }
    }

    let Some(client_udp) = bind_client_udp_socket(client_tcp) else {
        let _ok = send_socks5_reply(client_tcp, REP_CONNECTION_REFUSED);
        return;
    };
    let Ok(bound_addr) = client_udp.local_addr() else {
        let _ok = send_socks5_reply(client_tcp, REP_CONNECTION_REFUSED);
        return;
    };
    if let Err(e) = client_udp.set_read_timeout(Some(UDP_POLL_INTERVAL)) {
        eprintln!("[proxy-guard] Warning: Failed to set SOCKS5 UDP read timeout: {e}");
    }
    if let Err(e) = client_tcp.set_nonblocking(true) {
        eprintln!("[proxy-guard] Warning: Failed to set SOCKS5 TCP control nonblocking: {e}");
    }

    if !send_socks5_reply_addr(client_tcp, REP_SUCCEEDED, bound_addr) {
        return;
    }

    let initial_client_udp_peer = match (client_peer_ip, hint.expected_port) {
        (Some(ip), port) if port != 0 => Some(SocketAddr::new(
            hint.expected_ip.unwrap_or_else(|| normalize_ip(ip)),
            port,
        )),
        _ => None,
    };
    let relay_state = UdpRelayState {
        client_peer: Arc::new(Mutex::new(initial_client_udp_peer)),
        stop_flag: Arc::new(AtomicBool::new(false)),
        last_activity_ms: Arc::new(AtomicU64::new(current_epoch_millis())),
    };

    let mut upstream_router = UpstreamPoolRouter::new(effective_query);
    let mut direct_relay = DirectUdpRelay::new();
    let mut buf = vec![0u8; UDP_MAX_DATAGRAM_BYTES];

    loop {
        let _ = upstream_router.any_control_closed(service);
        if relay_state.stop_flag.load(Ordering::Acquire) || is_tcp_control_closed(client_tcp) {
            break;
        }
        let idle_ms = current_epoch_millis()
            .saturating_sub(relay_state.last_activity_ms.load(Ordering::Relaxed));
        if Duration::from_millis(idle_ms) >= UDP_IDLE_TIMEOUT {
            break;
        }

        match client_udp.recv_from(&mut buf) {
            Ok((n, src_addr)) => {
                if !is_expected_client_udp_source(src_addr, client_peer_ip, &hint) {
                    continue;
                }
                if let Ok(mut peer_guard) = relay_state.client_peer.lock() {
                    *peer_guard = Some(src_addr);
                }
                relay_state
                    .last_activity_ms
                    .store(current_epoch_millis(), Ordering::Relaxed);

                let Some(parsed) = parse_socks5_udp_packet(&buf[..n]) else {
                    continue;
                };
                let host_port = if parsed.is_ipv6 {
                    format!("[{}]:{}", parsed.target_host, parsed.target_port)
                } else {
                    format!("{}:{}", parsed.target_host, parsed.target_port)
                };
                let fake_url = format!("https://{host_port}/");
                let decision = service.evaluate_url_for_live_proxy(
                    &fake_url,
                    "UDP",
                    None,
                    client_ip_str.as_deref(),
                );
                if decision.is_blocked() {
                    continue;
                }

                match decision.action {
                    RuleAction::BypassDirect => {
                        direct_relay.send_ssrf_checked(
                            &host_port,
                            parsed.payload,
                            &client_udp,
                            &relay_state,
                        );
                    }
                    RuleAction::RoutePool(ref pool_name) => {
                        if let Some(relay) = upstream_router.get_or_dial(
                            Some(pool_name),
                            &host_port,
                            service,
                            fallback_upstream,
                            &client_udp,
                            &relay_state,
                            client_ip_str.as_deref(),
                        ) {
                            if !relay.relay_stop.load(Ordering::Acquire)
                                && relay
                                    .assoc
                                    .udp_socket
                                    .send_to(&buf[..n], relay.assoc.relay_addr)
                                    .is_ok()
                            {
                                relay.tx_bytes = relay.tx_bytes.saturating_add(n as u64);
                            }
                        }
                    }
                    _ if has_proxies || fallback_upstream.is_some() => {
                        if !direct_allowed_by_default {
                            if let Some(relay) = upstream_router.get_or_dial(
                                None,
                                &host_port,
                                service,
                                fallback_upstream,
                                &client_udp,
                                &relay_state,
                                client_ip_str.as_deref(),
                            ) {
                                if relay
                                    .assoc
                                    .udp_socket
                                    .send_to(&buf[..n], relay.assoc.relay_addr)
                                    .is_ok()
                                {
                                    relay.tx_bytes = relay.tx_bytes.saturating_add(n as u64);
                                }
                            }
                        } else {
                            direct_relay.send_ssrf_checked(
                                &host_port,
                                parsed.payload,
                                &client_udp,
                                &relay_state,
                            );
                        }
                    }
                    _ if direct_allowed_by_default => {
                        direct_relay.send_ssrf_checked(
                            &host_port,
                            parsed.payload,
                            &client_udp,
                            &relay_state,
                        );
                    }
                    _ => {}
                }
            }
            Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }

    relay_state.stop_flag.store(true, Ordering::Release);
    upstream_router.finish_and_record(service);
    direct_relay.finish_and_record(service);
}

#[cfg(test)]
mod tests {
    use super::{RelayKey, RelayScope};

    #[test]
    fn relay_key_separates_policy_scopes_within_one_pool() {
        let allowed = RelayKey::new(Some("residential"), RelayScope::Default);
        let disallowed = RelayKey::new(Some("residential"), RelayScope::Unrestricted);

        assert_ne!(allowed, disallowed);
        assert!(allowed.same_pool(&disallowed));
        assert!(allowed.is_default_scope());
        assert!(!disallowed.is_default_scope());
        assert_eq!(allowed.label(), "residential");
    }

    #[test]
    fn relay_key_keeps_pool_scopes_separate() {
        let unscoped = RelayKey::new(None, RelayScope::Default);
        let blank_pool = RelayKey::new(Some("  "), RelayScope::Default);
        let named = RelayKey::new(Some("residential"), RelayScope::Default);

        assert_eq!(unscoped, blank_pool);
        assert_ne!(unscoped, named);
        assert!(!unscoped.same_pool(&named));
        assert_eq!(unscoped.label(), "default");
    }
}
