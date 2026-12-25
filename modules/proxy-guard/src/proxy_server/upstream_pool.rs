//! Pre-Warmed Upstream TCP, Native TLS (`rustls`), and Pre-Greeted `SOCKS5` Proxy Socket Pool (`v1.67.0` / `v1.74.0`).
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::upstream_pool`).
//! Eliminates `150–450 ms` handshake overhead across unmetered upstream proxy protocols
//! (`static_ip`, `surfshark`, `totallyacdn`, `datacenter`) while strictly skipping speculative
//! background pre-warming on paid per-GB residential gateways (`UpstreamProxy::is_paid_metered_resi()`).

use super::kernel_io::is_idle_tcp_alive;
use super::upstream_stream::UpstreamStream;
use super::utils::{
    is_private_or_restricted, prewarm_socks5_greeting, resolve_cached_addrs, try_connect_socket,
};
use crate::domain::{evict_oldest_by_key, ProxyProtocol, UpstreamProxy};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const PREWARM_IDLE_TTL: Duration = Duration::from_secs(15);
const MAX_POOLED_PEERS: usize = 256;
const MAX_IDLE_SOCKETS_PER_PEER: usize = 4;
const MAX_INFLIGHT_PREWARMS: usize = 24;
const PREWARM_WORKER_STACK_BYTES: usize = 384 * 1024;

static PREWARM_CHECKOUT_HITS: AtomicU64 = AtomicU64::new(0);

/// Returns cumulative `0-RTT` pre-warmed upstream socket checkouts (for diagnostics & tests).
#[must_use]
pub fn prewarmed_upstream_hits() -> u64 {
    PREWARM_CHECKOUT_HITS.load(Ordering::Relaxed)
}

/// Returns `true` when background idle socket pre-warming is permitted for `proxy`'s billing tier.
/// Paid per-GB metered residential gateways (`is_paid_metered_resi()`) never pre-open idle sockets.
#[must_use]
pub fn should_background_prewarm_proxy(proxy: &UpstreamProxy) -> bool {
    !proxy.is_paid_metered_resi()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UpstreamPeerKey {
    protocol: ProxyProtocol,
    host_lower: String,
    port: u16,
    tls_sni_lower: Option<String>,
    socks5_requires_auth: bool,
}

impl UpstreamPeerKey {
    fn from_proxy(proxy: &UpstreamProxy) -> Option<Self> {
        let trimmed = proxy.host.trim();
        if trimmed.is_empty() || proxy.port == 0 {
            return None;
        }
        let socks5_requires_auth = proxy.protocol == ProxyProtocol::Socks5 && proxy.auth.is_some();
        let tls_sni_lower = (proxy.protocol == ProxyProtocol::Https && proxy.has_custom_tls_sni())
            .then(|| proxy.tls_server_name().to_ascii_lowercase());
        Some(Self {
            protocol: proxy.protocol,
            host_lower: trimmed.to_ascii_lowercase(),
            port: proxy.port,
            tls_sni_lower,
            socks5_requires_auth,
        })
    }

    fn host_port_addr(&self) -> String {
        if self.host_lower.contains(':') && !self.host_lower.starts_with('[') {
            format!("[{}]:{}", self.host_lower, self.port)
        } else {
            format!("{}:{}", self.host_lower, self.port)
        }
    }
}

struct PooledSocket {
    stream: UpstreamStream,
    created_at: Instant,
}

struct PeerBucket {
    idle: VecDeque<PooledSocket>,
    last_touched: Instant,
}

struct UpstreamPoolState {
    peers: HashMap<UpstreamPeerKey, PeerBucket>,
    inflight: HashSet<UpstreamPeerKey>,
}

fn pool_state() -> &'static Mutex<UpstreamPoolState> {
    static STATE: OnceLock<Mutex<UpstreamPoolState>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(UpstreamPoolState {
            peers: HashMap::new(),
            inflight: HashSet::new(),
        })
    })
}

/// Verifies a pooled `UpstreamStream` is still alive and drains any post-handshake TLS 1.3
/// `NewSessionTicket` frames on `Https` streams before checkout.
fn verify_pooled_stream_alive(mut stream: UpstreamStream) -> Option<UpstreamStream> {
    match stream {
        UpstreamStream::Plain(ref tcp) => {
            if !is_idle_tcp_alive(tcp, false) {
                return None;
            }
            Some(stream)
        }
        UpstreamStream::Tls(ref mut tls) => {
            if !is_idle_tcp_alive(&tls.sock, true) {
                return None;
            }
            if tls.sock.set_nonblocking(true).is_ok() {
                loop {
                    match tls.conn.read_tls(&mut tls.sock) {
                        Ok(0) => {
                            let _ = tls.sock.set_nonblocking(false);
                            return None;
                        }
                        Ok(_) => {
                            if tls.conn.process_new_packets().is_err() {
                                let _ = tls.sock.set_nonblocking(false);
                                return None;
                            }
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            let _ = tls.sock.set_nonblocking(false);
                            return None;
                        }
                    }
                }
                let _ = tls.sock.set_nonblocking(false);
                let mut unexpected = [0u8; 1];
                if matches!(tls.conn.reader().read(&mut unexpected), Ok(n) if n > 0) {
                    return None;
                }
            }
            Some(stream)
        }
    }
}

fn dial_raw_peer(
    key: &UpstreamPeerKey,
    dial_host: &str,
    sni_host: &str,
) -> Result<UpstreamStream, String> {
    let addr = key.host_port_addr();
    let tcp =
        try_connect_socket(&addr).ok_or_else(|| "Upstream proxy TCP dial failed".to_string())?;
    let _ = tcp.set_nodelay(true);
    match key.protocol {
        ProxyProtocol::Http => Ok(UpstreamStream::Plain(tcp)),
        ProxyProtocol::Https => UpstreamStream::connect_tls_with_sni(tcp, dial_host, sni_host),
        ProxyProtocol::Socks5 => {
            prewarm_socks5_greeting(tcp, key.socks5_requires_auth).map(UpstreamStream::Plain)
        }
    }
}

fn store_prewarmed_socket(key: UpstreamPeerKey, stream: UpstreamStream) {
    let now = Instant::now();
    let Ok(mut st) = pool_state().lock() else {
        return;
    };
    st.inflight.remove(&key);
    if st.peers.len() >= MAX_POOLED_PEERS && !st.peers.contains_key(&key) {
        st.peers.retain(|_, b| {
            b.idle
                .retain(|item| now.duration_since(item.created_at) < PREWARM_IDLE_TTL);
            !b.idle.is_empty()
        });
        if st.peers.len() >= MAX_POOLED_PEERS {
            evict_oldest_by_key(&mut st.peers, MAX_POOLED_PEERS, |_, b| b.last_touched);
        }
    }
    let bucket = st.peers.entry(key).or_insert_with(|| PeerBucket {
        idle: VecDeque::with_capacity(MAX_IDLE_SOCKETS_PER_PEER),
        last_touched: now,
    });
    bucket
        .idle
        .retain(|item| now.duration_since(item.created_at) < PREWARM_IDLE_TTL);
    if bucket.idle.len() < MAX_IDLE_SOCKETS_PER_PEER {
        bucket.idle.push_back(PooledSocket {
            stream,
            created_at: now,
        });
        bucket.last_touched = now;
    }
}

fn is_public_prewarm_eligible(key: &UpstreamPeerKey) -> bool {
    let Some(addrs) = resolve_cached_addrs(&key.host_port_addr()) else {
        return false;
    };
    !addrs.is_empty() && addrs.iter().all(|sa| !is_private_or_restricted(&sa.ip()))
}

/// Spawns an asynchronous background pre-connect (`TCP` / `rustls` / `SOCKS5 greeting`)
/// for unmetered public upstream proxies whenever the peer's warm spare queue is empty.
/// Skips paid per-GB metered residential gateways (`is_paid_metered_resi()`) and loopback/private
/// addresses automatically so single-accept unit-test mock servers never receive background dials.
pub(super) fn schedule_background_prewarm(proxy: &UpstreamProxy) {
    if !should_background_prewarm_proxy(proxy) {
        return;
    }
    let Some(key) = UpstreamPeerKey::from_proxy(proxy) else {
        return;
    };
    if !is_public_prewarm_eligible(&key) {
        return;
    }
    let now = Instant::now();
    {
        let Ok(mut st) = pool_state().lock() else {
            return;
        };
        if st.inflight.len() >= MAX_INFLIGHT_PREWARMS || st.inflight.contains(&key) {
            return;
        }
        if let Some(bucket) = st.peers.get_mut(&key) {
            bucket
                .idle
                .retain(|item| now.duration_since(item.created_at) < PREWARM_IDLE_TTL);
            if !bucket.idle.is_empty() {
                return;
            }
        }
        st.inflight.insert(key.clone());
    }

    let dial_host = proxy.host.clone();
    let sni_host = proxy.tls_server_name().to_string();
    let err_key = key.clone();
    let spawn_res = thread::Builder::new()
        .name("pg-prewarm".to_string())
        .stack_size(PREWARM_WORKER_STACK_BYTES)
        .spawn(move || match dial_raw_peer(&key, &dial_host, &sni_host) {
            Ok(stream) => store_prewarmed_socket(key, stream),
            Err(_) => {
                if let Ok(mut st) = pool_state().lock() {
                    st.inflight.remove(&key);
                }
            }
        });
    if spawn_res.is_err() {
        if let Ok(mut st) = pool_state().lock() {
            st.inflight.remove(&err_key);
        }
    }
}

/// Pops a verified live pre-warmed `UpstreamStream` (`0-RTT` checkout) if available for `proxy`.
pub(super) fn try_checkout_prewarmed(proxy: &UpstreamProxy) -> Option<UpstreamStream> {
    let key = UpstreamPeerKey::from_proxy(proxy)?;
    let now = Instant::now();
    loop {
        let candidate = {
            let mut st = pool_state().lock().ok()?;
            let bucket = st.peers.get_mut(&key)?;
            bucket.last_touched = now;
            let mut picked = None;
            while let Some(item) = bucket.idle.pop_front() {
                if now.duration_since(item.created_at) < PREWARM_IDLE_TTL {
                    picked = Some(item.stream);
                    break;
                }
            }
            if bucket.idle.is_empty() {
                st.peers.remove(&key);
            }
            picked
        }?;
        if let Some(alive) = verify_pooled_stream_alive(candidate) {
            PREWARM_CHECKOUT_HITS.fetch_add(1, Ordering::Relaxed);
            schedule_background_prewarm(proxy);
            return Some(alive);
        }
    }
}

/// Synchronously pre-warms 1 socket into the pool for `proxy` (including localhost test servers).
pub fn prewarm_proxy_socket_now(proxy: &UpstreamProxy) -> Result<(), String> {
    let key = UpstreamPeerKey::from_proxy(proxy)
        .ok_or_else(|| "Invalid proxy address for upstream pre-warming".to_string())?;
    let stream = dial_raw_peer(&key, &proxy.host, proxy.tls_server_name())?;
    store_prewarmed_socket(key, stream);
    Ok(())
}

/// Returns the number of currently buffered non-expired warm sockets for `proxy`.
#[must_use]
pub fn idle_prewarmed_socket_count(proxy: &UpstreamProxy) -> usize {
    let Some(key) = UpstreamPeerKey::from_proxy(proxy) else {
        return 0;
    };
    let now = Instant::now();
    let Ok(st) = pool_state().lock() else {
        return 0;
    };
    st.peers.get(&key).map_or(0, |b| {
        b.idle
            .iter()
            .filter(|item| now.duration_since(item.created_at) < PREWARM_IDLE_TTL)
            .count()
    })
}
