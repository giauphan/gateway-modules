//! Unified Plain-TCP and Native TLS (`rustls`) Upstream Proxy Stream.
//!
//! Clean Architecture: Infrastructure Adapter Layer (`proxy_server`).
//! Enables `https://` upstream proxies (e.g. Surfshark or Windscribe static-IP nodes on port 443)
//! to work natively in both the local `:3128` HTTP/CONNECT interceptor and the live proxy probe
//! with zero OpenSSL or external `curl` dependencies.

use super::proxy_tls_verifier::{build_proxy_tls_config_with_roots, shared_proxy_tls_config};
use crate::service::SlidingQuotaBucket;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

pub(super) const TLS_SPLICE_BUF_SIZE: usize = 32 * 1024;
pub(super) const TLS_SPLICE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub use super::sni_peek::is_raw_ip_host_port;
pub(super) use super::sni_peek::{peek_tls_client_hello, should_defer_raw_ip_sni_dial};
pub(super) use super::splice::bidirectional_splice_with_policy;
pub use super::splice::{bidirectional_splice, bidirectional_splice_with_budget};
pub(super) use super::splice_tls::bidirectional_splice_tls_with_policy;
pub use super::splice_tls::{bidirectional_splice_tls, bidirectional_splice_tls_with_budget};

pub(super) fn shutdown_tcp_quiet(stream: &TcpStream, how: Shutdown) {
    if let Err(e) = stream.shutdown(how) {
        if !matches!(
            e.kind(),
            ErrorKind::NotConnected | ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
        ) {
            eprintln!("[proxy-guard] Warning: Failed to shutdown TCP stream: {e}");
        }
    }
}

pub(super) fn flush_tcp_quiet(stream: &mut TcpStream) {
    if let Err(e) = stream.flush() {
        if !matches!(
            e.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::NotConnected
        ) {
            eprintln!("[proxy-guard] Warning: Failed to flush TCP stream: {e}");
        }
    }
}

/// Deducts `delta` bytes from both optional session and per-IP rolling sliding-window quota buckets
/// without double-charging if both references alias the same `Arc<SlidingQuotaBucket>`.
pub(super) fn deduct_quota_buckets(
    session_quota: Option<&Arc<SlidingQuotaBucket>>,
    ip_quota: Option<&Arc<SlidingQuotaBucket>>,
    delta: u64,
) -> Result<(), &'static str> {
    let mut session_exhausted = false;
    if let Some(quota) = session_quota {
        if quota.deduct(delta) {
            session_exhausted = true;
        }
    }
    let mut ip_exhausted = false;
    if let Some(quota) = ip_quota {
        let same_bucket = session_quota.is_some_and(|sq| Arc::ptr_eq(sq, quota));
        if !same_bucket && quota.deduct(delta) {
            ip_exhausted = true;
        }
    }
    if session_exhausted {
        return Err("RESI_SESSION_QUOTA_EXHAUSTED");
    }
    if ip_exhausted {
        return Err("RESI_IP_QUOTA_EXHAUSTED");
    }
    Ok(())
}

fn shared_tls_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("Failed to configure TLS protocol versions: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Arc::new(cfg))
        })
        .clone()
}

/// Transport stream connected to an upstream proxy or direct target.
pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl UpstreamStream {
    fn connect_tls_stream_with_config<S: Read + Write>(
        mut stream: S,
        host: &str,
        cfg: Arc<ClientConfig>,
    ) -> Result<StreamOwned<ClientConnection, S>, String> {
        let clean_host = host.trim().trim_matches(['[', ']']);
        let server_name = ServerName::try_from(clean_host.to_string())
            .map_err(|_| format!("Invalid TLS SNI hostname '{clean_host}'"))?;
        let mut conn = ClientConnection::new(cfg, server_name)
            .map_err(|e| format!("Failed to initialize TLS session for '{clean_host}': {e}"))?;

        while conn.is_handshaking() {
            conn.complete_io(&mut stream)
                .map_err(|e| format!("TLS handshake failed with '{clean_host}': {e}"))?;
        }

        Ok(StreamOwned::new(conn, stream))
    }

    /// Wraps any `Read + Write` stream (plain TCP or an existing TLS proxy tunnel)
    /// in a strictly verified TLS 1.2/1.3 client session for destination websites.
    pub fn connect_tls_stream<S: Read + Write>(
        stream: S,
        host: &str,
    ) -> Result<StreamOwned<ClientConnection, S>, String> {
        let cfg = shared_tls_config()?;
        Self::connect_tls_stream_with_config(stream, host, cfg)
    }

    /// Wraps an already-connected `TcpStream` in a strictly verified TLS 1.2/1.3 client session
    /// for destination websites using Mozilla's `webpki-roots` CA bundle and SNI for `host`.
    pub fn connect_tls(stream: TcpStream, host: &str) -> Result<Self, String> {
        Self::connect_tls_stream(stream, host).map(|tls| Self::Tls(Box::new(tls)))
    }

    /// Establishes a WebPKI-verified TLS 1.2/1.3 client session to an `https://` upstream proxy.
    /// Enforces full Root CA chain, expiration, and signature validation while allowing raw-IP
    /// upstream proxies (e.g. `https://198.54.131.211:443`) whose CA-signed certificate presents
    /// valid provider DNS SANs.
    pub fn connect_proxy_tls(stream: TcpStream, host: &str) -> Result<Self, String> {
        let cfg = shared_proxy_tls_config()?;
        Self::connect_tls_stream_with_config(stream, host, cfg).map(|tls| Self::Tls(Box::new(tls)))
    }

    /// Establishes an upstream-proxy TLS session against a custom `RootCertStore`
    /// (used for deterministic loopback TLS verification tests).
    pub fn connect_proxy_tls_with_roots(
        stream: TcpStream,
        host: &str,
        roots: Arc<RootCertStore>,
    ) -> Result<Self, String> {
        let cfg = build_proxy_tls_config_with_roots(roots)?;
        Self::connect_tls_stream_with_config(stream, host, cfg).map(|tls| Self::Tls(Box::new(tls)))
    }

    pub fn set_nodelay(&self, nodelay: bool) {
        let res = match self {
            Self::Plain(s) => s.set_nodelay(nodelay),
            Self::Tls(tls) => tls.get_ref().set_nodelay(nodelay),
        };
        if let Err(e) = res {
            eprintln!("[proxy-guard] Warning: Failed to set upstream TCP_NODELAY: {e}");
        }
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) {
        let res = match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::Tls(tls) => tls.get_ref().set_read_timeout(dur),
        };
        if let Err(e) = res {
            eprintln!("[proxy-guard] Warning: Failed to set upstream read timeout: {e}");
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) {
        let res = match self {
            Self::Plain(s) => s.set_write_timeout(dur),
            Self::Tls(tls) => tls.get_ref().set_write_timeout(dur),
        };
        if let Err(e) = res {
            eprintln!("[proxy-guard] Warning: Failed to set upstream write timeout: {e}");
        }
    }

    pub fn shutdown_write(&mut self) {
        match self {
            Self::Plain(s) => shutdown_tcp_quiet(s, Shutdown::Write),
            Self::Tls(tls) => {
                if let Err(e) = tls.flush() {
                    eprintln!(
                        "[proxy-guard] Warning: Failed to flush TLS stream before close: {e}"
                    );
                }
                tls.conn.send_close_notify();
                if let Err(e) = tls.conn.complete_io(&mut tls.sock) {
                    if !matches!(
                        e.kind(),
                        ErrorKind::BrokenPipe
                            | ErrorKind::ConnectionReset
                            | ErrorKind::NotConnected
                    ) {
                        eprintln!("[proxy-guard] Warning: Failed to send TLS close_notify: {e}");
                    }
                }
                shutdown_tcp_quiet(&tls.sock, Shutdown::Write);
            }
        }
    }
}

impl Read for UpstreamStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for UpstreamStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

/// Layer-3 Non-MITM Encrypted Stream Guard Policy for Residential (`RESI`) Tunnels.
/// Preserves 100% of client JA3/JA4 TLS fingerprints while terminating runaway video/heavy
/// downloads and uploads via per-tunnel RX/TX ceilings, sustained rate detection, and dual quotas.
#[derive(Clone)]
pub struct TunnelBudgetPolicy {
    pub hard_cap_rx_bytes: u64,
    pub hard_cap_tx_bytes: u64,
    pub sustained_rate_bps: u64,
    pub sustained_min_rx_bytes: u64,
    pub sustained_windows_limit: u8,
    pub session_quota_remaining: Option<Arc<SlidingQuotaBucket>>,
    pub ip_quota_remaining: Option<Arc<SlidingQuotaBucket>>,
}

impl TunnelBudgetPolicy {
    pub fn residential_default(session_quota: Option<Arc<SlidingQuotaBucket>>) -> Self {
        Self {
            hard_cap_rx_bytes: 4 * 1024 * 1024, // 4 MiB per CONNECT tunnel RX on RESI
            hard_cap_tx_bytes: 4 * 1024 * 1024, // 4 MiB per CONNECT tunnel TX on RESI
            sustained_rate_bps: 384 * 1024,     // 384 KiB/s sustained video flow signature
            sustained_min_rx_bytes: 1_572_864,  // 1.5 MiB minimum before sustained-flow trip
            sustained_windows_limit: 3,         // 3 consecutive 1-second high-rate windows
            session_quota_remaining: session_quota,
            ip_quota_remaining: None,
        }
    }

    pub fn with_ip_quota(mut self, ip_quota: Option<Arc<SlidingQuotaBucket>>) -> Self {
        self.ip_quota_remaining = ip_quota;
        self
    }

    #[inline]
    pub fn account_tx(&self, delta_tx: u64, total_tx: u64) -> Result<(), &'static str> {
        if self.hard_cap_tx_bytes > 0 && total_tx > self.hard_cap_tx_bytes {
            return Err("RESI_TUNNEL_TX_HARD_CAP_EXCEEDED");
        }
        deduct_quota_buckets(
            self.session_quota_remaining.as_ref(),
            self.ip_quota_remaining.as_ref(),
            delta_tx,
        )
    }

    #[inline]
    pub fn account_rx(
        &self,
        delta_rx: u64,
        total_rx: u64,
        window_started: &mut Instant,
        window_rx: &mut u64,
        sustained_streak: &mut u8,
    ) -> Result<(), &'static str> {
        if self.hard_cap_rx_bytes > 0 && total_rx > self.hard_cap_rx_bytes {
            return Err("RESI_TUNNEL_HARD_CAP_EXCEEDED");
        }
        *window_rx = window_rx.saturating_add(delta_rx);
        if window_started.elapsed() >= Duration::from_secs(1) {
            if *window_rx >= self.sustained_rate_bps && total_rx >= self.sustained_min_rx_bytes {
                *sustained_streak = sustained_streak.saturating_add(1);
                if *sustained_streak >= self.sustained_windows_limit {
                    return Err("RESI_SUSTAINED_MEDIA_STREAM_ABORTED");
                }
            } else {
                *sustained_streak = 0;
            }
            *window_rx = 0;
            *window_started = Instant::now();
        }
        deduct_quota_buckets(
            self.session_quota_remaining.as_ref(),
            self.ip_quota_remaining.as_ref(),
            delta_rx,
        )
    }
}
