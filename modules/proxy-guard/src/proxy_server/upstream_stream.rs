//! Unified Plain-TCP and Native TLS (`rustls`) Upstream Proxy Stream.
//!
//! Clean Architecture: Infrastructure Adapter Layer (`proxy_server`).
//! Enables `https://` upstream proxies (e.g. Surfshark on port 443) to work natively
//! in both the local `:3128` HTTP/CONNECT interceptor and the live proxy probe with
//! zero OpenSSL or external `curl` dependencies.

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const TLS_SPLICE_BUF_SIZE: usize = 32 * 1024;
const TLS_SPLICE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TLS_WRITE_RETRY_TIMEOUT: Duration = Duration::from_secs(15);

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
    /// Wraps any `Read + Write` stream (plain TCP or an existing TLS proxy tunnel)
    /// in a verified TLS 1.2/1.3 client session using Mozilla's `webpki-roots` CA bundle.
    pub fn connect_tls_stream<S: Read + Write>(
        mut stream: S,
        host: &str,
    ) -> Result<StreamOwned<ClientConnection, S>, String> {
        let cfg = shared_tls_config()?;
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

    /// Wraps an already-connected `TcpStream` in a verified TLS 1.2/1.3 client session
    /// using Mozilla's `webpki-roots` CA bundle and SNI for `host`.
    pub fn connect_tls(stream: TcpStream, host: &str) -> Result<Self, String> {
        Self::connect_tls_stream(stream, host).map(|tls| Self::Tls(Box::new(tls)))
    }

    pub fn set_nodelay(&self, nodelay: bool) {
        let _ = match self {
            Self::Plain(s) => s.set_nodelay(nodelay),
            Self::Tls(tls) => tls.get_ref().set_nodelay(nodelay),
        };
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) {
        let _ = match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::Tls(tls) => tls.get_ref().set_read_timeout(dur),
        };
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) {
        let _ = match self {
            Self::Plain(s) => s.set_write_timeout(dur),
            Self::Tls(tls) => tls.get_ref().set_write_timeout(dur),
        };
    }

    pub fn shutdown_write(&mut self) {
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
            Self::Tls(tls) => {
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.conn.complete_io(&mut tls.sock);
                let _ = tls.sock.shutdown(Shutdown::Write);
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

fn write_all_nonblocking_tcp(writer: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let mut offset = 0usize;
    let deadline = Instant::now() + TLS_WRITE_RETRY_TIMEOUT;
    while offset < data.len() {
        match writer.write(&data[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "write zero during nonblocking splice",
                ));
            }
            Ok(n) => offset += n,
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "write timeout during splice",
                    ));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn flush_tls_writes(conn: &mut ClientConnection, sock: &mut TcpStream) -> io::Result<bool> {
    let mut wrote_any = false;
    let deadline = Instant::now() + TLS_WRITE_RETRY_TIMEOUT;
    while conn.wants_write() {
        match conn.write_tls(sock) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "TLS socket closed during write_tls",
                ));
            }
            Ok(_) => wrote_any = true,
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(ErrorKind::TimedOut, "TLS write_tls timeout"));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(wrote_any)
}

/// Layer-3 Non-MITM Encrypted Stream Guard Policy for Residential (`RESI`) Tunnels.
/// Preserves 100% of client JA3/JA4 TLS fingerprints while terminating runaway video/heavy
/// downloads via per-tunnel byte ceilings, sustained streaming rate detection, and session quotas.
#[derive(Clone)]
pub struct TunnelBudgetPolicy {
    pub hard_cap_rx_bytes: u64,
    pub sustained_rate_bps: u64,
    pub sustained_min_rx_bytes: u64,
    pub sustained_windows_limit: u8,
    pub session_quota_remaining: Option<Arc<AtomicU64>>,
}

impl TunnelBudgetPolicy {
    pub fn residential_default(session_quota: Option<Arc<AtomicU64>>) -> Self {
        Self {
            hard_cap_rx_bytes: 4 * 1024 * 1024, // 4 MiB per CONNECT tunnel on RESI
            sustained_rate_bps: 384 * 1024,     // 384 KiB/s sustained video flow signature
            sustained_min_rx_bytes: 1_572_864,  // 1.5 MiB minimum before sustained-flow trip
            sustained_windows_limit: 3,         // 3 consecutive 1-second high-rate windows
            session_quota_remaining: session_quota,
        }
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
        if let Some(ref quota) = self.session_quota_remaining {
            let mut cur = quota.load(Ordering::Relaxed);
            loop {
                let next = cur.saturating_sub(delta_rx);
                match quota.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => {
                        if cur <= delta_rx {
                            return Err("RESI_SESSION_QUOTA_EXHAUSTED");
                        }
                        break;
                    }
                    Err(actual) => cur = actual,
                }
            }
        }
        Ok(())
    }
}

pub fn bidirectional_splice_tls(
    client: &mut TcpStream,
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
) -> (u64, u64) {
    let (tx, rx, _) = bidirectional_splice_tls_with_budget(client, upstream, None);
    (tx, rx)
}

pub fn bidirectional_splice_tls_with_budget(
    client: &mut TcpStream,
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
    budget: Option<&TunnelBudgetPolicy>,
) -> (u64, u64, Option<&'static str>) {
    bidirectional_splice_tls_with_policy(client, upstream, budget, None)
}

pub(super) fn bidirectional_splice_tls_with_policy(
    client: &mut TcpStream,
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
    budget: Option<&TunnelBudgetPolicy>,
    sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
) -> (u64, u64, Option<&'static str>) {
    let _ = client.set_nonblocking(true);
    let _ = upstream.get_ref().set_nonblocking(true);

    let mut client_buf = [0u8; TLS_SPLICE_BUF_SIZE];
    let mut upstream_buf = [0u8; TLS_SPLICE_BUF_SIZE];
    let mut tx_bytes = 0u64;
    let mut rx_bytes = 0u64;
    let mut client_eof = false;
    let mut upstream_eof = false;
    let mut last_activity = Instant::now();
    let mut abort_reason: Option<&'static str> = None;
    let mut win_started = Instant::now();
    let mut win_rx = 0u64;
    let mut streak = 0u8;
    let mut checked_first_client_packet = false;

    while !(client_eof && upstream_eof) {
        let mut did_work = false;

        if !client_eof {
            match client.read(&mut client_buf) {
                Ok(0) => {
                    client_eof = true;
                    // Flush any queued TLS records without prematurely sending close_notify
                    // while the upstream response may still be streaming back to the client.
                    if flush_tls_writes(&mut upstream.conn, &mut upstream.sock).is_err() {
                        break;
                    }
                    did_work = true;
                }
                Ok(n) => {
                    if !checked_first_client_packet {
                        checked_first_client_packet = true;
                        if let Some(blocker) = sni_blocker {
                            if let Some(sni_host) =
                                super::utils::extract_tls_client_hello_sni(&client_buf[..n])
                            {
                                if blocker(&sni_host) {
                                    let _ = client.shutdown(Shutdown::Both);
                                    let _ = upstream.sock.shutdown(Shutdown::Both);
                                    break;
                                }
                            }
                        }
                    }
                    // Buffer plaintext directly into rustls (in-memory only, never returns WouldBlock)
                    let mut written = 0usize;
                    while written < n {
                        match upstream.conn.writer().write(&client_buf[written..n]) {
                            Ok(0) => break,
                            Ok(k) => written += k,
                            Err(_) => break,
                        }
                    }
                    if written != n {
                        break;
                    }
                    if flush_tls_writes(&mut upstream.conn, &mut upstream.sock).is_err() {
                        break;
                    }
                    tx_bytes = tx_bytes.saturating_add(n as u64);
                    last_activity = Instant::now();
                    did_work = true;
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                    did_work = true;
                }
                Err(_) => break,
            }
        }

        if upstream.conn.wants_write() {
            match upstream.conn.write_tls(&mut upstream.sock) {
                Ok(n) if n > 0 => {
                    last_activity = Instant::now();
                    did_work = true;
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                    did_work = true;
                }
                Err(_) => break,
            }
        }

        if !upstream_eof {
            if upstream.conn.wants_read() {
                match upstream.conn.read_tls(&mut upstream.sock) {
                    Ok(0) => {
                        upstream_eof = true;
                        did_work = true;
                    }
                    Ok(_) => {
                        if upstream.conn.process_new_packets().is_err() {
                            break;
                        }
                        last_activity = Instant::now();
                        did_work = true;
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                        did_work = true;
                    }
                    Err(_) => break,
                }
            }

            loop {
                match upstream.conn.reader().read(&mut upstream_buf) {
                    Ok(0) => {
                        if upstream_eof {
                            let _ = client.flush();
                            let _ = client.shutdown(Shutdown::Write);
                        }
                        break;
                    }
                    Ok(n) => {
                        if write_all_nonblocking_tcp(client, &upstream_buf[..n]).is_err() {
                            upstream_eof = true;
                            client_eof = true;
                            break;
                        }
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
                                upstream_eof = true;
                                client_eof = true;
                                let _ = client.shutdown(Shutdown::Both);
                                let _ = upstream.sock.shutdown(Shutdown::Both);
                                break;
                            }
                        }
                        last_activity = Instant::now();
                        did_work = true;
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        upstream_eof = true;
                        let _ = client.flush();
                        let _ = client.shutdown(Shutdown::Write);
                        break;
                    }
                }
            }
        }

        if !did_work {
            if last_activity.elapsed() >= TLS_SPLICE_IDLE_TIMEOUT {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    let _ = client.set_nonblocking(false);
    let _ = upstream.get_ref().set_nonblocking(false);
    (tx_bytes, rx_bytes, abort_reason)
}
