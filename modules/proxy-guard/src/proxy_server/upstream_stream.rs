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
pub use super::sni_peek::is_raw_ip_host_port;
pub(super) use super::sni_peek::{
    peek_tls_client_hello, should_defer_raw_ip_sni_dial, HelloFeedResult, TlsClientHelloBuffer,
};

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

fn deduct_atomic_quota(quota: &AtomicU64, delta: u64) -> bool {
    if delta == 0 {
        return quota.load(Ordering::Relaxed) == 0;
    }
    let mut cur = quota.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(delta);
        match quota.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return cur <= delta,
            Err(actual) => cur = actual,
        }
    }
}

/// Deducts `delta` bytes from both optional session and per-IP rolling quota buckets without
/// double-charging if both references alias the same `Arc<AtomicU64>`.
pub(super) fn deduct_quota_buckets(
    session_quota: Option<&Arc<AtomicU64>>,
    ip_quota: Option<&Arc<AtomicU64>>,
    delta: u64,
) -> Result<(), &'static str> {
    let mut session_exhausted = false;
    if let Some(quota) = session_quota {
        if deduct_atomic_quota(quota, delta) {
            session_exhausted = true;
        }
    }
    let mut ip_exhausted = false;
    if let Some(quota) = ip_quota {
        let same_bucket = session_quota.is_some_and(|sq| Arc::ptr_eq(sq, quota));
        if !same_bucket && deduct_atomic_quota(quota, delta) {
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
/// downloads and uploads via per-tunnel RX/TX ceilings, sustained rate detection, and dual quotas.
#[derive(Clone)]
pub struct TunnelBudgetPolicy {
    pub hard_cap_rx_bytes: u64,
    pub hard_cap_tx_bytes: u64,
    pub sustained_rate_bps: u64,
    pub sustained_min_rx_bytes: u64,
    pub sustained_windows_limit: u8,
    pub session_quota_remaining: Option<Arc<AtomicU64>>,
    pub ip_quota_remaining: Option<Arc<AtomicU64>>,
}

impl TunnelBudgetPolicy {
    pub fn residential_default(session_quota: Option<Arc<AtomicU64>>) -> Self {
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

    pub fn with_ip_quota(mut self, ip_quota: Option<Arc<AtomicU64>>) -> Self {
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

fn write_tls_client_payload(
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
    data: &[u8],
) -> bool {
    let mut written = 0usize;
    while written < data.len() {
        match upstream.conn.writer().write(&data[written..]) {
            Ok(0) => return false,
            Ok(k) => written += k,
            Err(_) => return false,
        }
    }
    flush_tls_writes(&mut upstream.conn, &mut upstream.sock).is_ok()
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
    if let Err(e) = client.set_nonblocking(true) {
        eprintln!("[proxy-guard] Warning: Failed to set client nonblocking: {e}");
    }
    if let Err(e) = upstream.get_ref().set_nonblocking(true) {
        eprintln!("[proxy-guard] Warning: Failed to set upstream TLS nonblocking: {e}");
    }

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
    let mut hello_buf = TlsClientHelloBuffer::new();

    while !(client_eof && upstream_eof) {
        let mut did_work = false;

        if !client_eof {
            match client.read(&mut client_buf) {
                Ok(0) => {
                    client_eof = true;
                    match hello_buf.finish_and_check(sni_blocker) {
                        HelloFeedResult::Blocked => {
                            shutdown_tcp_quiet(client, Shutdown::Both);
                            shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                            break;
                        }
                        HelloFeedResult::Forward(tail) => {
                            let next_tx = tx_bytes.saturating_add(tail.len() as u64);
                            if let Some(pol) = budget {
                                if let Err(reason) = pol.account_tx(tail.len() as u64, next_tx) {
                                    abort_reason = Some(reason);
                                    shutdown_tcp_quiet(client, Shutdown::Both);
                                    shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                                    break;
                                }
                            }
                            if !write_tls_client_payload(upstream, &tail) {
                                break;
                            }
                            tx_bytes = next_tx;
                        }
                        HelloFeedResult::Buffering => {}
                    }
                    // Flush any queued TLS records without prematurely sending close_notify
                    // while the upstream response may still be streaming back to the client.
                    if flush_tls_writes(&mut upstream.conn, &mut upstream.sock).is_err() {
                        break;
                    }
                    did_work = true;
                }
                Ok(n) => {
                    match hello_buf.feed(&client_buf[..n], sni_blocker) {
                        HelloFeedResult::Buffering => {}
                        HelloFeedResult::Blocked => {
                            shutdown_tcp_quiet(client, Shutdown::Both);
                            shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                            break;
                        }
                        HelloFeedResult::Forward(data) => {
                            let next_tx = tx_bytes.saturating_add(data.len() as u64);
                            if let Some(pol) = budget {
                                if let Err(reason) = pol.account_tx(data.len() as u64, next_tx) {
                                    abort_reason = Some(reason);
                                    shutdown_tcp_quiet(client, Shutdown::Both);
                                    shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                                    break;
                                }
                            }
                            if !write_tls_client_payload(upstream, &data) {
                                break;
                            }
                            tx_bytes = next_tx;
                        }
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
                            flush_tcp_quiet(client);
                            shutdown_tcp_quiet(client, Shutdown::Write);
                        }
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
                                upstream_eof = true;
                                client_eof = true;
                                shutdown_tcp_quiet(client, Shutdown::Both);
                                shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                                break;
                            }
                        }
                        if write_all_nonblocking_tcp(client, &upstream_buf[..n]).is_err() {
                            upstream_eof = true;
                            client_eof = true;
                            break;
                        }
                        last_activity = Instant::now();
                        did_work = true;
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        upstream_eof = true;
                        flush_tcp_quiet(client);
                        shutdown_tcp_quiet(client, Shutdown::Write);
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

    if let Err(e) = client.set_nonblocking(false) {
        eprintln!("[proxy-guard] Warning: Failed to restore client blocking mode: {e}");
    }
    if let Err(e) = upstream.get_ref().set_nonblocking(false) {
        eprintln!("[proxy-guard] Warning: Failed to restore upstream blocking mode: {e}");
    }
    (tx_bytes, rx_bytes, abort_reason)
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
