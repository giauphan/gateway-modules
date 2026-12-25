//! Native Intercepting Proxy Server.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.
//! Runs a local HTTP/CONNECT proxy that intercepts traffic before it reaches paid upstream proxies.
//! Implements multi-proxy upstream pool selection, failover retry, and request optimization.

pub mod auth_routing;
mod auth_routing_helpers;
pub mod hedged_dial;
pub mod http;
mod http_dial;
mod http_media_guard;
mod http_response;
mod http_stream;
pub(crate) use http_stream::is_chunked_body_complete;
pub mod kernel_io;
pub mod probe;
pub mod probe_socks5;
pub mod proxy_tls_verifier;
mod sni_peek;
pub mod socks5;
pub mod socks5_udp;
mod socks5_udp_codec;
mod socks5_udp_upstream;
mod splice;
mod splice_tls;
pub mod tunnel;
mod tunnel_dial;
mod tunnel_handshake;
pub mod upstream_pool;
pub mod upstream_stream;
pub mod utils;

use http::handle_http_request;
use tunnel::handle_https_connect;
use utils::{
    extract_host_from_headers, extract_host_port, extract_proxy_query_from_headers_with_password,
    find_header_end, is_client_ip_allowed, verify_proxy_auth_header,
};

use crate::ports::ProxyPoolManagementPort;
use crate::service::ProxyGuardService;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const MAX_ACTIVE_CONNECTIONS: usize = 2048;
const WORKER_THREAD_STACK_BYTES: usize = 512 * 1024;
const IDLE_ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// RAII concurrency slot guard for per-upstream-proxy connection limiting.
/// Automatically calls `release_proxy_slot` on drop, even on early return or error.
pub(super) struct ProxySlotGuard<'a> {
    service: &'a ProxyGuardService,
    proxy_id: Option<String>,
}

impl<'a> ProxySlotGuard<'a> {
    pub(super) fn try_acquire(service: &'a ProxyGuardService, proxy_id: &str) -> Option<Self> {
        if service.try_acquire_proxy_slot(proxy_id) {
            Some(Self {
                service,
                proxy_id: Some(proxy_id.to_string()),
            })
        } else {
            None
        }
    }
}

impl Drop for ProxySlotGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.proxy_id.take() {
            self.service.release_proxy_slot(&id);
        }
    }
}

pub struct ProxyServer {
    listener_port: u16,
    upstream_proxy: Option<String>,
    service: Arc<ProxyGuardService>,
    shutdown_flag: Arc<AtomicBool>,
    active_connections: Arc<AtomicUsize>,
    watch_self_binary: bool,
}

impl ProxyServer {
    pub fn new(
        listener_port: u16,
        upstream_proxy: Option<String>,
        service: Arc<ProxyGuardService>,
    ) -> Self {
        Self {
            listener_port,
            upstream_proxy,
            service,
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            watch_self_binary: false,
        }
    }

    #[must_use]
    pub fn with_self_binary_watch(mut self, enabled: bool) -> Self {
        self.watch_self_binary = enabled;
        self
    }

    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown_flag)
    }

    /// Spawns the TCP proxy listener in a background worker thread.
    /// Returns the join handle and the actual bound port (useful when port 0 is used).
    pub fn start_background(self) -> Result<(thread::JoinHandle<()>, u16), String> {
        if let Some((prev_fd, new_fd)) = kernel_io::raise_fd_soft_limit(65_536) {
            if new_fd > prev_fd {
                eprintln!("[proxy-guard] Raised RLIMIT_NOFILE soft limit: {prev_fd} -> {new_fd}");
            }
        }
        let addr = format!("0.0.0.0:{}", self.listener_port);
        let listener = TcpListener::bind(&addr)
            .or_else(|_| TcpListener::bind(format!("127.0.0.1:{}", self.listener_port)))
            .map_err(|e| {
                format!(
                    "Failed to bind Proxy Guard listener on port {}: {e}",
                    self.listener_port
                )
            })?;
        let bound_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(self.listener_port);

        let _ = listener.set_nonblocking(true);

        let shutdown = Arc::clone(&self.shutdown_flag);
        let service = Arc::clone(&self.service);
        let upstream = self.upstream_proxy.clone();
        let active_conns = Arc::clone(&self.active_connections);
        let binary_watcher = if self.watch_self_binary {
            kernel_io::BinaryIdentityWatcher::for_current_exe()
        } else {
            None
        };

        let handle = thread::spawn(move || {
            let mut last_bin_check = std::time::Instant::now();
            loop {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(ref watcher) = binary_watcher {
                    if last_bin_check.elapsed() >= Duration::from_secs(15) {
                        last_bin_check = std::time::Instant::now();
                        if watcher.has_binary_changed_on_disk() {
                            eprintln!(
                                "[proxy-guard] Detected updated binary on disk; draining active tunnels for hot-reload"
                            );
                            drop(listener);
                            let drain_deadline = std::time::Instant::now() + Duration::from_secs(5);
                            while active_conns.load(Ordering::Acquire) > 0
                                && std::time::Instant::now() < drain_deadline
                            {
                                thread::sleep(Duration::from_millis(50));
                            }
                            service.flush_pool_state();
                            drop(service);
                            std::process::exit(0);
                        }
                    }
                }

                // Drain all immediately queued connections with 0ms delay before sleeping briefly when idle
                loop {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    match listener.accept() {
                        Ok((mut client_stream, peer_addr)) => {
                            service.sync_proxy_daemon_state_if_due();
                            let allowlist = service.get_client_ip_allowlist();
                            if !allowlist.is_empty()
                                && !is_client_ip_allowed(peer_addr.ip(), &allowlist)
                            {
                                eprintln!(
                                    "[proxy-guard] Rejected connection from non-allowlisted client IP: {}",
                                    peer_addr.ip()
                                );
                                drop(client_stream);
                                continue;
                            }

                            let _ = client_stream.set_nodelay(true);
                            let mut cur = active_conns.load(Ordering::Acquire);
                            let admitted = loop {
                                if cur >= MAX_ACTIVE_CONNECTIONS {
                                    break false;
                                }
                                match active_conns.compare_exchange_weak(
                                    cur,
                                    cur + 1,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ) {
                                    Ok(_) => break true,
                                    Err(actual) => cur = actual,
                                }
                            };
                            if !admitted {
                                let _ = client_stream.write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 24\r\nConnection: close\r\n\r\nProxy Guard at capacity\n",
                                );
                                continue;
                            }

                            let svc = Arc::clone(&service);
                            let up = upstream.clone();
                            let conns_counter = Arc::clone(&active_conns);
                            let spawn_res = thread::Builder::new()
                                .stack_size(WORKER_THREAD_STACK_BYTES)
                                .spawn(move || {
                                    struct ConnGuard(Arc<AtomicUsize>);
                                    impl Drop for ConnGuard {
                                        fn drop(&mut self) {
                                            self.0.fetch_sub(1, Ordering::Release);
                                        }
                                    }
                                    let _guard = ConnGuard(conns_counter);
                                    handle_client_connection(client_stream, svc, up);
                                });
                            if spawn_res.is_err() {
                                active_conns.fetch_sub(1, Ordering::Release);
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            kernel_io::wait_listener_ready(&listener, IDLE_ACCEPT_POLL_INTERVAL);
                            break;
                        }
                        Err(_) => {
                            kernel_io::wait_listener_ready(&listener, IDLE_ACCEPT_POLL_INTERVAL);
                            break;
                        }
                    }
                }
            }
        });

        Ok((handle, bound_port))
    }
}

fn handle_client_connection(
    mut client: TcpStream,
    service: Arc<ProxyGuardService>,
    fallback_upstream: Option<String>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(15)));

    let mut first_byte = [0u8; 1];
    if client.read_exact(&mut first_byte).is_err() {
        return;
    }
    if first_byte[0] == 0x05 {
        socks5::handle_socks5_client(&mut client, &service, fallback_upstream);
        return;
    }

    // Accumulate header bytes until \r\n\r\n or \n\n with size limit
    let mut header_buf = Vec::with_capacity(4096);
    header_buf.push(first_byte[0]);
    let mut chunk = [0u8; 1024];
    let mut header_end = None;

    while header_buf.len() < 65536 {
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                header_buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&header_buf) {
                    header_end = Some(pos);
                    break;
                }
            }
        }
    }

    let end_idx = match header_end {
        Some(idx) => idx,
        None => return,
    };

    let header_bytes = &header_buf[..end_idx];
    let body_prefix = &header_buf[end_idx..];

    let header_str = match std::str::from_utf8(header_bytes) {
        Ok(s) => s,
        Err(_) => return,
    };

    let first_line = match header_str.lines().next() {
        Some(l) => l,
        None => return,
    };

    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }

    let method = parts[0];
    let raw_target = parts[1];

    service.sync_proxy_daemon_state_if_due();

    let expected_pw = service.get_proxy_auth_password();
    if let Some(ref pw) = expected_pw {
        if !verify_proxy_auth_header(header_str, pw) {
            let resp = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Proxy Guard\"\r\nContent-Type: text/plain\r\nContent-Length: 29\r\nConnection: close\r\n\r\nProxy Authentication Required";
            let _ = client.write_all(resp);
            let _ = client.flush();
            return;
        }
    }

    let mut proxy_query =
        extract_proxy_query_from_headers_with_password(header_str, expected_pw.as_deref());
    proxy_query.client_ip = client.peer_addr().ok().map(|a| a.ip().to_string());

    // If origin-form request target (e.g. GET /index.html), reconstruct absolute target from Host header
    let target = if raw_target.starts_with('/') {
        if let Some(host) = extract_host_from_headers(header_bytes) {
            format!("http://{host}{raw_target}")
        } else {
            raw_target.to_string()
        }
    } else {
        raw_target.to_string()
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let connect_target = extract_host_port(&target, 443);
        handle_https_connect(
            &mut client,
            &connect_target,
            body_prefix,
            &service,
            &proxy_query,
            fallback_upstream,
        );
    } else {
        handle_http_request(
            &mut client,
            method,
            &target,
            header_bytes,
            body_prefix,
            &service,
            &proxy_query,
            fallback_upstream,
        );
    }
}
