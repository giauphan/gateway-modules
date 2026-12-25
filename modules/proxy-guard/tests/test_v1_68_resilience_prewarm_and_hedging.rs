//! End-to-End Integration & Regression Tests for `proxy-guard v1.68.0` (P0 + P1 + P2):
//! 1. Single-Gateway Rotating Residential Session Failover (`sticky_session = None`, `group_size = 1`)
//!    rotating dead exit-peer tokens (`sid` -> `sid-rN`) without blacklisting the sole residential gateway.
//! 2. `RLIMIT_NOFILE` Soft-Limit Raising (`65_536`) & `:3128` `BinaryIdentityWatcher` Hot-Reload Detection.
//! 3. Cross-Process SQLite WAL Sync for `BanditEwmaEngine` & Netflix `Gradient2` Concurrency Shedding.
//! 4. Pre-Warmed `SOCKS5` TCP + RFC 1928 Method Greeting (`UpstreamPrewarmPool`) with per-session RFC 1929 auth.
//! 5. Multi-Record Post-Quantum TLS 1.3 `ClientHello` SNI Defragmentation & Chromium `--disable-quic`.
//! 6. Happy-Eyeballs Hedged Upstream `CONNECT` Dialing rescuing stalled primary proxies in `< 850ms`.

use proxy_guard::domain::{DefaultRoute, ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::ports::{ProxyPoolManagementPort, RuleManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::hedged_dial::hedged_dial_rescue_wins;
use proxy_guard::proxy_server::kernel_io::{raise_fd_soft_limit, BinaryIdentityWatcher};
use proxy_guard::proxy_server::upstream_pool::{
    idle_prewarmed_socket_count, prewarm_proxy_socket_now, prewarmed_upstream_hits,
};
use proxy_guard::proxy_server::utils::{base64_encode, extract_tls_client_hello_sni};
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::script_generator::ScriptGenerator;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::{FileStorageAdapter, GatewaySqliteStorage};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("pg_v168_{tag}_{}_{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join(".state")).expect("create temp work dir");
        Self { path }
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn parse_proxy(url: &str) -> UpstreamProxy {
    UpstreamProxy::parse(url, None, None, None).expect("parse upstream proxy")
}

fn make_file_service(dir: &TempWorkDir, strategy: ProxyRotationStrategy) -> Arc<ProxyGuardService> {
    let storage = Arc::new(FileStorageAdapter::new(&dir.path));
    let pool = Arc::new(ProxyPool::new(Arc::clone(&storage) as Arc<_>, strategy));
    let svc = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));
    svc.set_default_route(DefaultRoute::ForwardUpstream)
        .expect("set forward_upstream");
    svc.add_whitelist_domain("muse.ai")
        .expect("whitelist muse.ai");
    svc.add_whitelist_domain("metaaivm.com")
        .expect("whitelist metaaivm.com");
    svc
}

fn make_sqlite_service(
    db_path: &std::path::Path,
    strategy: ProxyRotationStrategy,
) -> Arc<ProxyGuardService> {
    let storage = Arc::new(
        GatewaySqliteStorage::open(db_path, db_path.parent().expect("db parent"))
            .expect("open sqlite storage"),
    );
    let pool = Arc::new(ProxyPool::new(Arc::clone(&storage) as Arc<_>, strategy));
    Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ))
}

/// Spawns a mock Bifrost-style SOCKS5 residential gateway (`RFC 1928 + RFC 1929`).
/// Any session whose RFC 1929 username ends with `dead_suffix` receives SOCKS5 `rep = 0x05`
/// (dead offline residential peer), while rotated session tokens succeed (`rep = 0x00`) and echo.
type MockSocks5Handle = (
    u16,
    Arc<Mutex<Vec<String>>>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
);

fn spawn_mock_residential_socks5_gateway(dead_suffix: String) -> MockSocks5Handle {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let port = listener.local_addr().expect("socks5 addr").port();
    listener
        .set_nonblocking(true)
        .expect("socks5 nonblocking listener");
    let observed_users = Arc::new(Mutex::new(Vec::<String>::new()));
    let users_clone = Arc::clone(&observed_users);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let users_inner = Arc::clone(&users_clone);
                    let dead_suf = dead_suffix.clone();
                    thread::spawn(move || {
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
                        // 1. Read RFC 1928 method greeting: [0x05, nmethods, methods...]
                        let mut hdr = [0u8; 2];
                        if sock.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 {
                            return;
                        }
                        let mut methods = vec![0u8; usize::from(hdr[1])];
                        if sock.read_exact(&mut methods).is_err() {
                            return;
                        }
                        let chosen = if methods.contains(&0x02) { 0x02 } else { 0x00 };
                        if sock.write_all(&[0x05, chosen]).is_err() {
                            return;
                        }

                        // 2. Read RFC 1929 username/password if chosen == 0x02
                        let mut username = String::new();
                        if chosen == 0x02 {
                            let mut uhead = [0u8; 2];
                            if sock.read_exact(&mut uhead).is_err() || uhead[0] != 0x01 {
                                return;
                            }
                            let mut ubuf = vec![0u8; usize::from(uhead[1])];
                            if sock.read_exact(&mut ubuf).is_err() {
                                return;
                            }
                            username = String::from_utf8_lossy(&ubuf).into_owned();
                            let mut plen = [0u8; 1];
                            if sock.read_exact(&mut plen).is_err() {
                                return;
                            }
                            let mut pbuf = vec![0u8; usize::from(plen[0])];
                            if sock.read_exact(&mut pbuf).is_err() {
                                return;
                            }
                            if sock.write_all(&[0x01, 0x00]).is_err() {
                                return;
                            }
                        }
                        if let Ok(mut guard) = users_inner.lock() {
                            guard.push(username.clone());
                        }

                        // 3. Read SOCKS5 CONNECT request
                        let mut req_head = [0u8; 4];
                        if sock.read_exact(&mut req_head).is_err() {
                            return;
                        }
                        match req_head[3] {
                            0x01 => {
                                let mut skip = [0u8; 6];
                                let _ = sock.read_exact(&mut skip);
                            }
                            0x03 => {
                                let mut dlen = [0u8; 1];
                                if sock.read_exact(&mut dlen).is_err() {
                                    return;
                                }
                                let mut skip = vec![0u8; usize::from(dlen[0]) + 2];
                                let _ = sock.read_exact(&mut skip);
                            }
                            0x04 => {
                                let mut skip = [0u8; 18];
                                let _ = sock.read_exact(&mut skip);
                            }
                            _ => return,
                        }

                        if !dead_suf.is_empty() && username == dead_suf {
                            let _ =
                                sock.write_all(&[0x05, 0x05, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00]);
                            return;
                        }
                        if sock
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x10, 0x92])
                            .is_err()
                        {
                            return;
                        }

                        // Echo tunnel bytes
                        let mut buf = [0u8; 512];
                        if let Ok(n) = sock.read(&mut buf) {
                            if n > 0 {
                                let _ = sock.write_all(&buf[..n]);
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (port, observed_users, stop, handle)
}

#[test]
fn test_p0_single_gateway_residential_session_failover_and_sticky_pinning() {
    let dir = TempWorkDir::new("single_gw_resi_failover");
    let service = make_file_service(&dir, ProxyRotationStrategy::P2cPeakEwma);

    let dead_initial_user = "acct-country-US-session-a244a588df81".to_string();

    let (socks_port, observed_users, stop_socks, socks_join) =
        spawn_mock_residential_socks5_gateway(dead_initial_user.clone());

    // Configure a single-gateway rotating residential SOCKS5 row with sticky_session = None
    // (mirroring live sandbox-video `gw-us.bifrostnetwork.cc:9521`).
    let mut resi_gw = parse_proxy(&format!(
        "socks5://acct-country-US-session-init:secret@127.0.0.1:{socks_port}"
    ));
    resi_gw.id = "bifrost-single-us".to_string();
    resi_gw.pool_name = Some("residential".to_string());
    resi_gw.tags = vec!["residential".to_string()];
    resi_gw.country = Some("US".to_string());
    resi_gw.sticky_session = None;
    service.add_proxy(resi_gw).expect("add single resi gateway");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_join, proxy_port) = server.start_background().expect("start proxy server");

    // Request 1: initial `museacc1` peer is dead (0x05), Proxy Guard must automatically rotate
    // to `museacc1-r1` on Attempt 2 without returning HTTP 502 or poisoning `bifrost-single-us`!
    for round in 0..2 {
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let req = "CONNECT hatch.metaaivm.com:443 HTTP/1.1\r\nHost: hatch.metaaivm.com:443\r\nX-Proxy-Pool: residential\r\nX-Proxy-Country: US\r\nX-Proxy-Session: museacc1\r\nX-Proxy-Provider: meta\r\n\r\n";
        client.write_all(req.as_bytes()).expect("write connect");
        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).expect("read connect resp");
        let status = String::from_utf8_lossy(&resp[..n]);
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "round {round} expected 200 after session failover, got: {status}"
        );
        client
            .write_all(b"ping-hatch")
            .expect("write tunnel payload");
        let mut echoed = [0u8; 32];
        let en = client.read(&mut echoed).expect("read echoed payload");
        assert_eq!(&echoed[..en], b"ping-hatch");
    }

    let recorded = observed_users.lock().expect("lock observed users").clone();
    // Round 0 tried dead `-session-museacc1` then rotated to `-session-museacc1-r...`;
    // Round 1 reused the pinned healthy `-session-museacc1-r...` directly (3 upstream dials total)!
    assert_eq!(
        recorded.len(),
        3,
        "unexpected upstream auth sequence: {recorded:?}"
    );
    assert_eq!(recorded[0], dead_initial_user);
    assert_ne!(
        recorded[1], dead_initial_user,
        "failover must rotate away from dead exit-peer session token"
    );
    assert!(recorded[1].starts_with("acct-country-US-session-"));
    assert_eq!(
        recorded[1], recorded[2],
        "second request should reuse pinned healthy rotated token"
    );

    let gw_state = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == "bifrost-single-us")
        .expect("gateway present");
    assert!(
        gw_state.enabled,
        "sole residential gateway must remain enabled"
    );
    assert_eq!(
        gw_state.failure_count, 0,
        "dead exit peer must not poison sole gateway failure_count"
    );

    shutdown.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(("127.0.0.1", proxy_port));
    stop_socks.store(true, Ordering::Relaxed);
    let _ = srv_join.join();
    let _ = socks_join.join();
}

#[test]
fn test_p0_fd_soft_limit_and_binary_identity_watcher() {
    if let Some((prev, active)) = raise_fd_soft_limit(65_536) {
        assert!(
            active >= prev,
            "active soft limit ({active}) < prev ({prev})"
        );
        assert!(active >= 1024, "expected soft limit >= 1024, got {active}");
    }

    let dir = TempWorkDir::new("bin_watcher");
    let fake_bin = dir.path.join("proxy-guard-bin");
    std::fs::write(&fake_bin, b"elf-v1.67.0-payload").expect("write v167");

    let watcher = BinaryIdentityWatcher::for_path(fake_bin.clone()).expect("watcher init");
    assert!(!watcher.has_binary_changed_on_disk());

    // Empty truncation during non-atomic copy must NOT trigger premature exit
    std::fs::write(&fake_bin, b"").expect("truncate empty");
    assert!(!watcher.has_binary_changed_on_disk());

    // Atomic replacement (new inode & size) MUST trigger hot-reload detection
    let stage_bin = dir.path.join("proxy-guard-bin.new");
    std::fs::write(&stage_bin, b"elf-v1.68.0-upgraded-binary-payload").expect("write v168");
    std::fs::rename(&stage_bin, &fake_bin).expect("atomic rename");
    assert!(watcher.has_binary_changed_on_disk());
}

#[test]
fn test_p1_cross_process_sqlite_bandit_ewma_sync_and_gradient2_shedding() {
    let dir = TempWorkDir::new("sqlite_bandit_sync");
    let db_path = dir.path.join("gateway.db");

    let svc_writer = make_sqlite_service(&db_path, ProxyRotationStrategy::P2cPeakEwma);
    let mut p1 = parse_proxy("http://198.51.100.10:8080");
    p1.id = "node-congested".to_string();
    svc_writer.add_proxy(p1.clone()).expect("add p1");

    // Baseline low-RTT long window (40ms), followed by severe 900ms queueing spike -> Gradient2 contraction
    svc_writer.record_proxy_latency_us("node-congested", 40_000, true);
    for _ in 0..8 {
        svc_writer.record_proxy_latency_us("node-congested", 900_000, true);
    }
    svc_writer.record_provider_proxy_outcome("node-congested", "meta", false);
    svc_writer.flush_pool_state();

    let writer_limit = svc_writer.adaptive_concurrency_limit(&p1);
    let writer_hedge = svc_writer.recommended_hedge_delay_ms(&p1);
    assert!(
        writer_limit < 16,
        "Gradient2 should contract limit below baseline 16 on RTT queue buildup, got {writer_limit}"
    );
    assert!(
        writer_hedge >= 900,
        "Peak-EWMA hedge delay should reflect 900ms spike, got {writer_hedge}ms"
    );

    // Second independent process opening the same SQLite WAL DB inherits the snapshot immediately!
    let svc_reader = make_sqlite_service(&db_path, ProxyRotationStrategy::P2cPeakEwma);
    let reader_limit = svc_reader.adaptive_concurrency_limit(&p1);
    let reader_hedge = svc_reader.recommended_hedge_delay_ms(&p1);
    assert_eq!(reader_limit, writer_limit);
    assert!(reader_hedge >= 900);
}

#[test]
fn test_p1_socks5_prewarm_greeting_and_dynamic_rfc1929_checkout() {
    let dir = TempWorkDir::new("socks5_prewarm");
    let service = make_file_service(&dir, ProxyRotationStrategy::RoundRobin);

    let (socks_port, observed_users, stop_socks, socks_join) =
        spawn_mock_residential_socks5_gateway(String::new());

    let mut proxy = parse_proxy(&format!(
        "socks5://user-country-US-session-base:pw@127.0.0.1:{socks_port}"
    ));
    proxy.id = "socks5-prewarm-gw".to_string();
    proxy.pool_name = Some("residential".to_string());
    proxy.country = None;
    proxy.sticky_session = None;
    service.add_proxy(proxy.clone()).expect("add socks5");

    // Pre-warm TCP + RFC 1928 [0x05, 0x01, 0x02] greeting into UpstreamPrewarmPool
    prewarm_proxy_socket_now(&proxy).expect("prewarm socks5 socket");
    assert_eq!(idle_prewarmed_socket_count(&proxy), 1);
    let hits_before = prewarmed_upstream_hits();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_join, proxy_port) = server.start_background().expect("start proxy");

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect proxy");
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .expect("timeout");
    let req = "CONNECT muse.ai:443 HTTP/1.1\r\nHost: muse.ai:443\r\nX-Proxy-Pool: residential\r\nX-Proxy-Country: CA\r\nX-Proxy-Session: warmcheck99\r\n\r\n";
    client.write_all(req.as_bytes()).expect("write connect");
    let mut resp = [0u8; 256];
    let n = client.read(&mut resp).expect("read connect");
    assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));

    client.write_all(b"zero-rtt-socks5").expect("write payload");
    let mut echoed = [0u8; 32];
    let en = client.read(&mut echoed).expect("read payload");
    assert_eq!(&echoed[..en], b"zero-rtt-socks5");

    assert_eq!(idle_prewarmed_socket_count(&proxy), 0);
    assert!(prewarmed_upstream_hits() > hits_before);
    let users = observed_users.lock().expect("lock users").clone();
    assert_eq!(users.len(), 1);
    let expected_user = "user-country-CA-session-c9891fc92904";
    assert_eq!(
        users[0], expected_user,
        "expected per-request dynamic RFC 1929 credentials on pre-greeted socket"
    );

    shutdown.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(("127.0.0.1", proxy_port));
    stop_socks.store(true, Ordering::Relaxed);
    let _ = srv_join.join();
    let _ = socks_join.join();
}

/// Builds a synthetic TLS 1.3 `ClientHello` for `sni_host` and splits its handshake message
/// across 3 consecutive `0x16` TLS Handshake records (simulating PQ-TLS `X25519MLKEM768` record split).
fn build_three_record_fragmented_client_hello(sni_host: &str) -> Vec<u8> {
    let sni_bytes = sni_host.as_bytes();
    let sni_len = u16::try_from(sni_bytes.len()).expect("sni len");
    let server_name_list_len = sni_len + 3;
    let sni_ext_data_len = server_name_list_len + 2;

    // Pad with a dummy post-quantum key_share extension (0x0033) BEFORE SNI so SNI lands in record #3!
    let pq_dummy_len: u16 = 320;
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&pq_dummy_len.to_be_bytes());
    extensions.resize(extensions.len() + usize::from(pq_dummy_len), 0xA5);

    // SNI extension (0x0000)
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&sni_ext_data_len.to_be_bytes());
    extensions.extend_from_slice(&server_name_list_len.to_be_bytes());
    extensions.push(0x00); // host_name type
    extensions.extend_from_slice(&sni_len.to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    ch_body.extend_from_slice(&[0x11; 32]); // random
    ch_body.push(0x00); // session_id len 0
    ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len 2
    ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    let ext_total = u16::try_from(extensions.len()).expect("ext total");
    ch_body.extend_from_slice(&ext_total.to_be_bytes());
    ch_body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(4 + ch_body.len());
    handshake.push(0x01); // ClientHello
    let hs_len = u32::try_from(ch_body.len()).expect("hs len");
    handshake.push(((hs_len >> 16) & 0xFF) as u8);
    handshake.push(((hs_len >> 8) & 0xFF) as u8);
    handshake.push((hs_len & 0xFF) as u8);
    handshake.extend_from_slice(&ch_body);

    // Split `handshake` into 3 separate TLS 0x16 records: 120B, 180B, remainder
    let c1 = 120.min(handshake.len());
    let c2 = (c1 + 180).min(handshake.len());
    let chunks = [&handshake[..c1], &handshake[c1..c2], &handshake[c2..]];
    let mut wire = Vec::new();
    for part in chunks {
        wire.extend_from_slice(&[0x16, 0x03, 0x01]);
        wire.extend_from_slice(&u16::try_from(part.len()).expect("rec len").to_be_bytes());
        wire.extend_from_slice(part);
    }
    wire
}

#[test]
fn test_p1_multi_record_pq_tls_client_hello_sni_and_chromium_disable_quic() {
    let fragmented = build_three_record_fragmented_client_hello("pagead2.googlesyndication.com");
    assert_eq!(
        extract_tls_client_hello_sni(&fragmented).as_deref(),
        Some("pagead2.googlesyndication.com")
    );

    // Verify Chromium Playwright generators include `--disable-quic` against Alt-Svc HTTP/3 UDP leaks
    assert!(ScriptGenerator::playwright_py().contains("\"--disable-quic\""));
    assert!(ScriptGenerator::playwright_ts().contains("'--disable-quic'"));

    // Verify live zero-MITM CONNECT tunnel blocks a blacklisted SNI even when split across 3 TLS 0x16 records!
    let dir = TempWorkDir::new("pq_sni_tunnel");
    let service = make_file_service(&dir, ProxyRotationStrategy::RoundRobin);

    // Mock HTTP CONNECT upstream capturing whether payload was forwarded
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_port = upstream_listener.local_addr().expect("addr").port();
    upstream_listener
        .set_nonblocking(true)
        .expect("nonblocking");
    let forwarded_bytes = Arc::new(AtomicUsize::new(0));
    let fwd_clone = Arc::clone(&forwarded_bytes);
    let stop_up = Arc::new(AtomicBool::new(false));
    let stop_up_c = Arc::clone(&stop_up);
    let up_handle = thread::spawn(move || {
        while !stop_up_c.load(Ordering::Relaxed) {
            match upstream_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut hdr = [0u8; 512];
                    let _ = s.read(&mut hdr);
                    let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    let mut payload = [0u8; 1024];
                    if let Ok(n) = s.read(&mut payload) {
                        fwd_clone.fetch_add(n, Ordering::Relaxed);
                    }
                    break;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let up_proxy = parse_proxy(&format!("http://127.0.0.1:{upstream_port}"));
    service.add_proxy(up_proxy).expect("register up proxy");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_join, proxy_port) = server.start_background().expect("start proxy");

    // Connect by IP literal so pre-CONNECT domain rules pass, forcing zero-MITM post-CONNECT SNI peek
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect proxy");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    client
        .write_all(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
        .expect("send connect");
    let mut resp = [0u8; 256];
    let n = client.read(&mut resp).expect("read 200");
    assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));

    // Stream the 3 TLS records across separate writes to test incremental multi-record reassembly
    client.write_all(&fragmented[..90]).expect("chunk 1");
    thread::sleep(Duration::from_millis(15));
    client.write_all(&fragmented[90..]).expect("chunk 2");

    let mut eof_check = [0u8; 16];
    let read_after = client.read(&mut eof_check).unwrap_or(0);
    assert_eq!(
        read_after, 0,
        "blocked multi-record SNI tunnel must close immediately"
    );
    stop_up.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
    assert_eq!(
        forwarded_bytes.load(Ordering::Relaxed),
        0,
        "zero bytes of blocked multi-record ClientHello may leak upstream"
    );

    shutdown.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(("127.0.0.1", proxy_port));
    let _ = srv_join.join();
}

#[test]
fn test_p2_happy_eyeballs_hedged_dialing_rescues_stalled_primary() {
    let dir = TempWorkDir::new("hedged_dial");
    let service = make_file_service(&dir, ProxyRotationStrategy::P2cPeakEwma);

    // Primary accepts TCP immediately, then stalls 1,500ms before replying to CONNECT
    let slow_listener = TcpListener::bind("127.0.0.1:0").expect("bind slow");
    let slow_port = slow_listener.local_addr().expect("slow addr").port();
    let slow_handle = thread::spawn(move || {
        if let Ok((mut s, _)) = slow_listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            thread::sleep(Duration::from_millis(1500));
            let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        }
    });

    // Backup replies in 10ms with 200 Connection Established and echoes payload
    let fast_listener = TcpListener::bind("127.0.0.1:0").expect("bind fast");
    let fast_port = fast_listener.local_addr().expect("fast addr").port();
    let fast_handle = thread::spawn(move || {
        if let Ok((mut s, _)) = fast_listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let mut data = [0u8; 128];
            if let Ok(n) = s.read(&mut data) {
                if n > 0 {
                    let _ = s.write_all(&data[..n]);
                }
            }
        }
    });

    let mut p_slow = parse_proxy(&format!("http://127.0.0.1:{slow_port}"));
    p_slow.id = "primary-stalled".to_string();
    p_slow.pool_name = Some("static_ip".to_string());

    let mut p_fast = parse_proxy(&format!("http://127.0.0.1:{fast_port}"));
    p_fast.id = "backup-fast".to_string();
    p_fast.pool_name = Some("static_ip".to_string());

    service.add_proxy(p_slow.clone()).expect("add slow");
    service.add_proxy(p_fast).expect("add fast");
    // Seed 60ms Peak-EWMA on primary-stalled so hedge_delay clamps to minimum 250ms
    service.record_proxy_latency_us("primary-stalled", 60_000, true);
    assert_eq!(service.recommended_hedge_delay_ms(&p_slow), 250);

    let wins_before = hedged_dial_rescue_wins();
    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_join, proxy_port) = server.start_background().expect("start proxy");

    // Pin initial primary attempt to `primary-stalled` via `~id=primary-stalled`
    let auth_b64 = base64_encode(b"static_ip:x");
    let started = Instant::now();
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect proxy");
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .expect("timeout");
    let req = format!(
        "CONNECT muse.ai:443 HTTP/1.1\r\nHost: muse.ai:443\r\nProxy-Authorization: Basic {auth_b64}\r\nX-Proxy-Id: primary-stalled\r\n\r\n"
    );
    client.write_all(req.as_bytes()).expect("send connect");
    let mut resp = [0u8; 256];
    let n = client.read(&mut resp).expect("read resp");
    let elapsed = started.elapsed();
    assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));
    assert!(
        elapsed < Duration::from_millis(950),
        "Happy-Eyeballs hedge should rescue 1500ms primary stall in ~270ms, took {elapsed:?}"
    );

    client.write_all(b"hedged-ok").expect("write hedged");
    let mut echoed = [0u8; 32];
    let en = client.read(&mut echoed).expect("read hedged");
    assert_eq!(&echoed[..en], b"hedged-ok");
    assert!(
        hedged_dial_rescue_wins() > wins_before,
        "expected hedged_dial_rescue_wins counter to increment"
    );

    shutdown.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(("127.0.0.1", proxy_port));
    let _ = srv_join.join();
    let _ = fast_handle.join();
    let _ = slow_handle.join();
}

#[test]
fn test_v1_68_1_explicit_proxy_port_exits_nonzero_on_bind_conflict_and_stdio_skips_bind() {
    use std::io::{BufRead, Write};
    use std::net::TcpListener;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_proxy-guard");
    let temp_dir = std::env::temp_dir().join(format!("pg_v1681_bind_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(temp_dir.join(".state")).expect("mkdir");

    let occupied_v4_any = TcpListener::bind("0.0.0.0:0").expect("bind 0.0.0.0:0");
    let occupied_port = occupied_v4_any.local_addr().expect("addr").port();
    let _occupied_loopback = TcpListener::bind(("127.0.0.1", occupied_port)).ok();

    let mut daemon_child = Command::new(bin)
        .arg("--proxy-port")
        .arg(occupied_port.to_string())
        .env("PROXY_GUARD_BASE_DIR", &temp_dir)
        .env_remove("PROXY_GUARD_DB_PATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --proxy-port child");

    let status = daemon_child.wait().expect("wait --proxy-port child");
    assert!(
        !status.success(),
        "Explicit --proxy-port must exit non-zero on bind conflict so systemd retries"
    );
    drop(occupied_v4_any);
    drop(_occupied_loopback);

    let probe_listener = TcpListener::bind("127.0.0.1:0").expect("pick free port");
    let free_port = probe_listener.local_addr().expect("addr").port();
    drop(probe_listener);

    std::fs::write(
        temp_dir.join("config.json"),
        format!(r#"{{"proxy_listener_port":{free_port}}}"#),
    )
    .expect("write config.json");

    let mut stdio_child = Command::new(bin)
        .env("PROXY_GUARD_BASE_DIR", &temp_dir)
        .env_remove("PROXY_GUARD_DB_PATH")
        .env_remove("PROXY_GUARD_PROXY_PORT")
        .env_remove("PROXY_GUARD_STDIO_AUTO_BIND")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stdio-stream worker");

    {
        let child_in = stdio_child.stdin.as_mut().expect("child stdin");
        child_in
            .write_all(b"{\"method\":\"GET\",\"path\":\"/custom/proxy-guard/config\"}\n")
            .expect("write rpc request");
        child_in.flush().expect("flush rpc");
    }

    let mut out_reader = std::io::BufReader::new(stdio_child.stdout.take().expect("child stdout"));
    let mut resp_line = String::new();
    out_reader
        .read_line(&mut resp_line)
        .expect("read rpc response");
    let rpc_val: serde_json::Value =
        serde_json::from_str(&resp_line).expect("parse stdio rpc envelope");
    let body_str = rpc_val["body"].as_str().expect("rpc body string");
    let body_val: serde_json::Value = serde_json::from_str(body_str).expect("parse config body");
    assert_eq!(
        body_val["proxy_listener_port"].as_u64(),
        Some(u64::from(free_port)),
        "stdio-stream worker must preserve proxy_listener_port metadata"
    );

    let daemon_can_bind = TcpListener::bind(("127.0.0.1", free_port));
    assert!(
        daemon_can_bind.is_ok(),
        "stdio-stream worker must NOT auto-bind/steal proxy_listener_port {free_port}"
    );
    drop(daemon_can_bind);

    drop(stdio_child.stdin.take());
    let stdio_status = stdio_child.wait().expect("wait stdio worker");
    assert!(stdio_status.success());
    let _ = std::fs::remove_dir_all(&temp_dir);
}
