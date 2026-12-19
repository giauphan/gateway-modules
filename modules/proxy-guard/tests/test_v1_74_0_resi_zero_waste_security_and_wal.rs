//! Multi-Layer Paid-RESI Zero-Waste, Pre-CONNECT/QUIC Guard & RFC 9112 Smuggling Suite (`v1.74.0`).
//! Covers `T1` (Paid-RESI single-leg dial & 0 pre-warm vs `static_ip` Happy-Eyeballs hedge),
//! `T2` (pre-CONNECT 0-byte RESI block + SOCKS5 `UDP:443` QUIC drop), and `T5` (RFC 9112 smuggling + truncated chunked non-caching).

use proxy_guard::domain::{DefaultRoute, ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::http_cache::{CacheLookup, HttpResponseCache};
use proxy_guard::ports::{ProxyPoolManagementPort, RuleManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::hedged_dial::hedged_dial_rescue_wins;
use proxy_guard::proxy_server::upstream_pool::{
    idle_prewarmed_socket_count, should_background_prewarm_proxy,
};
use proxy_guard::proxy_server::utils::{base64_encode, has_ambiguous_http_framing};
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!("pg_v1740_{tag}_{}_{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join(".state")).expect("mkdir temp");
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_proxy(url: &str, name: &str, pool: &str, tags: &[&str]) -> UpstreamProxy {
    let tag_vec = tags.iter().map(|s| (*s).to_string()).collect();
    let mut px = UpstreamProxy::parse(url, Some(name), Some("US"), Some(tag_vec)).expect("parse");
    px.pool_name = Some(pool.to_string());
    px
}

fn spawn_delayed_connect_upstream(
    tag: &'static str,
    delay_ms: u64,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock connect");
    let port = listener.local_addr().expect("local addr").port();
    let _ = listener.set_nonblocking(true);
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if let Ok((mut sock, _)) = listener.accept() {
                let (hits_cl, stop_cl) = (Arc::clone(&hits), Arc::clone(&stop));
                thread::spawn(move || {
                    hits_cl.fetch_add(1, Ordering::Relaxed);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut buf = [0u8; 1024];
                    let Ok(n) = sock.read(&mut buf) else {
                        return;
                    };
                    if delay_ms > 0 {
                        let deadline = Instant::now() + Duration::from_millis(delay_ms);
                        while Instant::now() < deadline && !stop_cl.load(Ordering::Relaxed) {
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("CONNECT ") {
                        let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        let _ = sock.flush();
                        let mut pbuf = [0u8; 64];
                        if let Ok(pn) = sock.read(&mut pbuf) {
                            if pn > 0 {
                                let out = format!("{tag}:{}", String::from_utf8_lossy(&pbuf[..pn]));
                                let _ = sock.write_all(out.as_bytes()).and_then(|()| sock.flush());
                            }
                        }
                    } else if req.starts_with("GET ") {
                        let _ = sock.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nCache-Control: public, max-age=86400\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello",
                        );
                        let _ = sock.flush();
                    }
                });
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });
    (port, handle)
}

fn read_http_head(stream: &mut TcpStream) -> String {
    let mut out = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while out.len() < 4096 {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                out.push(byte[0]);
                if out.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn test_v1740_t1_paid_resi_disables_dual_leg_hedge_and_prewarm_while_static_ip_hedges() {
    let paid_bifrost = make_proxy(
        "http://resi.eco_u1-country-us-session-s1-ttl-300:pw@127.0.0.1:19521",
        "bifrost-paid",
        "residential",
        &["residential", "bifrostnetwork"],
    );
    let bridge_mihomo = make_proxy(
        "http://127.0.0.1:17890",
        "mihomo:US-Home",
        "residential",
        &["residential", "bridge_resi"],
    );
    let static_isp = make_proxy(
        "http://u:p@127.0.0.1:18080",
        "windscribe-us",
        "static_ip",
        &["static_ip"],
    );

    assert!(paid_bifrost.is_paid_metered_resi());
    assert!(!should_background_prewarm_proxy(&paid_bifrost));
    assert!(!bridge_mihomo.is_paid_metered_resi());
    assert!(should_background_prewarm_proxy(&bridge_mihomo));
    assert!(!static_isp.is_paid_metered_resi());
    assert!(should_background_prewarm_proxy(&static_isp));

    let dir = TempDirGuard::new("t1_hedge_resi");
    let storage = Arc::new(FileStorageAdapter::new(&dir.0));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));
    service
        .set_default_route(DefaultRoute::ForwardUpstream)
        .unwrap();
    service.add_whitelist_domain("muse.ai").unwrap();
    service
        .set_resi_allowed_providers(vec!["muse".to_string()])
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let (resi_p_hits, resi_b_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (resi_p_port, th_rp) = spawn_delayed_connect_upstream(
        "RESI_PRIMARY",
        820,
        Arc::clone(&resi_p_hits),
        Arc::clone(&stop),
    );
    let (resi_b_port, th_rb) = spawn_delayed_connect_upstream(
        "RESI_BACKUP",
        10,
        Arc::clone(&resi_b_hits),
        Arc::clone(&stop),
    );

    let rp1 = make_proxy(
        &format!("http://resi.eco_u1-country-us-session-a1-ttl-300:pw@127.0.0.1:{resi_p_port}"),
        "bifrost-1",
        "residential",
        &["residential"],
    );
    let rp2 = make_proxy(
        &format!("http://resi.eco_u1-country-us-session-b2-ttl-300:pw@127.0.0.1:{resi_b_port}"),
        "bifrost-2",
        "residential",
        &["residential"],
    );
    service.add_proxy(rp1.clone()).unwrap();
    service.add_proxy(rp2).unwrap();

    let (st_p_hits, st_b_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (st_p_port, th_sp) = spawn_delayed_connect_upstream(
        "STATIC_SLOW",
        1400,
        Arc::clone(&st_p_hits),
        Arc::clone(&stop),
    );
    let (st_b_port, th_sb) = spawn_delayed_connect_upstream(
        "STATIC_FAST",
        15,
        Arc::clone(&st_b_hits),
        Arc::clone(&stop),
    );
    service
        .add_proxy(make_proxy(
            &format!("http://st1:pw@127.0.0.1:{st_p_port}"),
            "static-1",
            "static_ip",
            &["static_ip"],
        ))
        .unwrap();
    service
        .add_proxy(make_proxy(
            &format!("http://st2:pw@127.0.0.1:{st_b_port}"),
            "static-2",
            "static_ip",
            &["static_ip"],
        ))
        .unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_th, listen_port) = server.start_background().unwrap();
    thread::sleep(Duration::from_millis(30));

    let auth_resi = base64_encode(b"residential~US~rr~prov-muse:x");
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let req = format!(
            "CONNECT muse.ai:443 HTTP/1.1\r\nHost: muse.ai:443\r\nProxy-Authorization: Basic {auth_resi}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        assert!(read_http_head(&mut c).starts_with("HTTP/1.1 200"));
        c.write_all(b"ok").unwrap();
        let mut echo = [0u8; 64];
        let n = c.read(&mut echo).unwrap();
        assert_eq!(&echo[..n], b"RESI_PRIMARY:ok");
    }
    thread::sleep(Duration::from_millis(60));
    assert_eq!(resi_p_hits.load(Ordering::Relaxed), 1);
    assert_eq!(resi_b_hits.load(Ordering::Relaxed), 0);
    assert_eq!(idle_prewarmed_socket_count(&rp1), 0);

    let wins_before = hedged_dial_rescue_wins();
    let auth_static = base64_encode(b"static_ip~US~rr:x");
    let started = Instant::now();
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let req = format!(
            "CONNECT muse.ai:443 HTTP/1.1\r\nHost: muse.ai:443\r\nProxy-Authorization: Basic {auth_static}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        assert!(read_http_head(&mut c).starts_with("HTTP/1.1 200"));
        c.write_all(b"go").unwrap();
        let mut echo = [0u8; 64];
        let n = c.read(&mut echo).unwrap();
        assert_eq!(&echo[..n], b"STATIC_FAST:go");
    }
    assert!(started.elapsed() < Duration::from_millis(1250));
    assert!(hedged_dial_rescue_wins() > wins_before);
    assert_eq!(st_b_hits.load(Ordering::Relaxed), 1);

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = (th_rp.join(), th_rb.join(), th_sp.join(), th_sb.join());
}

#[test]
fn test_v1740_t2_t5_preconnect_zero_byte_block_socks5_quic_drop_and_rfc9112_smuggling() {
    for (raw, expected) in [
        (
            &b"POST http://muse.ai/api HTTP/1.1\r\nHost: muse.ai\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            Some("ambiguous-cl-te-framing"),
        ),
        (
            &b"POST http://muse.ai/api HTTP/1.1\r\nHost: muse.ai\r\nContent-Length: 4\r\nContent-Length: 9\r\n\r\n"[..],
            Some("conflicting-content-length"),
        ),
        (
            &b"GET http://muse.ai/ HTTP/1.1\r\nHost: muse.ai\r\nTransfer-Encoding : chunked\r\n\r\n"[..],
            Some("invalid-header-name-whitespace"),
        ),
        (
            &b"GET http://muse.ai/ HTTP/1.1\r\nHost: muse.ai\r\nX-Test: a\r\n b\r\n\r\n"[..],
            Some("obs-fold-header-rejected"),
        ),
        (
            &b"GET http://muse.ai/ HTTP/1.1\r\nHost: muse.ai\r\nContent-Length: 0\r\n\r\n"[..],
            None,
        ),
    ] {
        assert_eq!(has_ambiguous_http_framing(raw), expected);
    }

    let dir = TempDirGuard::new("t2_t5_security");
    let storage = Arc::new(FileStorageAdapter::new(&dir.0));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));
    service
        .set_default_route(DefaultRoute::ForwardUpstream)
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let resi_accepts = Arc::new(AtomicUsize::new(0));
    let (up_port, up_th) = spawn_delayed_connect_upstream(
        "UPSTREAM_SHOULD_NOT_HIT",
        0,
        Arc::clone(&resi_accepts),
        Arc::clone(&stop),
    );
    service
        .add_proxy(make_proxy(
            &format!("socks5://resi.eco_u1-country-us-session-q1-ttl-300:pw@127.0.0.1:{up_port}"),
            "bifrost-s5",
            "residential",
            &["residential"],
        ))
        .unwrap();

    let static_accepts = Arc::new(AtomicUsize::new(0));
    let (st_port, st_th) = spawn_delayed_connect_upstream(
        "STATIC_TRUNCATED_HTTP",
        0,
        Arc::clone(&static_accepts),
        Arc::clone(&stop),
    );
    service
        .add_proxy(make_proxy(
            &format!("http://127.0.0.1:{st_port}"),
            "static-http",
            "static_ip",
            &["static_ip"],
        ))
        .unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_th, port) = server.start_background().unwrap();
    thread::sleep(Duration::from_millis(30));

    let auth = base64_encode(b"residential~US~q1:x");
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "CONNECT edge-chat.facebook.com:443 HTTP/1.1\r\nHost: edge-chat.facebook.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        assert!(read_http_head(&mut c).starts_with("HTTP/1.1 403"));
    }
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let smuggled = format!(
            "POST http://muse.ai/login HTTP/1.1\r\nHost: muse.ai\r\nProxy-Authorization: Basic {auth}\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG"
        );
        c.write_all(smuggled.as_bytes()).unwrap();
        let head = read_http_head(&mut c);
        assert!(head.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(head.contains("ambiguous-cl-te-framing"));
    }
    {
        let mut ctrl = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        ctrl.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x02]);
        let uname = b"residential~US~q1";
        let mut auth_pkt = vec![0x01, uname.len() as u8];
        auth_pkt.extend_from_slice(uname);
        auth_pkt.extend_from_slice(&[0x01, b'x']);
        ctrl.write_all(&auth_pkt).unwrap();
        let mut arep = [0u8; 2];
        ctrl.read_exact(&mut arep).unwrap();
        assert_eq!(arep, [0x01, 0x00]);

        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut urep = [0u8; 10];
        ctrl.read_exact(&mut urep).unwrap();
        assert_eq!(urep[1], 0x00);
        let relay_addr = SocketAddr::from((
            Ipv4Addr::new(urep[4], urep[5], urep[6], urep[7]),
            u16::from_be_bytes([urep[8], urep[9]]),
        ));

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let host = b"muse.ai";
        let mut pkt = vec![0x00, 0x00, 0x00, 0x03, host.len() as u8];
        pkt.extend_from_slice(host);
        pkt.extend_from_slice(&443u16.to_be_bytes());
        pkt.extend_from_slice(&[
            0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 2, 3, 4, 5,
        ]);
        udp.send_to(&pkt, relay_addr).unwrap();
        thread::sleep(Duration::from_millis(120));
        drop(ctrl);
    }
    assert_eq!(resi_accepts.load(Ordering::Relaxed), 0);

    let auth_st = base64_encode(b"static_ip~US~s1:x");
    let target_url = "http://cdn.jsdelivr.net/npm/app.min.js";
    let req_raw = format!(
        "GET {target_url} HTTP/1.1\r\nHost: cdn.jsdelivr.net\r\nProxy-Authorization: Basic {auth_st}\r\nConnection: close\r\n\r\n"
    );
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c.write_all(req_raw.as_bytes()).unwrap();
        let mut drain = Vec::new();
        let _ = c.read_to_end(&mut drain);
    }
    let cache_key = HttpResponseCache::cache_key_for_request("GET", target_url, req_raw.as_bytes());
    assert!(matches!(
        service.http_cache().lookup(&cache_key),
        CacheLookup::Miss
    ));

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = (up_th.join(), st_th.join());
}
