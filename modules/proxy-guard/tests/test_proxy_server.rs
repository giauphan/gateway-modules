use proxy_guard::domain::{DefaultRoute, ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::http_cache::HttpCacheConfig;
use proxy_guard::ports::{MetricsPort, ProxyPoolManagementPort, RuleManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::{FileStorageAdapter, GatewaySqliteStorage};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

struct TestWorkspace {
    path: PathBuf,
}

impl TestWorkspace {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let _ = std::fs::create_dir_all(&path);
        Self { path }
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn read_full_response(client: &mut TcpStream) -> String {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 512];
    let mut content_length = None;
    let mut header_end = None;

    while buf.len() < 16384 {
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hend = pos + 4;
                        header_end = Some(hend);
                        if let Ok(hdr_str) = std::str::from_utf8(&buf[..hend]) {
                            for line in hdr_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_length = v.trim().parse::<usize>().ok();
                                    }
                                }
                            }
                        }
                    }
                }

                if let (Some(hend), Some(clen)) = (header_end, content_length) {
                    if buf.len() >= hend + clen {
                        break;
                    }
                }
            }
        }
    }

    String::from_utf8_lossy(&buf).to_string()
}

#[test]
fn test_proxy_server_intercepts_http_and_https_connect() {
    let workspace = TestWorkspace::new("pg_srv_test");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Bind to port 0 for OS-assigned ephemeral port
    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("Failed to start proxy");

    thread::sleep(Duration::from_millis(50));

    // 1. Test Plain HTTP interception of Google Analytics
    {
        let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}"))
            .expect("Failed to connect to proxy for HTTP test");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("Failed to set read timeout on HTTP client stream");
        client
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("Failed to set write timeout on HTTP client stream");

        let req = "GET http://www.google-analytics.com/analytics.js HTTP/1.1\r\nHost: www.google-analytics.com\r\n\r\n";
        client
            .write_all(req.as_bytes())
            .expect("HTTP request write timed out or failed");

        let resp_str = read_full_response(&mut client);

        assert!(resp_str.contains("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("application/javascript"));
        assert!(resp_str.contains("dataLayer"));
    }

    // 2. Test HTTPS CONNECT interception of Facebook Pixel
    {
        let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}"))
            .expect("Failed to connect to proxy for CONNECT test");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("Failed to set read timeout on CONNECT client stream");
        client
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("Failed to set write timeout on CONNECT client stream");

        let req =
            "CONNECT connect.facebook.net:443 HTTP/1.1\r\nHost: connect.facebook.net:443\r\n\r\n";
        client
            .write_all(req.as_bytes())
            .expect("CONNECT request write timed out or failed");

        let resp_str = read_full_response(&mut client);

        // Must fail closed with 403 Forbidden! Zero bytes forwarded!
        assert!(resp_str.contains("HTTP/1.1 403 Forbidden"));
        assert!(resp_str.contains("Blocked by Proxy Guard"));
    }

    // Signal shutdown
    shutdown.store(true, Ordering::Relaxed);
}

#[test]
fn test_proxy_server_blocks_direct_ssrf() {
    let workspace = TestWorkspace::new("pg_ssrf_test");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Bind to port 0 for OS-assigned ephemeral port
    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("Failed to start proxy");

    thread::sleep(Duration::from_millis(50));

    // Client requests cloud instance metadata or loopback directly without an upstream proxy
    let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}"))
        .expect("Failed to connect to proxy for SSRF test");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("Failed to set read timeout");
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("Failed to set write timeout");

    let req =
        "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n";
    client.write_all(req.as_bytes()).expect("Write failed");

    let resp_str = read_full_response(&mut client);

    // Must return 502 Bad Gateway because direct SSRF connection is blocked by try_connect_target_socket
    assert!(resp_str.contains("HTTP/1.1 502 Bad Gateway"));

    shutdown.store(true, Ordering::Relaxed);
}

#[test]
fn test_proxy_server_origin_form_request() {
    let workspace = TestWorkspace::new("pg_orig_test");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Bind to port 0 for OS-assigned ephemeral port
    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("Failed to start proxy");

    thread::sleep(Duration::from_millis(50));

    let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}"))
        .expect("Failed to connect to proxy for origin form test");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("Failed to set read timeout");
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("Failed to set write timeout");

    // Origin-form request target: /analytics.js with Host header
    let req = "GET /analytics.js HTTP/1.1\r\nHost: www.google-analytics.com\r\n\r\n";
    client.write_all(req.as_bytes()).expect("Write failed");

    let resp_str = read_full_response(&mut client);

    // Origin-form was reconstructed to http://www.google-analytics.com/analytics.js and mocked!
    assert!(resp_str.contains("HTTP/1.1 200 OK"));
    assert!(resp_str.contains("application/javascript"));
    assert!(
        resp_str.contains("dataLayer"),
        "Mock body must contain dataLayer stub"
    );

    shutdown.store(true, Ordering::Relaxed);
}

#[test]
fn test_rejected_connect_makes_zero_upstream_connections() {
    let workspace = TestWorkspace::new("pg_connect_reject_zero");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Mock upstream proxy listener that counts every TCP accept
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let upstream_port = upstream_listener.local_addr().expect("addr").port();
    let _ = upstream_listener.set_nonblocking(true);
    let upstream_accepts = Arc::new(AtomicUsize::new(0));
    let upstream_stop = Arc::new(AtomicBool::new(false));

    let accepts_clone = Arc::clone(&upstream_accepts);
    let stop_clone = Arc::clone(&upstream_stop);
    let upstream_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if upstream_listener.accept().is_ok() {
                accepts_clone.fetch_add(1, Ordering::Relaxed);
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let upstream_url = format!("http://127.0.0.1:{upstream_port}");
    service
        .add_proxy(
            UpstreamProxy::parse(&upstream_url, Some("mock-up"), Some("US"), None).expect("parse"),
        )
        .expect("add proxy");

    let server = ProxyServer::new(0, Some(upstream_url), Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    client
        .write_all(b"CONNECT www.google-analytics.com:443 HTTP/1.1\r\nHost: www.google-analytics.com:443\r\n\r\n")
        .expect("write");

    let resp = read_full_response(&mut client);
    assert!(resp.contains("HTTP/1.1 403 Forbidden"));
    assert_eq!(
        upstream_accepts.load(Ordering::Relaxed),
        0,
        "Rejected CONNECT must open 0 upstream connections"
    );
    let metrics = service.get_metrics();
    assert_eq!(metrics.blocked_requests, 1);
    assert_eq!(metrics.bytes_tx, 0);
    assert_eq!(metrics.bytes_rx, 0);

    shutdown.store(true, Ordering::Relaxed);
    upstream_stop.store(true, Ordering::Relaxed);
    let _ = upstream_thread.join();
}

#[test]
fn test_direct_split_route_enforces_ssrf_on_loopback_and_private_ips() {
    let workspace = TestWorkspace::new("pg_direct_ssrf");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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
        .set_default_route(DefaultRoute::Direct)
        .expect("set direct");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    for target in ["127.0.0.1:80", "10.0.0.1:443", "169.254.169.254:80"] {
        let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        client.write_all(req.as_bytes()).expect("write");
        let resp = read_full_response(&mut client);
        assert!(
            resp.contains("HTTP/1.1 502 Bad Gateway"),
            "SSRF target {target} must be blocked on Direct route, got: {resp}"
        );
    }

    shutdown.store(true, Ordering::Relaxed);
}

#[test]
fn test_http_response_cache_hits_and_mandatory_bypasses() {
    let workspace = TestWorkspace::new("pg_http_cache_test");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    service.configure_cache(HttpCacheConfig {
        enabled: true,
        max_entries: 64,
        max_body_bytes: 65536,
        default_ttl_secs: 120,
        ..Default::default()
    });

    // Mock upstream HTTP proxy that serves a 200 OK JSON body and counts every hit
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let upstream_port = upstream_listener.local_addr().expect("addr").port();
    let _ = upstream_listener.set_nonblocking(true);
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_stop = Arc::new(AtomicBool::new(false));

    let hits_clone = Arc::clone(&upstream_hits);
    let stop_clone = Arc::clone(&upstream_stop);
    let upstream_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = upstream_listener.accept() {
                let count = hits_clone.fetch_add(1, Ordering::Relaxed) + 1;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf);
                let body = format!("{{\"schools\":[\"MIT\"],\"hit\":{count}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=120\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let upstream_url = format!("http://127.0.0.1:{upstream_port}");
    service
        .add_proxy(
            UpstreamProxy::parse(&upstream_url, Some("mock-up"), Some("US"), None).expect("parse"),
        )
        .expect("add proxy");

    let server = ProxyServer::new(0, Some(upstream_url), Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    let send_req = |raw: &str| -> String {
        let mut c = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        c.write_all(raw.as_bytes()).expect("write");
        read_full_response(&mut c)
    };

    // 1. First GET -> miss -> upstream hit #1
    let r1 = send_req("GET http://orgsearch.example.com/schools?q=mit HTTP/1.1\r\nHost: orgsearch.example.com\r\n\r\n");
    assert!(r1.contains("\"hit\":1"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);

    // 2. Second identical GET -> cache HIT -> upstream STILL 1!
    let r2 = send_req("GET http://orgsearch.example.com/schools?q=mit HTTP/1.1\r\nHost: orgsearch.example.com\r\n\r\n");
    assert!(r2.contains("\"hit\":1"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);

    // 3. GET with Cookie -> MUST bypass cache -> upstream hit #2
    let r3 = send_req("GET http://orgsearch.example.com/schools?q=mit HTTP/1.1\r\nHost: orgsearch.example.com\r\nCookie: sid=secret\r\n\r\n");
    assert!(r3.contains("\"hit\":2"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 2);

    // 4. GET with Authorization -> MUST bypass cache -> upstream hit #3
    let r4 = send_req("GET http://orgsearch.example.com/schools?q=mit HTTP/1.1\r\nHost: orgsearch.example.com\r\nAuthorization: Bearer tok123\r\n\r\n");
    assert!(r4.contains("\"hit\":3"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 3);

    // 5. POST -> MUST bypass cache -> upstream hit #4
    let r5 = send_req("POST http://orgsearch.example.com/schools?q=mit HTTP/1.1\r\nHost: orgsearch.example.com\r\nContent-Length: 2\r\n\r\n{}");
    assert!(r5.contains("\"hit\":4"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 4);

    // 6. Sensitive path (/login) -> MUST bypass cache -> upstream hit #5 & #6
    let _ = send_req("GET http://orgsearch.example.com/api/login HTTP/1.1\r\nHost: orgsearch.example.com\r\n\r\n");
    let _ = send_req("GET http://orgsearch.example.com/api/login HTTP/1.1\r\nHost: orgsearch.example.com\r\n\r\n");
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 6);

    let metrics = service.get_metrics();
    assert_eq!(metrics.cache_hits, 1);
    assert_eq!(metrics.cache_misses, 1);
    assert!(metrics.cache_bytes_saved > 0);

    shutdown.store(true, Ordering::Relaxed);
    upstream_stop.store(true, Ordering::Relaxed);
    let _ = upstream_thread.join();
}

#[test]
fn test_connect_automatically_fails_over_on_upstream_407() {
    let workspace = TestWorkspace::new("pg_connect_407_failover");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Upstream #1: always returns HTTP 407 Proxy Authentication Required
    let bad_listener = TcpListener::bind("127.0.0.1:0").expect("bind 407 mock");
    let bad_port = bad_listener.local_addr().expect("bad addr").port();
    let _ = bad_listener.set_nonblocking(true);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bad = Arc::clone(&stop_flag);
    let bad_thread = thread::spawn(move || {
        while !stop_bad.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = bad_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                );
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    // Upstream #2: returns HTTP 200 Connection Established and echoes payload
    let good_listener = TcpListener::bind("127.0.0.1:0").expect("bind 200 mock");
    let good_port = good_listener.local_addr().expect("good addr").port();
    let _ = good_listener.set_nonblocking(true);
    let stop_good = Arc::clone(&stop_flag);
    let good_thread = thread::spawn(move || {
        while !stop_good.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = good_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://customer-resi_dead:p1@127.0.0.1:{bad_port}"),
                Some("dead-407"),
                Some("JP"),
                None,
            )
            .expect("parse bad"),
        )
        .expect("add bad");
    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://user-dc_good:p2@127.0.0.1:{good_port}"),
                Some("good-200"),
                Some("JP"),
                None,
            )
            .expect("parse good"),
        )
        .expect("add good");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    client
        .write_all(b"CONNECT services.domain.example:443 HTTP/1.1\r\nHost: services.domain.example:443\r\nX-Proxy-Country: JP\r\n\r\n")
        .expect("write");

    let resp = read_full_response(&mut client);
    assert!(
        resp.contains("HTTP/1.1 200 Connection Established"),
        "CONNECT must automatically fail over from 407 proxy to healthy backup proxy, got: {resp}"
    );

    // Dead 407 proxy must be immediately quarantined (failure_count >= 3)
    let dead = service
        .list_proxies()
        .into_iter()
        .find(|p| p.port == bad_port)
        .expect("dead proxy entry");
    assert!(
        dead.failure_count >= 3,
        "HTTP 407 proxy must be quarantined immediately, got failure_count={}",
        dead.failure_count
    );

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = bad_thread.join();
    let _ = good_thread.join();
}

#[test]
fn test_v1_15_6_407_quarantine_cache_avoids_subsequent_dials() {
    let workspace = TestWorkspace::new("pg_407_quarantine_cache");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Only proxy in the pool returns HTTP 407 and counts every TCP accept
    let bad_listener = TcpListener::bind("127.0.0.1:0").expect("bind 407 mock");
    let bad_port = bad_listener.local_addr().expect("bad addr").port();
    let _ = bad_listener.set_nonblocking(true);
    let bad_accepts = Arc::new(AtomicUsize::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let accepts_clone = Arc::clone(&bad_accepts);
    let stop_clone = Arc::clone(&stop_flag);
    let bad_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = bad_listener.accept() {
                accepts_clone.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                );
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let bad_url = format!("http://customer-resi_dead:p1@127.0.0.1:{bad_port}");
    service
        .add_proxy(
            UpstreamProxy::parse(&bad_url, Some("dead-407"), Some("JP"), None).expect("parse"),
        )
        .expect("add bad");

    let server = ProxyServer::new(0, Some(bad_url.clone()), Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    // Send 4 consecutive CONNECT requests -> ONLY the 1st request should touch the 407 proxy!
    // Requests 2, 3, 4 must hit the 407 quarantine cache and fail fast with 0 TCP dials!
    for _ in 0..4 {
        let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(b"CONNECT services.domain.example:443 HTTP/1.1\r\nHost: services.domain.example:443\r\nX-Proxy-Country: JP\r\n\r\n")
            .expect("write");
        let resp = read_full_response(&mut client);
        assert!(resp.contains("HTTP/1.1 502 Bad Gateway"));
    }

    assert_eq!(
        bad_accepts.load(Ordering::Relaxed),
        1,
        "407 quarantine cache must prevent redialing a dead 407 proxy on subsequent requests"
    );

    // Updating/re-adding the proxy clears the 407 quarantine cache immediately
    service
        .add_proxy(
            UpstreamProxy::parse(&bad_url, Some("refilled"), Some("JP"), None).expect("parse"),
        )
        .expect("re-add");
    assert!(
        service
            .list_proxies()
            .into_iter()
            .all(|p| p.quarantined_until_epoch_secs.is_none()),
        "Re-adding proxy with refreshed credentials must clear 407 quarantine"
    );

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = bad_thread.join();
}

#[test]
fn test_v1_25_0_live_proxy_test_endpoint_ssrf_407_and_mcp() {
    let workspace = TestWorkspace::new("pg_live_proxy_test");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Mock HTTP proxy #1: returns 200 OK with exit IP JSON
    let ok_listener = TcpListener::bind("127.0.0.1:0").expect("bind ok mock");
    let ok_port = ok_listener.local_addr().expect("ok addr").port();
    let _ = ok_listener.set_nonblocking(true);

    // Mock HTTP proxy #2: returns 407 Proxy Authentication Required
    let auth_listener = TcpListener::bind("127.0.0.1:0").expect("bind 407 mock");
    let auth_port = auth_listener.local_addr().expect("407 addr").port();
    let _ = auth_listener.set_nonblocking(true);

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_ok = Arc::clone(&stop_flag);
    let ok_thread = thread::spawn(move || {
        while !stop_ok.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = ok_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let body = r#"{"ip":"198.51.100.77"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let stop_auth = Arc::clone(&stop_flag);
    let auth_thread = thread::spawn(move || {
        while !stop_auth.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = auth_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let ok_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://user1:secret1@127.0.0.1:{ok_port}"),
                Some("ok-proxy"),
                Some("US"),
                None,
            )
            .expect("parse ok"),
        )
        .expect("add ok");
    let auth_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://baduser:badpass@127.0.0.1:{auth_port}"),
                Some("auth-407-proxy"),
                Some("US"),
                None,
            )
            .expect("parse 407"),
        )
        .expect("add 407");

    // 1. POST /proxies/test by ID -> 200 OK, exit_ip parsed, credentials masked, health recorded
    let test_ok_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test",
            "body": {
                "id": ok_id,
                "target_url": "http://93.184.216.34/ip",
                "timeout_secs": 3
            }
        }),
        &service,
    );
    assert_eq!(test_ok_resp["status"], 200);
    let ok_body_str = test_ok_resp["body"].as_str().unwrap_or("{}");
    assert!(
        !ok_body_str.contains("secret1"),
        "Password must never leak in /proxies/test response"
    );
    let ok_json: serde_json::Value = serde_json::from_str(ok_body_str).expect("json");
    assert_eq!(ok_json["status"], "ok");
    assert_eq!(ok_json["result"]["ok"], true);
    assert_eq!(ok_json["result"]["http_status"], 200);
    assert_eq!(ok_json["result"]["exit_ip"], "198.51.100.77");
    let ok_proxy = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == ok_id)
        .expect("ok proxy");
    assert_eq!(ok_proxy.success_count, 1);

    // 2. POST /proxies/test on 407 proxy -> reports auth_error=true and quarantines proxy
    let test_407_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/test",
            "body": {
                "id": auth_id,
                "target_url": "http://93.184.216.34/ip",
                "timeout_secs": 3
            }
        }),
        &service,
    );
    assert_eq!(test_407_resp["status"], 200);
    let auth_json: serde_json::Value =
        serde_json::from_str(test_407_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(auth_json["status"], "error");
    assert_eq!(auth_json["result"]["ok"], false);
    assert_eq!(auth_json["result"]["http_status"], 407);
    assert_eq!(auth_json["result"]["auth_error"], true);
    let auth_proxy = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == auth_id)
        .expect("407 proxy");
    assert!(auth_proxy.quarantined_until_epoch_secs.is_some());

    // 3. SSRF protection rejects private/loopback/metadata target_url with 400
    for blocked in [
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost/secret",
    ] {
        let ssrf_resp = proxy_guard::handlers::handle_request(
            serde_json::json!({
                "method": "POST",
                "path": "/proxies/test",
                "body": { "id": ok_id, "target_url": blocked }
            }),
            &service,
        );
        assert_eq!(
            ssrf_resp["status"], 400,
            "SSRF target '{blocked}' must be rejected with 400"
        );
    }

    // 4. MCP tool proxy-guard__test_proxy works with ad-hoc curl -x URL
    let mcp_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__test_proxy",
                "arguments": {
                    "url": format!("curl -x http://user1:secret1@127.0.0.1:{ok_port}"),
                    "target_url": "http://93.184.216.34/ip",
                    "timeout_secs": 3
                }
            }
        }),
        &service,
    );
    assert_eq!(mcp_resp["status"], 200);
    let mcp_text = mcp_resp["body"].as_str().unwrap_or("");
    assert!(mcp_text.contains("198.51.100.77"));

    // 5. HTTP 407 on a non-residential proxy whose username ends with `-cc-us` surfaces actionable hint
    let cc_407_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/test",
            "body": {
                "url": format!("http://surfshark_user_01-cc-us:bad@127.0.0.1:{auth_port}"),
                "target_url": "http://93.184.216.34/ip",
                "timeout_secs": 3
            }
        }),
        &service,
    );
    assert_eq!(cc_407_resp["status"], 200);
    let cc_407_json: serde_json::Value =
        serde_json::from_str(cc_407_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(cc_407_json["result"]["http_status"], 407);
    let err_msg = cc_407_json["result"]["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("-cc-us") && err_msg.contains("re-add"),
        "407 on non-residential -cc-us username should include diagnostic hint, got: {err_msg}"
    );

    stop_flag.store(true, Ordering::Relaxed);
    let _ = ok_thread.join();
    let _ = auth_thread.join();
}

#[test]
fn test_v1_28_2_live_proxy_server_records_client_ip_and_native_tls_error_handling() {
    let workspace = TestWorkspace::new("pg_v1_28_2_client_ip_and_tls");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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
    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");

    // 1. Plain HTTP blocked request through local proxy server -> records client_ip = 127.0.0.1
    let mut c1 = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect http");
    c1.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c1.write_all(
        b"GET http://www.google-analytics.com/analytics.js HTTP/1.1\r\nHost: www.google-analytics.com\r\nConnection: close\r\n\r\n",
    )
    .expect("write http");
    let mut resp1 = String::new();
    let _ = c1.read_to_string(&mut resp1);
    assert!(resp1.contains("200 OK"));

    // 2. HTTPS CONNECT blocked request through local proxy server -> records client_ip = 127.0.0.1
    let mut c2 = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect https");
    c2.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c2.write_all(b"CONNECT doubleclick.net:443 HTTP/1.1\r\nHost: doubleclick.net:443\r\n\r\n")
        .expect("write connect");
    let mut resp2 = String::new();
    let _ = c2.read_to_string(&mut resp2);
    assert!(resp2.contains("403 Forbidden"));

    let logs = service.get_request_logs(10);
    assert!(
        logs.iter()
            .any(|l| l.method == "GET" && l.client_ip.as_deref() == Some("127.0.0.1")),
        "HTTP request through local proxy must record client_ip=127.0.0.1, got: {logs:?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.method == "CONNECT" && l.client_ip.as_deref() == Some("127.0.0.1")),
        "CONNECT request through local proxy must record client_ip=127.0.0.1, got: {logs:?}"
    );

    // 3. Native rustls HTTPS upstream probe against a non-TLS socket returns clean TLS error & saves last_error
    let plain_listener = TcpListener::bind("127.0.0.1:0").expect("bind non-tls mock");
    let plain_port = plain_listener.local_addr().expect("addr").port();
    let plain_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = plain_listener.accept() {
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }
    });

    let https_proxy_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("https://user:pass@127.0.0.1:{plain_port}"),
                Some("non-tls-test"),
                Some("US"),
                None,
            )
            .expect("parse https proxy"),
        )
        .expect("add https proxy");

    let test_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/test",
            "body": {
                "id": https_proxy_id,
                "target_url": "http://93.184.216.34/ip",
                "timeout_secs": 3
            }
        }),
        &service,
    );
    assert_eq!(test_resp["status"], 200);
    let test_json: serde_json::Value =
        serde_json::from_str(test_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(test_json["result"]["ok"], false);
    let tls_err = test_json["result"]["error"].as_str().unwrap_or("");
    assert!(
        tls_err.contains("TLS handshake failed"),
        "Native rustls probe should report clean TLS handshake error, got: {tls_err}"
    );
    let stored = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == https_proxy_id)
        .expect("stored proxy");
    assert!(stored
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("TLS handshake failed"));

    let _ = plain_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_http_forwarding_407_failover_across_upstreams() {
    let workspace = TestWorkspace::new("pg_http_407_failover");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Mock upstream #1: always returns HTTP 407 Proxy Authentication Required
    let bad_listener = TcpListener::bind("127.0.0.1:0").expect("bind bad proxy");
    let bad_port = bad_listener.local_addr().expect("bad addr").port();
    let bad_hits = Arc::new(AtomicUsize::new(0));
    let bad_hits_c = Arc::clone(&bad_hits);
    let bad_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = bad_listener.accept() {
            bad_hits_c.fetch_add(1, Ordering::Relaxed);
            let mut req_buf = [0u8; 1024];
            let _ = s.read(&mut req_buf);
            let _ = s.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 4\r\nConnection: close\r\n\r\nAuth",
            );
        }
    });

    // Mock upstream #2: returns HTTP 200 OK
    let good_listener = TcpListener::bind("127.0.0.1:0").expect("bind good proxy");
    let good_port = good_listener.local_addr().expect("good addr").port();
    let good_seen_req = Arc::new(std::sync::Mutex::new(String::new()));
    let good_seen_req_c = Arc::clone(&good_seen_req);
    let good_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = good_listener.accept() {
            let mut req_buf = [0u8; 2048];
            if let Ok(n) = s.read(&mut req_buf) {
                if let Ok(mut guard) = good_seen_req_c.lock() {
                    *guard = String::from_utf8_lossy(&req_buf[..n]).to_string();
                }
            }
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
            );
        }
    });

    let bad_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{bad_port}"),
                Some("bad-1"),
                None,
                None,
            )
            .unwrap(),
        )
        .unwrap();
    let good_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{good_port}"),
                Some("good-2"),
                None,
                None,
            )
            .unwrap(),
        )
        .unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(50));

    let mut client = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect local proxy");
    client.set_read_timeout(Some(Duration::from_secs(3))).ok();
    client
        .write_all(
            b"GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .expect("write http request");
    let resp = read_full_response(&mut client);

    assert!(
        resp.contains("200 OK"),
        "Expected 200 OK failover response, got: {resp}"
    );
    assert!(
        resp.ends_with("hello"),
        "Expected body 'hello', got: {resp}"
    );
    assert_eq!(bad_hits.load(Ordering::Relaxed), 1);

    let captured_good = good_seen_req.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(
        captured_good.starts_with("GET http://example.com/hello HTTP/1.1"),
        "Upstream HTTP proxy must receive absolute-form URL, got: {captured_good}"
    );

    let proxies = service.list_proxies();
    let bad_proxy = proxies.iter().find(|p| p.id == bad_id).unwrap();
    let good_proxy = proxies.iter().find(|p| p.id == good_id).unwrap();
    assert!(
        bad_proxy.failure_count >= 3,
        "407 must quarantine bad proxy"
    );
    assert!(
        good_proxy.success_count >= 1,
        "Fallback proxy must record success"
    );

    let _ = bad_thread.join();
    let _ = good_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_next_proxy_exposes_module_proxy_and_dynamic_interceptor() {
    let workspace = TestWorkspace::new("pg_module_proxy_next");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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
        .add_proxy(
            UpstreamProxy::parse(
                "https://u1:p1@us-nyc.prod.surfshark.com:443",
                Some("surf-us"),
                Some("US"),
                None,
            )
            .unwrap()
            .with_pool_and_sticky(Some("surfshark".to_string()), None),
        )
        .unwrap();

    // Persist a custom listener port via POST /config and verify reflection
    let cfg_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "proxy_listener_port": 4128 }
        }),
        &service,
    );
    assert_eq!(cfg_resp["status"], 200);
    assert_eq!(service.get_proxy_listener_port(), 4128);

    let next_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/proxies/next",
            "headers": { "host": "mygateway.local:8090" }
        }),
        &service,
    );
    assert_eq!(next_resp["status"], 200);
    let next_json: serde_json::Value =
        serde_json::from_str(next_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(
        next_json["interceptor_server"].as_str(),
        Some("http://mygateway.local:4128")
    );
    assert_eq!(next_json["module_proxy"]["enabled"], true);
    assert_eq!(
        next_json["module_proxy"]["server"].as_str(),
        Some("http://mygateway.local:4128")
    );
    let http_proxy = next_json["module_proxy"]["http_proxy"]
        .as_str()
        .unwrap_or("");
    assert!(
        http_proxy.starts_with("http://id-") && http_proxy.ends_with("@mygateway.local:4128"),
        "Unexpected module_proxy.http_proxy: {http_proxy}"
    );
    assert_eq!(
        next_json["module_proxy"]["playwright_config"]["server"].as_str(),
        Some("http://mygateway.local:4128")
    );

    // mode=intercept overrides playwright_config directly & encodes session routing
    let intercept_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/proxies/next?mode=intercept&session_id=sess9",
            "headers": { "host": "mygateway.local:8090" }
        }),
        &service,
    );
    assert_eq!(intercept_resp["status"], 200);
    let intercept_json: serde_json::Value =
        serde_json::from_str(intercept_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(
        intercept_json["playwright_config"]["server"].as_str(),
        Some("http://mygateway.local:4128")
    );
    assert_eq!(
        intercept_json["playwright_config"]["username"].as_str(),
        Some("surfshark~US~sess9")
    );
    assert_eq!(
        next_json["module_proxy"]["server_address"].as_str(),
        Some("mygateway.local")
    );
    assert_eq!(next_json["module_proxy"]["port"], 4128);
    assert_eq!(next_json["module_proxy"]["password"].as_str(), Some("x"));
}

#[test]
fn test_structured_4_field_proxy_add_config_and_module_proxy_endpoint() {
    let workspace = TestWorkspace::new("pg_structured_4field");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // 1. Validation errors for missing Server address, invalid Port, missing Account when password set
    let missing_srv = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": { "server_address": "", "port": 8080 }
        }),
        &service,
    );
    assert_eq!(missing_srv["status"], 400);
    assert!(missing_srv["body"]
        .as_str()
        .unwrap_or("")
        .contains("Please enter the Server address"));

    let bad_port = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": { "server_address": "1.2.3.4", "port": 99999 }
        }),
        &service,
    );
    assert_eq!(bad_port["status"], 400);
    assert!(bad_port["body"]
        .as_str()
        .unwrap_or("")
        .contains("Please enter a valid port value"));

    let missing_acc = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": { "server_address": "1.2.3.4", "port": 8080, "password": "secret" }
        }),
        &service,
    );
    assert_eq!(missing_acc["status"], 400);
    assert!(missing_acc["body"]
        .as_str()
        .unwrap_or("")
        .contains("Please enter your account"));

    // 2. Valid 4-field single add (with string port, protocol, account, password)
    let ok_add = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "protocol": "https",
                "server_address": "us-nyc.prod.surfshark.com",
                "port": "443",
                "account": "u_surf",
                "password": "p_surf",
                "pool_name": "surfshark",
                "country": "US"
            }
        }),
        &service,
    );
    assert_eq!(ok_add["status"], 200);
    assert_eq!(service.list_proxies().len(), 1);

    // 3. Dedicated GET /module-proxy exposes Server address / Port / Account / Password
    let mp_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/module-proxy?pool=surfshark&country=US&session_id=s1",
            "headers": { "host": "192.168.10.5:8090" }
        }),
        &service,
    );
    assert_eq!(mp_resp["status"], 200);
    let mp_json: serde_json::Value =
        serde_json::from_str(mp_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(
        mp_json["module_proxy"]["server_address"].as_str(),
        Some("192.168.10.5")
    );
    assert_eq!(mp_json["module_proxy"]["port"], 3128);
    assert_eq!(
        mp_json["module_proxy"]["account"].as_str(),
        Some("surfshark~US~s1")
    );
    assert_eq!(mp_json["module_proxy"]["password"].as_str(), Some("x"));

    // 4. Dashboard HTML includes Module Proxy Connection section & Quick Add 4-field form
    let ui_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/ui",
            "headers": { "host": "192.168.10.5:8090" }
        }),
        &service,
    );
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("Module Proxy Connection"));
    assert!(html.contains("192.168.10.5"));
    assert!(html.contains("singleServer"));
    assert!(html.contains("singlePort"));
    assert!(html.contains("singleAccount"));
    assert!(html.contains("singlePassword"));
    assert!(html.contains("selectToolSetup"));
    assert!(html.contains("testModuleProxyConnection"));
    assert!(html.contains("connectProxyToModule"));
    assert!(html.contains("mpToolSnippet"));
    assert!(html.contains("Use Module"));

    // 5. Requests arriving via Cloudflare CDN (`cf-ray`) never advertise Cloudflare hostname for port 3128
    service.set_detected_public_ip("203.0.113.45".to_string());
    let cf_mp_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/module-proxy",
            "headers": {
                "host": "gateway.example.com",
                "cf-ray": "a641213f8d4ea667-SIN"
            }
        }),
        &service,
    );
    assert_eq!(cf_mp_resp["status"], 200);
    let cf_mp_json: serde_json::Value =
        serde_json::from_str(cf_mp_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(cf_mp_json["behind_cloudflare"], true);
    assert_eq!(
        cf_mp_json["module_proxy"]["server_address"].as_str(),
        Some("203.0.113.45")
    );
    assert_eq!(
        cf_mp_json["module_proxy"]["local_url"].as_str(),
        Some("http://auto:x@127.0.0.1:3128")
    );
    assert!(cf_mp_json["module_proxy"]["ssh_tunnel"]
        .as_str()
        .unwrap_or("")
        .contains("ssh -N -L 3128:127.0.0.1:3128"));

    let cf_ui_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/ui",
            "headers": {
                "host": "gateway.example.com",
                "cf-connecting-ip": "140.245.103.185"
            }
        }),
        &service,
    );
    assert_eq!(cf_ui_resp["status"], 200);
    let cf_html = cf_ui_resp["body"].as_str().unwrap_or("");
    assert!(cf_html.contains("203.0.113.45"));
    assert!(cf_html.contains("Cloudflare CDN blocks raw TCP proxy port"));
    assert!(cf_html.contains("setModuleHostMode"));
}

#[test]
fn test_public_proxy_password_enforces_407_and_allows_valid_auth() {
    use proxy_guard::proxy_server::utils::base64_encode;

    let workspace = TestWorkspace::new("pg_public_pw");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let upstream_port = upstream_listener.local_addr().expect("addr").port();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_hits_c = Arc::clone(&upstream_hits);
    let upstream_thread = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut s, _)) = upstream_listener.accept() {
                upstream_hits_c.fetch_add(1, Ordering::Relaxed);
                let mut req_buf = [0u8; 2048];
                let _ = s.read(&mut req_buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        }
    });

    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{upstream_port}"),
                Some("up1"),
                None,
                None,
            )
            .unwrap(),
        )
        .unwrap();

    // Configure public proxy password via POST /config
    let cfg_set = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "proxy_password": "TopSecretPass99" }
        }),
        &service,
    );
    assert_eq!(cfg_set["status"], 200);
    let cfg_body: serde_json::Value =
        serde_json::from_str(cfg_set["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(cfg_body["config"]["proxy_password_configured"], true);
    assert!(!cfg_set["body"]
        .as_str()
        .unwrap_or("")
        .contains("TopSecretPass99"));

    // Verify /module-proxy never leaks secret plaintext while signaling password_required
    let mp_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({ "method": "GET", "path": "/module-proxy" }),
        &service,
    );
    let mp_json: serde_json::Value =
        serde_json::from_str(mp_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(mp_json["module_proxy"]["password_required"], true);
    assert_eq!(
        mp_json["module_proxy"]["password"].as_str(),
        Some("<PROXY_PASSWORD>")
    );

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(50));

    // 1. Unauthenticated request must fail closed with HTTP 407 before touching upstream
    let mut c1 = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect c1");
    c1.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c1.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    let r1 = read_full_response(&mut c1);
    assert!(
        r1.contains("407 Proxy Authentication Required"),
        "Got: {r1}"
    );
    assert!(r1.contains("Proxy-Authenticate: Basic"), "Got: {r1}");
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 0);

    // 2. Wrong password must fail closed with HTTP 407
    let wrong_b64 = base64_encode(b"auto:WrongPassword");
    let mut c2 = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect c2");
    c2.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c2.write_all(
        format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {wrong_b64}\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let r2 = read_full_response(&mut c2);
    assert!(
        r2.contains("407 Proxy Authentication Required"),
        "Got: {r2}"
    );
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 0);

    // 3. Valid password succeeds and reaches upstream
    let ok_b64 = base64_encode(b"auto:TopSecretPass99");
    let mut c3 = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect c3");
    c3.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c3.write_all(
        format!(
            "GET http://example.com/ok HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {ok_b64}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let r3 = read_full_response(&mut c3);
    assert!(r3.contains("200 OK"), "Got: {r3}");
    assert!(r3.ends_with("ok"), "Got: {r3}");
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);

    // 4. Clearing password disables 407 challenge
    let cfg_clear = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "proxy_password": "" }
        }),
        &service,
    );
    assert_eq!(cfg_clear["status"], 200);
    let mut c4 = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect c4");
    c4.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c4.write_all(
        b"GET http://example.com/open HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let r4 = read_full_response(&mut c4);
    assert!(r4.contains("200 OK"), "Got: {r4}");

    let _ = upstream_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

fn spawn_tagged_mock_upstream(
    tag: &'static str,
    max_requests: usize,
) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tagged upstream");
    let port = listener.local_addr().expect("local addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                hits_ref.fetch_add(1, Ordering::Relaxed);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    tag.len(),
                    tag
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        }
    });
    (port, hits, handle)
}

#[test]
fn test_round_robin_by_country_cycles_all_matching_proxies() {
    let workspace = TestWorkspace::new("pg_country_round_robin");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let (us1_port, us1_hits, us1_thread) = spawn_tagged_mock_upstream("us-one", 2);
    let (us2_port, us2_hits, us2_thread) = spawn_tagged_mock_upstream("us-two", 1);
    let (jp1_port, jp1_hits, _jp1_thread) = spawn_tagged_mock_upstream("jp-one", 1);

    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://u1:p1@127.0.0.1:{us1_port}"),
                Some("us-1"),
                Some("US"),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://u2:p2@127.0.0.1:{us2_port}"),
                Some("us-2"),
                Some("US"),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://j1:p1@127.0.0.1:{jp1_port}"),
                Some("jp-1"),
                Some("JP"),
                None,
            )
            .unwrap(),
        )
        .unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    let us_auth = base64_encode(b"us:x");
    let mut seen_bodies = Vec::new();
    for idx in 0..3 {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        c.write_all(
            format!(
                "GET http://example.com/step-{idx} HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {us_auth}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let resp = read_full_response(&mut c);
        assert!(resp.contains("200 OK"), "Got: {resp}");
        seen_bodies.push(resp);
    }

    assert!(seen_bodies[0].ends_with("us-one"), "{seen_bodies:?}");
    assert!(seen_bodies[1].ends_with("us-two"), "{seen_bodies:?}");
    assert!(seen_bodies[2].ends_with("us-one"), "{seen_bodies:?}");
    assert_eq!(us1_hits.load(Ordering::Relaxed), 2);
    assert_eq!(us2_hits.load(Ordering::Relaxed), 1);
    assert_eq!(jp1_hits.load(Ordering::Relaxed), 0);

    // Unlisted country fails closed instead of leaking US/JP IPs
    let gb_auth = base64_encode(b"gb:x");
    let mut c_gb = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect gb");
    c_gb.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c_gb.write_all(
        format!(
            "GET http://example.com/gb HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {gb_auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let resp_gb = read_full_response(&mut c_gb);
    assert!(resp_gb.contains("502 Bad Gateway"), "Got: {resp_gb}");

    let _ = us1_thread.join();
    let _ = us2_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_daemon_syncs_strategy_and_pool_changes_across_shared_sqlite() {
    let workspace = TestWorkspace::new("pg_daemon_live_sync");
    let db_path = workspace.path.join("gateway.db");

    let (p1_port, p1_hits, p1_thread) = spawn_tagged_mock_upstream("p1-ok", 2);
    let (p2_port, p2_hits, p2_thread) = spawn_tagged_mock_upstream("p2-ok", 1);

    let daemon_storage =
        Arc::new(GatewaySqliteStorage::open(&db_path, &workspace.path).expect("daemon sqlite"));
    let daemon_pool = Arc::new(ProxyPool::new(
        Arc::clone(&daemon_storage) as Arc<_>,
        ProxyRotationStrategy::StickySession,
    ));
    let daemon_service = Arc::new(ProxyGuardService::new(
        Arc::clone(&daemon_storage) as Arc<_>,
        Arc::clone(&daemon_storage) as Arc<_>,
        daemon_pool,
        3.5,
    ));
    daemon_service.enable_daemon_batching();
    daemon_service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://u1:p1@127.0.0.1:{p1_port}"),
                Some("p1"),
                Some("US"),
                None,
            )
            .unwrap(),
        )
        .unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&daemon_service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    // Sibling UI/API service opens same gateway.db, switches strategy to round_robin, and adds p2
    let ui_storage =
        Arc::new(GatewaySqliteStorage::open(&db_path, &workspace.path).expect("ui sqlite"));
    let ui_pool = Arc::new(ProxyPool::new(
        Arc::clone(&ui_storage) as Arc<_>,
        ProxyRotationStrategy::StickySession,
    ));
    let ui_service = Arc::new(ProxyGuardService::new(
        Arc::clone(&ui_storage) as Arc<_>,
        Arc::clone(&ui_storage) as Arc<_>,
        ui_pool,
        3.5,
    ));
    let strat_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/strategy",
            "body": { "strategy": "round_robin" }
        }),
        &ui_service,
    );
    assert_eq!(strat_resp["status"], 200);
    let add_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "url": format!("http://u2:p2@127.0.0.1:{p2_port}"),
                "name": "p2",
                "country": "US"
            }
        }),
        &ui_service,
    );
    assert_eq!(add_resp["status"], 200);

    // Wait past the 2-second daemon sync TTL so ProxyServer automatically picks up both changes
    thread::sleep(Duration::from_millis(2150));

    let auto_auth = base64_encode(b"auto:x");
    let mut responses = Vec::new();
    for idx in 0..3 {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect daemon");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        c.write_all(
            format!(
                "GET http://example.com/sync-{idx} HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auto_auth}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let resp = read_full_response(&mut c);
        assert!(resp.contains("200 OK"), "Got: {resp}");
        responses.push(resp);
    }

    assert_eq!(
        daemon_service.get_strategy(),
        ProxyRotationStrategy::RoundRobin
    );
    assert!(
        responses.iter().any(|r| r.ends_with("p1-ok")),
        "{responses:?}"
    );
    assert!(
        responses.iter().any(|r| r.ends_with("p2-ok")),
        "{responses:?}"
    );
    assert_eq!(p1_hits.load(Ordering::Relaxed), 2);
    assert_eq!(p2_hits.load(Ordering::Relaxed), 1);

    let _ = p1_thread.join();
    let _ = p2_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

type MockUpstreamHandle = (
    u16,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<String>>>,
    thread::JoinHandle<()>,
);

fn spawn_mock_http_connect_tunnel_upstream(
    banner: &'static str,
    stop: Arc<AtomicBool>,
) -> MockUpstreamHandle {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http connect upstream");
    let port = listener.local_addr().expect("addr").port();
    let _ = listener.set_nonblocking(true);
    let hits = Arc::new(AtomicUsize::new(0));
    let targets = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hits_c = Arc::clone(&hits);
    let targets_c = Arc::clone(&targets);

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                hits_c.fetch_add(1, Ordering::Relaxed);
                let mut req_buf = [0u8; 2048];
                let n = s.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if let Some(first_line) = req_str.lines().next() {
                    if let Ok(mut guard) = targets_c.lock() {
                        guard.push(first_line.to_string());
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = s.flush();

                let mut data_buf = [0u8; 512];
                if let Ok(dn) = s.read(&mut data_buf) {
                    let echo = format!("{banner}:{}", String::from_utf8_lossy(&data_buf[..dn]));
                    let _ = s.write_all(echo.as_bytes());
                    let _ = s.flush();
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    (port, hits, targets, handle)
}

fn spawn_mock_socks5_tunnel_upstream(
    banner: &'static str,
    stop: Arc<AtomicBool>,
) -> MockUpstreamHandle {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5 upstream");
    let port = listener.local_addr().expect("addr").port();
    let _ = listener.set_nonblocking(true);
    let hits = Arc::new(AtomicUsize::new(0));
    let targets = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hits_c = Arc::clone(&hits);
    let targets_c = Arc::clone(&targets);

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                hits_c.fetch_add(1, Ordering::Relaxed);

                let mut greeting = [0u8; 2];
                if s.read_exact(&mut greeting).is_err() || greeting[0] != 0x05 {
                    continue;
                }
                let mut methods = vec![0u8; usize::from(greeting[1])];
                if s.read_exact(&mut methods).is_err() {
                    continue;
                }
                let _ = s.write_all(&[0x05, 0x00]);
                let _ = s.flush();

                let mut req_hdr = [0u8; 4];
                if s.read_exact(&mut req_hdr).is_err() || req_hdr[1] != 0x01 || req_hdr[3] != 0x03 {
                    continue;
                }
                let mut dlen = [0u8; 1];
                if s.read_exact(&mut dlen).is_err() {
                    continue;
                }
                let mut addr_port = vec![0u8; usize::from(dlen[0]) + 2];
                if s.read_exact(&mut addr_port).is_err() {
                    continue;
                }
                let host = String::from_utf8_lossy(&addr_port[..usize::from(dlen[0])]).to_string();
                let target_port = u16::from_be_bytes([
                    addr_port[usize::from(dlen[0])],
                    addr_port[usize::from(dlen[0]) + 1],
                ]);
                if let Ok(mut guard) = targets_c.lock() {
                    guard.push(format!("{host}:{target_port}"));
                }

                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                let _ = s.flush();

                let mut data_buf = [0u8; 512];
                if let Ok(dn) = s.read(&mut data_buf) {
                    let echo = format!("{banner}:{}", String::from_utf8_lossy(&data_buf[..dn]));
                    let _ = s.write_all(echo.as_bytes());
                    let _ = s.flush();
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    (port, hits, targets, handle)
}

fn socks5_send_rfc1929_auth(stream: &mut TcpStream, user: &str, pass: &str) -> [u8; 2] {
    let u = user.as_bytes();
    let p = pass.as_bytes();
    let mut pkt = Vec::with_capacity(3 + u.len() + p.len());
    pkt.push(0x01);
    pkt.push(u.len() as u8);
    pkt.extend_from_slice(u);
    pkt.push(p.len() as u8);
    pkt.extend_from_slice(p);
    stream.write_all(&pkt).expect("write rfc1929 auth");
    stream.flush().expect("flush rfc1929 auth");
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).expect("read rfc1929 reply");
    resp
}

fn socks5_connect_domain(stream: &mut TcpStream, domain: &str, port: u16) -> [u8; 10] {
    let d = domain.as_bytes();
    let mut pkt = Vec::with_capacity(7 + d.len());
    pkt.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, d.len() as u8]);
    pkt.extend_from_slice(d);
    pkt.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&pkt).expect("write socks5 domain connect");
    stream.flush().expect("flush socks5 domain connect");
    let mut rep = [0u8; 10];
    stream.read_exact(&mut rep).expect("read socks5 reply");
    rep
}

#[test]
fn test_inbound_socks5_no_auth_block_and_protocol_validation() {
    let workspace = TestWorkspace::new("pg_socks5_no_auth");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (up_port, up_hits, up_targets, up_thread) =
        spawn_mock_http_connect_tunnel_upstream("up-ok", Arc::clone(&stop_flag));

    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{up_port}"),
                Some("mock-http"),
                Some("US"),
                None,
            )
            .unwrap(),
        )
        .unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    // 1. Blocked domain via inbound SOCKS5 -> REP = 0x02 (not allowed by ruleset) & 0 upstream dials
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        let rep = socks5_connect_domain(&mut c, "connect.facebook.net", 443);
        assert_eq!(rep, [0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);
        assert_eq!(service.get_metrics().blocked_requests, 1);
    }

    // 2. Allowed domain via inbound SOCKS5 no-auth -> tunnels bidirectionally to upstream
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        let rep = socks5_connect_domain(&mut c, "example.com", 443);
        assert_eq!(rep, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        c.write_all(b"ping").unwrap();
        c.flush().unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(out, "up-ok:ping");
        assert_eq!(up_hits.load(Ordering::Relaxed), 1);
    }

    // 3. ATYP=0x01 (IPv4) and ATYP=0x04 (IPv6) succeed and format properly
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ipv4");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&[93, 184, 216, 34]);
        req.extend_from_slice(&443u16.to_be_bytes());
        c.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);
        c.write_all(b"v4").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(out, "up-ok:v4");
    }
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ipv6");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        let ipv6: std::net::Ipv6Addr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        let mut req = vec![0x05, 0x01, 0x00, 0x04];
        req.extend_from_slice(&ipv6.octets());
        req.extend_from_slice(&443u16.to_be_bytes());
        c.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);
        c.write_all(b"v6").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(out, "up-ok:v6");
    }

    let targets = up_targets.lock().unwrap().clone();
    assert!(targets.iter().any(|t| t.contains("example.com:443")));
    assert!(targets.iter().any(|t| t.contains("93.184.216.34:443")));
    assert!(targets
        .iter()
        .any(|t| t.contains("[2606:2800:220:1:248:1893:25c8:1946]:443")));

    // 4. Unsupported CMD (0x02 BIND) -> REP 0x07, HTTP-only upstream UDP ASSOCIATE (0x03) defers upstream rejection (REP 0x00, fails closed on upstream-only datagrams), unsupported ATYP (0x09) -> REP 0x08, port 0 on CONNECT -> REP 0x01
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect cmd");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        c.write_all(&[0x05, 0x02, 0x00, 0x01, 1, 1, 1, 1, 0, 80])
            .unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).unwrap();
        assert_eq!(rep, [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    }
    {
        let hits_before = up_hits.load(Ordering::Relaxed);
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect udp http-only");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        c.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_addr = std::net::SocketAddr::from((
            std::net::Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]),
            u16::from_be_bytes([rep[8], rep[9]]),
        ));
        let cl_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
        cl_udp
            .set_read_timeout(Some(Duration::from_millis(200)))
            .ok();
        let pkt = build_client_socks5_udp_domain_pkt(0x00, "example.com", 443, b"fail-closed");
        cl_udp.send_to(&pkt, relay_addr).unwrap();
        let mut rx_buf = [0u8; 128];
        assert!(cl_udp.recv_from(&mut rx_buf).is_err());
        assert_eq!(up_hits.load(Ordering::Relaxed), hits_before);
    }
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect atyp");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        c.write_all(&[0x05, 0x01, 0x00, 0x09]).unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).unwrap();
        assert_eq!(rep, [0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    }
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect port0");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        let rep = socks5_connect_domain(&mut c, "example.com", 0);
        assert_eq!(rep, [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_inbound_socks5_password_auth_fail_closed_and_success() {
    let workspace = TestWorkspace::new("pg_socks5_pw_auth");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (up_port, up_hits, _targets, up_thread) =
        spawn_mock_http_connect_tunnel_upstream("auth-ok", Arc::clone(&stop_flag));

    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{up_port}"),
                Some("up1"),
                Some("US"),
                None,
            )
            .unwrap(),
        )
        .unwrap();

    let cfg_set = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "proxy_password": "TopSecretSocks5!" }
        }),
        &service,
    );
    assert_eq!(cfg_set["status"], 200);

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    // 1. Client offering only 0x00 (No Auth) must receive [0x05, 0xFF]
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut rep = [0u8; 2];
        c.read_exact(&mut rep).unwrap();
        assert_eq!(rep, [0x05, 0xFF]);
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);
    }

    // 2. Wrong password -> [0x01, 0x01] and 0 upstream dials
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x02, 0x00, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        c.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x02]);
        assert_eq!(
            socks5_send_rfc1929_auth(&mut c, "auto", "WrongPass"),
            [0x01, 0x01]
        );
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);
    }

    // 3. Empty/whitespace username -> [0x01, 0x01] and 0 upstream dials
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        c.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x02]);
        assert_eq!(
            socks5_send_rfc1929_auth(&mut c, "   ", "TopSecretSocks5!"),
            [0x01, 0x01]
        );
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);
    }

    // 4. Valid password -> [0x01, 0x00] and tunnel succeeds
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x02, 0x00, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        c.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x02]);
        assert_eq!(
            socks5_send_rfc1929_auth(&mut c, "auto", "TopSecretSocks5!"),
            [0x01, 0x00]
        );
        let rep = socks5_connect_domain(&mut c, "example.com", 443);
        assert_eq!(rep[1], 0x00);
        c.write_all(b"secret").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(out, "auth-ok:secret");
        assert_eq!(up_hits.load(Ordering::Relaxed), 1);
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_inbound_socks5_routing_credentials_to_http_and_socks5_upstreams() {
    let workspace = TestWorkspace::new("pg_socks5_routing");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (http_port, http_hits, _http_targets, http_thread) =
        spawn_mock_http_connect_tunnel_upstream("http-us", Arc::clone(&stop_flag));
    let (s5_port, s5_hits, s5_targets, s5_thread) =
        spawn_mock_socks5_tunnel_upstream("socks5-jp", Arc::clone(&stop_flag));

    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://u1:p1@127.0.0.1:{http_port}"),
                Some("us-http"),
                Some("US"),
                None,
            )
            .unwrap()
            .with_pool_and_sticky(Some("surfshark".to_string()), None),
        )
        .unwrap();

    let s5_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("socks5://127.0.0.1:{s5_port}"),
                Some("jp-socks5"),
                Some("JP"),
                None,
            )
            .unwrap()
            .with_pool_and_sticky(Some("residential".to_string()), None),
        )
        .unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    // 1. Open mode: client offers 0x02 with `surfshark~US~sess1` -> routes to US HTTP upstream
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x02, 0x00, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        c.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x02]);
        assert_eq!(
            socks5_send_rfc1929_auth(&mut c, "surfshark~US~sess1", "x"),
            [0x01, 0x00]
        );
        let rep = socks5_connect_domain(&mut c, "api.ipify.org", 443);
        assert_eq!(rep[1], 0x00);
        c.write_all(b"hi-us").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(out, "http-us:hi-us");
    }

    // 2. Open mode: client offers 0x02 with `id-<s5_id>` -> routes directly to JP SOCKS5 upstream
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        c.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x02]);
        assert_eq!(
            socks5_send_rfc1929_auth(&mut c, &format!("id-{s5_id}"), "x"),
            [0x01, 0x00]
        );
        let rep = socks5_connect_domain(&mut c, "services.domain.example", 443);
        assert_eq!(rep[1], 0x00);
        c.write_all(b"hi-jp").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(out, "socks5-jp:hi-jp");
    }

    assert_eq!(http_hits.load(Ordering::Relaxed), 1);
    assert_eq!(s5_hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        s5_targets.lock().unwrap().as_slice(),
        &["services.domain.example:443".to_string()]
    );

    stop_flag.store(true, Ordering::Relaxed);
    let _ = http_thread.join();
    let _ = s5_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

fn spawn_mock_socks5_udp_upstream(
    expected_user: &'static str,
    expected_pass: &'static str,
    banner: &'static str,
    stop: Arc<AtomicBool>,
) -> MockUpstreamHandle {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5 udp tcp");
    let tcp_port = tcp_listener.local_addr().expect("addr").port();
    let _ = tcp_listener.set_nonblocking(true);

    let udp_hits = Arc::new(AtomicUsize::new(0));
    let udp_targets = Arc::new(std::sync::Mutex::new(Vec::new()));
    let udp_hits_c = Arc::clone(&udp_hits);
    let udp_targets_c = Arc::clone(&udp_targets);

    let handle = thread::spawn(move || {
        let mut relay_threads = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = tcp_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(3)));

                let mut greeting = [0u8; 2];
                if s.read_exact(&mut greeting).is_err() || greeting[0] != 0x05 {
                    continue;
                }
                let mut methods = vec![0u8; usize::from(greeting[1])];
                if s.read_exact(&mut methods).is_err() {
                    continue;
                }
                if !methods.contains(&0x02) {
                    let _ = s.write_all(&[0x05, 0xFF]);
                    continue;
                }
                let _ = s.write_all(&[0x05, 0x02]);
                let _ = s.flush();

                let mut auth_hdr = [0u8; 2];
                if s.read_exact(&mut auth_hdr).is_err() || auth_hdr[0] != 0x01 {
                    continue;
                }
                let mut uname = vec![0u8; usize::from(auth_hdr[1])];
                if s.read_exact(&mut uname).is_err() {
                    continue;
                }
                let mut plen = [0u8; 1];
                if s.read_exact(&mut plen).is_err() {
                    continue;
                }
                let mut passwd = vec![0u8; usize::from(plen[0])];
                if s.read_exact(&mut passwd).is_err() {
                    continue;
                }
                if uname != expected_user.as_bytes() || passwd != expected_pass.as_bytes() {
                    let _ = s.write_all(&[0x01, 0x01]);
                    continue;
                }
                let _ = s.write_all(&[0x01, 0x00]);
                let _ = s.flush();

                let mut req_hdr = [0u8; 4];
                if s.read_exact(&mut req_hdr).is_err() || req_hdr[1] != 0x03 {
                    continue;
                }
                match req_hdr[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        if s.read_exact(&mut skip).is_err() {
                            continue;
                        }
                    }
                    0x04 => {
                        let mut skip = [0u8; 18];
                        if s.read_exact(&mut skip).is_err() {
                            continue;
                        }
                    }
                    _ => continue,
                }

                let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind mock udp");
                let udp_port = udp_sock.local_addr().expect("udp addr").port();
                let _ = udp_sock.set_read_timeout(Some(Duration::from_millis(100)));

                let mut rep = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
                rep.extend_from_slice(&udp_port.to_be_bytes());
                let _ = s.write_all(&rep);
                let _ = s.flush();

                let stop_c = Arc::clone(&stop);
                let hits_t = Arc::clone(&udp_hits_c);
                let targets_t = Arc::clone(&udp_targets_c);
                relay_threads.push(thread::spawn(move || {
                    let _keep_tcp = s;
                    let mut buf = [0u8; 4096];
                    while !stop_c.load(Ordering::Relaxed) {
                        if let Ok((n, src)) = udp_sock.recv_from(&mut buf) {
                            hits_t.fetch_add(1, Ordering::Relaxed);
                            if n >= 5 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0x03
                            {
                                let dlen = usize::from(buf[4]);
                                if n >= 5 + dlen + 2 {
                                    let host =
                                        String::from_utf8_lossy(&buf[5..5 + dlen]).to_string();
                                    let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
                                    if let Ok(mut g) = targets_t.lock() {
                                        g.push(format!("{host}:{port}"));
                                    }
                                    let payload = &buf[5 + dlen + 2..n];
                                    let mut resp = buf[..5 + dlen + 2].to_vec();
                                    resp.extend_from_slice(banner.as_bytes());
                                    resp.push(b':');
                                    resp.extend_from_slice(payload);
                                    let _ = udp_sock.send_to(&resp, src);
                                }
                            }
                        }
                    }
                }));
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
        for t in relay_threads {
            let _ = t.join();
        }
    });

    (tcp_port, udp_hits, udp_targets, handle)
}

fn build_client_socks5_udp_domain_pkt(
    frag: u8,
    domain: &str,
    port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let d = domain.as_bytes();
    let mut pkt = Vec::with_capacity(7 + d.len() + payload.len());
    pkt.extend_from_slice(&[0x00, 0x00, frag, 0x03, d.len() as u8]);
    pkt.extend_from_slice(d);
    pkt.extend_from_slice(&port.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

#[test]
fn test_inbound_socks5_udp_associate_upstream_relay_blocking_and_auth() {
    let workspace = TestWorkspace::new("pg_socks5_udp_upstream");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (http_port, http_hits, _http_targets, http_thread) =
        spawn_mock_http_connect_tunnel_upstream("http-only", Arc::clone(&stop_flag));
    let (s5_port, udp_hits, udp_targets, s5_thread) =
        spawn_mock_socks5_udp_upstream("upuser", "uppass", "up-udp", Arc::clone(&stop_flag));

    // Add HTTP proxy first, then SOCKS5 proxy: UDP ASSOCIATE must skip HTTP and use SOCKS5
    let http_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{http_port}"),
                Some("http-1"),
                Some("US"),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("socks5://upuser:uppass@127.0.0.1:{s5_port}"),
                Some("s5-udp"),
                Some("US"),
                None,
            )
            .unwrap(),
        )
        .unwrap();

    let cfg_set = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "proxy_password": "TopSecretUdp!" }
        }),
        &service,
    );
    assert_eq!(cfg_set["status"], 200);

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    // 1. Wrong password fails closed on UDP ASSOCIATE
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        c.write_all(&[0x05, 0x02, 0x00, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        c.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x02]);
        assert_eq!(
            socks5_send_rfc1929_auth(&mut c, "~US~s1", "WrongPass"),
            [0x01, 0x01]
        );
    }

    // 2. Valid password + UDP ASSOCIATE (0.0.0.0:0) succeeds, blocks ad domains & FRAG!=0, relays allowed UDP
    {
        let mut tcp_ctrl = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        tcp_ctrl.set_read_timeout(Some(Duration::from_secs(5))).ok();
        tcp_ctrl.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        tcp_ctrl.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x02]);
        assert_eq!(
            socks5_send_rfc1929_auth(&mut tcp_ctrl, "~US~s1", "TopSecretUdp!"),
            [0x01, 0x00]
        );

        tcp_ctrl
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        tcp_ctrl.flush().unwrap();
        let mut rep = [0u8; 10];
        tcp_ctrl.read_exact(&mut rep).unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00);
        assert_eq!(rep[3], 0x01);
        let relay_ip = std::net::Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        assert_ne!(relay_port, 0);
        let relay_addr = std::net::SocketAddr::from((relay_ip, relay_port));

        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
        client_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .ok();

        // Blocked domain datagram must be dropped locally (0 upstream packets)
        let blocked_pkt =
            build_client_socks5_udp_domain_pkt(0x00, "connect.facebook.net", 443, b"blocked");
        client_udp.send_to(&blocked_pkt, relay_addr).unwrap();

        // Fragmented datagram (FRAG=0x01) must be dropped per RFC 1928
        let frag_pkt = build_client_socks5_udp_domain_pkt(0x01, "example.com", 443, b"frag");
        client_udp.send_to(&frag_pkt, relay_addr).unwrap();

        // Allowed domain datagram must be relayed and echoed back
        let ok_pkt = build_client_socks5_udp_domain_pkt(0x00, "example.com", 443, b"quic-hello");
        client_udp.send_to(&ok_pkt, relay_addr).unwrap();

        let mut recv_buf = [0u8; 1024];
        let (rn, from_addr) = client_udp.recv_from(&mut recv_buf).expect("recv udp echo");
        assert_eq!(from_addr, relay_addr);
        assert!(recv_buf[..rn].ends_with(b"up-udp:quic-hello"));

        drop(tcp_ctrl);
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut metrics = service.get_metrics();
    while (metrics.bytes_tx == 0 || metrics.bytes_rx == 0) && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
        metrics = service.get_metrics();
    }

    assert_eq!(http_hits.load(Ordering::Relaxed), 0);
    assert_eq!(udp_hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        udp_targets.lock().unwrap().as_slice(),
        &["example.com:443".to_string()]
    );
    assert!(metrics.blocked_requests >= 1);
    assert!(metrics.bytes_tx > 0);
    assert!(metrics.bytes_rx > 0);
    // Skipped HTTP proxy must not be marked failed
    let http_proxy = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == http_id)
        .unwrap();
    assert_eq!(http_proxy.failure_count, 0);

    stop_flag.store(true, Ordering::Relaxed);
    let _ = http_thread.join();
    let _ = s5_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_inbound_socks5_udp_associate_direct_ssrf_protection() {
    let workspace = TestWorkspace::new("pg_socks5_udp_direct_ssrf");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Local UDP sink on loopback (must NEVER receive packets due to SSRF protection)
    let sink_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind ssrf sink");
    let sink_port = sink_udp.local_addr().unwrap().port();
    sink_udp
        .set_read_timeout(Some(Duration::from_millis(250)))
        .ok();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    {
        let mut tcp_ctrl = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        tcp_ctrl.set_read_timeout(Some(Duration::from_secs(5))).ok();
        tcp_ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut mrep = [0u8; 2];
        tcp_ctrl.read_exact(&mut mrep).unwrap();
        assert_eq!(mrep, [0x05, 0x00]);

        tcp_ctrl
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut rep = [0u8; 10];
        tcp_ctrl.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_addr = std::net::SocketAddr::from((
            std::net::Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]),
            u16::from_be_bytes([rep[8], rep[9]]),
        ));

        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
        let mut ssrf_pkt = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1];
        ssrf_pkt.extend_from_slice(&sink_port.to_be_bytes());
        ssrf_pkt.extend_from_slice(b"should-not-arrive");
        client_udp.send_to(&ssrf_pkt, relay_addr).unwrap();

        let mut sink_buf = [0u8; 128];
        assert!(sink_udp.recv_from(&mut sink_buf).is_err());

        drop(tcp_ctrl);
        thread::sleep(Duration::from_millis(250));
    }

    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

fn spawn_mock_socks5_udp_reject_upstream(stop: Arc<AtomicBool>) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind reject socks5");
    let port = listener.local_addr().expect("addr").port();
    let _ = listener.set_nonblocking(true);
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut greeting = [0u8; 2];
                if s.read_exact(&mut greeting).is_err() {
                    continue;
                }
                let mut methods = vec![0u8; usize::from(greeting[1])];
                if s.read_exact(&mut methods).is_err() {
                    continue;
                }
                let _ = s.write_all(&[0x05, 0x00]);
                let _ = s.flush();

                let mut req = [0u8; 10];
                if s.read_exact(&mut req).is_ok() {
                    // Reject UDP ASSOCIATE with REP = 0x07 (Command not supported)
                    let _ = s.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    let _ = s.flush();
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });
    (port, handle)
}

#[test]
fn test_inbound_socks5_udp_associate_route_pool_bypass_direct_and_udp_unsupported_health() {
    let workspace = TestWorkspace::new("pg_socks5_udp_route_pool");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (http_port, http_hits, _http_targets, http_thread) =
        spawn_mock_http_connect_tunnel_upstream("http-a", Arc::clone(&stop_flag));
    let (reject_port, reject_thread) =
        spawn_mock_socks5_udp_reject_upstream(Arc::clone(&stop_flag));
    let (s5b_port, s5b_hits, s5b_targets, s5b_thread) =
        spawn_mock_socks5_udp_upstream("u", "p", "pool-b", Arc::clone(&stop_flag));

    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{http_port}"),
                Some("http-a"),
                Some("US"),
                None,
            )
            .unwrap()
            .with_pool_and_sticky(Some("pool_a".to_string()), None),
        )
        .unwrap();
    let reject_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("socks5://127.0.0.1:{reject_port}"),
                Some("s5-tcp-only"),
                Some("US"),
                None,
            )
            .unwrap()
            .with_pool_and_sticky(Some("pool_b".to_string()), None),
        )
        .unwrap();
    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("socks5://u:p@127.0.0.1:{s5b_port}"),
                Some("s5-b"),
                Some("US"),
                None,
            )
            .unwrap()
            .with_pool_and_sticky(Some("pool_b".to_string()), None),
        )
        .unwrap();

    let cfg_rules = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/rules",
            "body": {
                "add_pool_routes": [
                    { "domain": "media.route-b.example", "pool": "pool_b" }
                ],
                "add_direct_bypass_domains": ["bypass-ssrf.example"]
            }
        }),
        &service,
    );
    assert_eq!(cfg_rules["status"], 200);

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    {
        let mut tcp_ctrl = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        tcp_ctrl.set_read_timeout(Some(Duration::from_secs(5))).ok();
        tcp_ctrl.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut mrep = [0u8; 2];
        tcp_ctrl.read_exact(&mut mrep).unwrap();
        assert_eq!(
            socks5_send_rfc1929_auth(&mut tcp_ctrl, "pool_a~US~s1", "x"),
            [0x01, 0x00]
        );

        tcp_ctrl
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut rep = [0u8; 10];
        tcp_ctrl.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_addr = std::net::SocketAddr::from((
            std::net::Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]),
            u16::from_be_bytes([rep[8], rep[9]]),
        ));

        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
        client_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .ok();

        let route_b_pkt =
            build_client_socks5_udp_domain_pkt(0x00, "media.route-b.example", 443, b"hello-b");
        client_udp.send_to(&route_b_pkt, relay_addr).unwrap();

        let mut recv_buf = [0u8; 1024];
        let (rn, _) = client_udp.recv_from(&mut recv_buf).expect("recv pool_b");
        assert!(recv_buf[..rn].ends_with(b"pool-b:hello-b"));

        drop(tcp_ctrl);
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut metrics = service.get_metrics();
    while !metrics
        .pool_stats
        .get("pool_b")
        .is_some_and(|s| s.bytes_tx > 0 && s.bytes_rx > 0)
        && std::time::Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(20));
        metrics = service.get_metrics();
    }

    assert_eq!(http_hits.load(Ordering::Relaxed), 0);
    assert_eq!(s5b_hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        s5b_targets.lock().unwrap().as_slice(),
        &["media.route-b.example:443".to_string()]
    );
    assert!(metrics
        .pool_stats
        .get("pool_b")
        .is_some_and(|s| s.bytes_tx > 0 && s.bytes_rx > 0));
    assert!(!metrics.pool_stats.contains_key("pool_a"));
    let tcp_only_proxy = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == reject_id)
        .unwrap();
    assert_eq!(tcp_only_proxy.failure_count, 0);

    stop_flag.store(true, Ordering::Relaxed);
    let _ = http_thread.join();
    let _ = reject_thread.join();
    let _ = s5b_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_module_proxy_and_next_proxy_socks5_protocol_support() {
    let workspace = TestWorkspace::new("pg_module_proxy_socks5");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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
        .add_proxy(
            UpstreamProxy::parse(
                "http://u1:p1@198.51.100.10:8080",
                Some("us-1"),
                Some("US"),
                None,
            )
            .unwrap()
            .with_pool_and_sticky(Some("surfshark".to_string()), None),
        )
        .unwrap();

    // 1. GET /module-proxy?protocol=socks5 returns socks5:// server, url, local_url, socks5_proxy, playwright_config.server
    let mp_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/module-proxy?pool=surfshark&country=US&session_id=s1&protocol=socks5",
            "headers": { "host": "192.168.10.5:8090" }
        }),
        &service,
    );
    assert_eq!(mp_resp["status"], 200);
    let mp_json: serde_json::Value =
        serde_json::from_str(mp_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(
        mp_json["interceptor_server"].as_str(),
        Some("socks5://192.168.10.5:3128")
    );
    assert_eq!(mp_json["module_proxy"]["protocol"].as_str(), Some("socks5"));
    assert_eq!(
        mp_json["module_proxy"]["server"].as_str(),
        Some("socks5://192.168.10.5:3128")
    );
    assert_eq!(
        mp_json["module_proxy"]["url"].as_str(),
        Some("socks5://surfshark~US~s1:x@192.168.10.5:3128")
    );
    assert_eq!(
        mp_json["module_proxy"]["local_url"].as_str(),
        Some("socks5://surfshark~US~s1:x@127.0.0.1:3128")
    );
    assert_eq!(
        mp_json["module_proxy"]["socks5_proxy"].as_str(),
        Some("socks5://surfshark~US~s1:x@192.168.10.5:3128")
    );
    assert_eq!(
        mp_json["module_proxy"]["playwright_config"]["server"].as_str(),
        Some("socks5://192.168.10.5:3128")
    );

    // 2. GET /proxies/next?mode=intercept&protocol=socks5h reflects socks5:// in interceptor & module_proxy
    let next_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/proxies/next?mode=intercept&protocol=socks5h&session_id=sess9",
            "headers": { "host": "mygateway.local:8090" }
        }),
        &service,
    );
    assert_eq!(next_resp["status"], 200);
    let next_json: serde_json::Value =
        serde_json::from_str(next_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(
        next_json["interceptor_server"].as_str(),
        Some("socks5://mygateway.local:3128")
    );
    assert_eq!(
        next_json["playwright_config"]["server"].as_str(),
        Some("socks5://mygateway.local:3128")
    );
    assert_eq!(
        next_json["module_proxy"]["protocol"].as_str(),
        Some("socks5")
    );
    assert_eq!(
        next_json["module_proxy"]["socks5_proxy"].as_str(),
        Some("socks5://surfshark~US~sess9:x@mygateway.local:3128")
    );
    assert_eq!(
        next_json["module_proxy"]["local_url"].as_str(),
        Some("socks5://surfshark~US~sess9:x@127.0.0.1:3128")
    );

    // 3. Default without `protocol` remains `http`
    let default_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/module-proxy",
            "headers": { "host": "192.168.10.5:8090" }
        }),
        &service,
    );
    let default_json: serde_json::Value =
        serde_json::from_str(default_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(
        default_json["module_proxy"]["protocol"].as_str(),
        Some("http")
    );
    assert_eq!(
        default_json["module_proxy"]["server"].as_str(),
        Some("http://192.168.10.5:3128")
    );
}

#[test]
fn test_client_ip_allowlist_enforced_at_tcp_accept() {
    let workspace = TestWorkspace::new("pg_client_allowlist");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Reject invalid CIDR on POST /config
    let bad_cfg = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "client_ip_allowlist": ["10.0.0.0/99"] }
        }),
        &service,
    );
    assert_eq!(bad_cfg["status"], 400);

    // Restrict allowlist to a non-loopback IP so 127.0.0.1 is rejected at TCP accept
    let set_cfg = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "client_ip_allowlist": "198.51.100.10/32" }
        }),
        &service,
    );
    assert_eq!(set_cfg["status"], 200);
    assert_eq!(
        service.get_client_ip_allowlist(),
        vec!["198.51.100.10/32".to_string()]
    );

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    // 1. 127.0.0.1 is NOT allowlisted -> connection must be dropped immediately with 0 bytes response
    {
        let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect");
        let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = client.write_all(
            b"GET http://www.google-analytics.com/analytics.js HTTP/1.1\r\nHost: www.google-analytics.com\r\n\r\n",
        );
        let resp = read_full_response(&mut client);
        assert!(
            resp.is_empty(),
            "Non-allowlisted client IP must receive 0 bytes, got: {resp}"
        );
    }

    // 2. Allow 127.0.0.0/8 -> request must now succeed
    let allow_local = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "client_ip_allowlist": ["127.0.0.0/8"] }
        }),
        &service,
    );
    assert_eq!(allow_local["status"], 200);

    {
        let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(
                b"GET http://www.google-analytics.com/analytics.js HTTP/1.1\r\nHost: www.google-analytics.com\r\n\r\n",
            )
            .expect("write");
        let resp = read_full_response(&mut client);
        assert!(
            resp.contains("HTTP/1.1 200 OK"),
            "Allowlisted 127.0.0.1 client must be served normally, got: {resp}"
        );
    }

    shutdown.store(true, Ordering::Relaxed);
}

#[test]
fn test_max_concurrent_per_proxy_distributes_and_protects_when_saturated() {
    let workspace = TestWorkspace::new("pg_max_concurrent");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    // Reject out-of-range concurrency limit
    let bad_limit = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "max_concurrent_per_proxy": 5000 }
        }),
        &service,
    );
    assert_eq!(bad_limit["status"], 400);

    let set_limit = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "max_concurrent_per_proxy": 1 }
        }),
        &service,
    );
    assert_eq!(set_limit["status"], 200);
    assert_eq!(service.get_max_concurrent_per_proxy(), 1);

    // Spawn 2 slow mock upstream proxies that hold responses until `release_gate` is set
    let release_gate = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let spawn_slow_upstream = |label: &'static str| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
        let port = listener.local_addr().expect("addr").port();
        let _ = listener.set_nonblocking(true);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let gate_c = Arc::clone(&release_gate);
        let stop_c = Arc::clone(&stop_flag);
        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                if let Ok((mut s, _)) = listener.accept() {
                    hits_c.fetch_add(1, Ordering::Relaxed);
                    let gate_inner = Arc::clone(&gate_c);
                    thread::spawn(move || {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf);
                        while !gate_inner.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(10));
                        }
                        let body = format!("{{\"upstream\":\"{label}\"}}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.flush();
                    });
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        (port, hits, handle)
    };

    let (p1_port, p1_hits, h1) = spawn_slow_upstream("proxy-1");
    let (p2_port, p2_hits, h2) = spawn_slow_upstream("proxy-2");

    let p1_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{p1_port}"),
                Some("p1"),
                Some("US"),
                None,
            )
            .expect("parse p1"),
        )
        .expect("add p1");
    let p2_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{p2_port}"),
                Some("p2"),
                Some("US"),
                None,
            )
            .expect("parse p2"),
        )
        .expect("add p2");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_handle, test_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    let send_http = |port: u16| {
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        c.write_all(b"GET http://example.com/slow HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .expect("write");
        read_full_response(&mut c)
    };

    // Launch 2 concurrent requests — each should land on a separate upstream proxy (1 each)
    let c1 = thread::spawn(move || send_http(test_port));
    let c2 = thread::spawn(move || send_http(test_port));

    // Wait until both proxies have accepted 1 in-flight request
    for _ in 0..100 {
        if p1_hits.load(Ordering::Relaxed) >= 1 && p2_hits.load(Ordering::Relaxed) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(p1_hits.load(Ordering::Relaxed), 1);
    assert_eq!(p2_hits.load(Ordering::Relaxed), 1);

    // While both proxies are saturated (1/1), a 3rd concurrent request must fail closed with 502
    let r3 = send_http(test_port);
    assert!(
        r3.contains("HTTP/1.1 502 Bad Gateway"),
        "Saturated pool (max_concurrent_per_proxy=1) must protect upstreams with 502, got: {r3}"
    );

    // Release gate and verify both in-flight requests succeed and release their slots
    release_gate.store(true, Ordering::Release);
    let r1 = c1.join().expect("join c1");
    let r2 = c2.join().expect("join c2");
    assert!(r1.contains("HTTP/1.1 200 OK"), "r1={r1}");
    assert!(r2.contains("HTTP/1.1 200 OK"), "r2={r2}");

    thread::sleep(Duration::from_millis(50));
    assert_eq!(service.active_proxy_connections(&p1_id), 0);
    assert_eq!(service.active_proxy_connections(&p2_id), 0);

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = h1.join();
    let _ = h2.join();
}

#[test]
fn test_auto_cooldown_on_429_failover_report_and_ui() {
    let workspace = TestWorkspace::new("pg_429_cooldown");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let stop_flag = Arc::new(AtomicBool::new(false));

    // Upstream #1: returns HTTP 429 Too Many Requests
    let rl_listener = TcpListener::bind("127.0.0.1:0").expect("bind 429 mock");
    let rl_port = rl_listener.local_addr().expect("addr").port();
    let _ = rl_listener.set_nonblocking(true);
    let stop_rl = Arc::clone(&stop_flag);
    let rl_thread = thread::spawn(move || {
        while !stop_rl.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = rl_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 12\r\nConnection: close\r\n\r\nRate limited",
                );
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    // Upstream #2: clean backup returning 200 OK
    let ok_listener = TcpListener::bind("127.0.0.1:0").expect("bind ok mock");
    let ok_port = ok_listener.local_addr().expect("addr").port();
    let _ = ok_listener.set_nonblocking(true);
    let stop_ok = Arc::clone(&stop_flag);
    let ok_thread = thread::spawn(move || {
        while !stop_ok.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = ok_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let body = r#"{"ok":true,"proxy":"clean-backup"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let rl_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{rl_port}"),
                Some("rate-limited"),
                Some("US"),
                None,
            )
            .expect("parse rl"),
        )
        .expect("add rl");
    let ok_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://127.0.0.1:{ok_port}"),
                Some("clean-backup"),
                Some("US"),
                None,
            )
            .expect("parse ok"),
        )
        .expect("add ok");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, test_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    // 1. Plain HTTP request hits 429 proxy first, puts it in cooldown, and transparently fails over to clean backup
    let mut client = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    client
        .write_all(b"GET http://api.example.com/v1/items HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .expect("write");
    let resp = read_full_response(&mut client);
    assert!(
        resp.contains("HTTP/1.1 200 OK") && resp.contains("clean-backup"),
        "HTTP 429 must trigger cooldown and transparent failover to backup proxy, got: {resp}"
    );

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let rl_proxy = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == rl_id)
        .expect("rl proxy");
    assert!(
        !rl_proxy.is_in_cooldown(now_secs),
        "429 on api.example.com must be provider-scoped, not global cooldown"
    );
    let mut client2 = TcpStream::connect(format!("127.0.0.1:{test_port}")).expect("connect2");
    client2
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout2");
    client2
        .write_all(
            b"GET http://api.example.com/v1/items2 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        )
        .expect("write2");
    let resp2 = read_full_response(&mut client2);
    assert!(
        resp2.contains("HTTP/1.1 200 OK") && resp2.contains("clean-backup"),
        "Second request to api.example.com must skip cooled-down proxy for provider 'example', got: {resp2}"
    );

    // 2. POST /proxies/report with status_code 429 places backup proxy into cooldown
    let report_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": {
                "id": ok_id,
                "success": false,
                "status_code": 429,
                "reason": "Target rate limit exceeded"
            }
        }),
        &service,
    );
    assert_eq!(report_resp["status"], 200);
    let report_json: serde_json::Value =
        serde_json::from_str(report_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(report_json["cooldown"], true);

    let ok_proxy = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == ok_id)
        .expect("ok proxy");
    assert!(ok_proxy.is_in_cooldown(now_secs));

    // 3. Dashboard UI renders Cooldown badge and Load Balancer / Access Control inputs
    let html = proxy_guard::ui::render_dashboard_html(&service);
    assert!(html.contains("Cooldown ("), "UI must render Cooldown badge");
    assert!(html.contains("id=\"mpClientAllowlist\""));
    assert!(html.contains("id=\"mpMaxConcurrent\""));
    assert!(html.contains("saveClientAllowlist()"));
    assert!(html.contains("saveMaxConcurrentPerProxy()"));

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = rl_thread.join();
    let _ = ok_thread.join();
}

#[test]
fn test_authenticated_socks5_auto_bridges_playwright_config_over_http() {
    use proxy_guard::proxy_server::utils::base64_encode;

    // 1. Start a mock authenticated SOCKS5 upstream server (RFC 1928 + RFC 1929)
    let socks_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let socks_port = socks_listener.local_addr().expect("socks addr").port();
    let observed_auth = Arc::new(std::sync::Mutex::new(None::<(String, String)>));
    let observed_auth_clone = Arc::clone(&observed_auth);

    let socks_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = socks_listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            // Greeting: VER=5, NMETHODS, METHODS...
            let mut hdr = [0u8; 2];
            if s.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 {
                return;
            }
            let mut methods = vec![0u8; usize::from(hdr[1])];
            if s.read_exact(&mut methods).is_err() {
                return;
            }
            // Require RFC 1929 username/password auth (0x02)
            let _ = s.write_all(&[0x05, 0x02]);
            let mut auth_hdr = [0u8; 2];
            if s.read_exact(&mut auth_hdr).is_err() || auth_hdr[0] != 0x01 {
                return;
            }
            let mut user_buf = vec![0u8; usize::from(auth_hdr[1])];
            if s.read_exact(&mut user_buf).is_err() {
                return;
            }
            let mut plen = [0u8; 1];
            if s.read_exact(&mut plen).is_err() {
                return;
            }
            let mut pass_buf = vec![0u8; usize::from(plen[0])];
            if s.read_exact(&mut pass_buf).is_err() {
                return;
            }
            let user = String::from_utf8_lossy(&user_buf).to_string();
            let pass = String::from_utf8_lossy(&pass_buf).to_string();
            if let Ok(mut g) = observed_auth_clone.lock() {
                *g = Some((user, pass));
            }
            let _ = s.write_all(&[0x01, 0x00]); // Auth OK

            // CONNECT request: VER, CMD, RSV, ATYP, ...
            let mut req_hdr = [0u8; 4];
            if s.read_exact(&mut req_hdr).is_err() {
                return;
            }
            match req_hdr[3] {
                0x01 => {
                    let mut b = [0u8; 6];
                    let _ = s.read_exact(&mut b);
                }
                0x03 => {
                    let mut dlen = [0u8; 1];
                    if s.read_exact(&mut dlen).is_ok() {
                        let mut b = vec![0u8; usize::from(dlen[0]) + 2];
                        let _ = s.read_exact(&mut b);
                    }
                }
                0x04 => {
                    let mut b = [0u8; 18];
                    let _ = s.read_exact(&mut b);
                }
                _ => return,
            }
            // Reply success
            let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
            // Echo a single tunneled payload from the browser client
            let mut payload = [0u8; 64];
            if let Ok(n) = s.read(&mut payload) {
                if n > 0 {
                    let _ = s.write_all(b"SOCKS5_BRIDGE_OK:");
                    let _ = s.write_all(&payload[..n]);
                    let _ = s.flush();
                }
            }
        }
    });

    // 2. Start Proxy Guard local HTTP→SOCKS5 bridge on ephemeral port
    let workspace = TestWorkspace::new("socks5_playwright_bridge");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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
    let socks_url = format!(
        "socks5://resi_user-country-us-session-111-ttl-300:secret_pw@127.0.0.1:{socks_port}"
    );
    let mut proxy = UpstreamProxy::parse(&socks_url, Some("Bifrost Test"), Some("US"), None)
        .expect("parse socks5 proxy");
    proxy.pool_name = Some("residential".to_string());
    service.add_proxy(proxy).expect("add socks5 proxy");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, bridge_port) = server.start_background().expect("start bridge");
    service.set_runtime_proxy_listener_port(bridge_port);
    thread::sleep(Duration::from_millis(40));

    // 3. POST /proxies/next (default mode, NO mode=intercept) auto-bridges playwright_config to http://
    let next_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "country": "US", "session_id": "camoufox1" }
        }),
        &service,
    );
    assert_eq!(next_resp["status"], 200);
    let next_json: serde_json::Value =
        serde_json::from_str(next_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(next_json["playwright_socks5_bridged"], true);
    assert_eq!(
        next_json["playwright_config"]["server"].as_str(),
        Some(format!("http://127.0.0.1:{bridge_port}").as_str()),
        "playwright_config.server must be http:// bridge (Playwright rejects authenticated socks5://)"
    );
    let pw_user = next_json["playwright_config"]["username"]
        .as_str()
        .expect("pw username");
    let pw_pass = next_json["playwright_config"]["password"]
        .as_str()
        .expect("pw password");
    assert!(
        next_json["proxy"]["url"]
            .as_str()
            .unwrap_or("")
            .starts_with("socks5://"),
        "raw proxy.url should remain socks5:// for CLI/httpx clients"
    );

    // 4. MCP get_next_proxy also auto-bridges playwright_config to http://
    let mcp_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/tools/call",
            "body": { "name": "get_next_proxy", "arguments": { "country": "US" } }
        }),
        &service,
    );
    assert_eq!(mcp_resp["status"], 200);
    let mcp_outer: serde_json::Value =
        serde_json::from_str(mcp_resp["body"].as_str().unwrap_or("{}")).expect("mcp json");
    let mcp_inner: serde_json::Value =
        serde_json::from_str(mcp_outer["content"][0]["text"].as_str().unwrap_or("{}"))
            .expect("mcp inner");
    assert_eq!(mcp_inner["playwright_socks5_bridged"], true);
    assert_eq!(
        mcp_inner["playwright_config"]["server"].as_str(),
        Some(format!("http://127.0.0.1:{bridge_port}").as_str())
    );

    // 5. Simulate Camoufox/Playwright HTTP CONNECT using playwright_config through the HTTP→SOCKS5 bridge
    let mut client =
        TcpStream::connect(format!("127.0.0.1:{bridge_port}")).expect("connect bridge");
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let auth_b64 = base64_encode(format!("{pw_user}:{pw_pass}").as_bytes());
    let connect_req = format!(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
    );
    client
        .write_all(connect_req.as_bytes())
        .expect("write connect");
    let mut resp_buf = [0u8; 256];
    let n = client.read(&mut resp_buf).expect("read connect resp");
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp_str.contains("200 Connection Established"),
        "expected 200 Connection Established from HTTP→SOCKS5 bridge, got: {resp_str}"
    );

    client.write_all(b"HELLO_CAMOUFOX").expect("write tunneled");
    let mut echo_buf = [0u8; 31];
    client.read_exact(&mut echo_buf).expect("read echoed");
    let echo_str = String::from_utf8_lossy(&echo_buf);
    assert_eq!(echo_str, "SOCKS5_BRIDGE_OK:HELLO_CAMOUFOX");

    let auth_seen = observed_auth.lock().expect("lock").clone();
    let (seen_user, seen_pass) = auth_seen.expect("mock socks5 must receive RFC 1929 auth");
    assert!(
        seen_user.starts_with("resi_user-country-us-session-") && seen_user.ends_with("-ttl-300"),
        "unexpected upstream socks5 username: {seen_user}"
    );
    assert_eq!(seen_pass, "secret_pw");

    shutdown.store(true, Ordering::Relaxed);
    let _ = socks_thread.join();

    // 6. Remote client behind Cloudflare without public host must NOT receive unreachable http://127.0.0.1:3128
    let remote_cf_resp = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "headers": {
                "host": "gateway.example.com",
                "cf-ray": "abc123-SIN",
                "cf-connecting-ip": "203.0.113.23"
            },
            "body": { "country": "US", "session_id": "remote1" }
        }),
        &service,
    );
    assert_eq!(remote_cf_resp["status"], 200);
    let remote_cf_json: serde_json::Value =
        serde_json::from_str(remote_cf_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(remote_cf_json["playwright_socks5_bridged"], false);
    assert_eq!(
        remote_cf_json["playwright_config"]["server"].as_str(),
        Some(format!("socks5://127.0.0.1:{socks_port}").as_str())
    );
}

#[test]
fn test_provider_scoped_429_failover_isolates_providers_on_data_plane() {
    use proxy_guard::ports::ProxyPoolManagementPort;
    use proxy_guard::proxy_pool::ProxyPool;
    use proxy_guard::proxy_server::utils::base64_encode;
    use proxy_guard::storage::FileStorageAdapter;

    let temp_dir =
        std::env::temp_dir().join(format!("pg_provider_429_isolation_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));

    let stop_flag = Arc::new(AtomicBool::new(false));

    // Mock upstream 1: returns 429 for app.example, 200 OK ("ip1-domain") for services.domain.example
    let up1 = TcpListener::bind("127.0.0.1:0").expect("bind up1");
    let up1_port = up1.local_addr().expect("addr1").port();
    up1.set_nonblocking(true).expect("nb1");
    let stop1 = Arc::clone(&stop_flag);
    let t1 = thread::spawn(move || {
        while !stop1.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = up1.accept() {
                s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("app.example") {
                    let _ = s.write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nwait");
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nip1-domain");
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    // Mock upstream 2: returns 200 OK ("ip2-muse")
    let up2 = TcpListener::bind("127.0.0.1:0").expect("bind up2");
    let up2_port = up2.local_addr().expect("addr2").port();
    up2.set_nonblocking(true).expect("nb2");
    let stop2 = Arc::clone(&stop_flag);
    let t2 = thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = up2.accept() {
                s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nip2-muse",
                );
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let p1 = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{up1_port}"),
        Some("IP-1"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("p1");
    let p2 = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{up2_port}"),
        Some("IP-2"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("p2");
    let id1 = service.add_proxy(p1).expect("add p1");
    let _id2 = service.add_proxy(p2).expect("add p2");
    // Give IP-1 an existing healthy baseline on domain (10_000 bps)
    service.record_provider_proxy_outcome(&id1, "domain", true);

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    // 1. Request to app.example hits IP-1 (429), cools down IP-1 ONLY for "muse", and fails over to IP-2
    let muse_auth = base64_encode(b"~US~worker1~clean:x");
    let mut c1 = TcpStream::connect(format!("127.0.0.1:{port}")).expect("c1");
    c1.set_read_timeout(Some(Duration::from_secs(5))).ok();
    c1.write_all(
        format!(
            "GET http://api.app.example/v1/test HTTP/1.1\r\nHost: api.app.example\r\nProxy-Authorization: Basic {muse_auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("w1");
    let r1 = read_full_response(&mut c1);
    assert!(
        r1.contains("200 OK") && r1.contains("ip2-muse"),
        "app.example 429 must fail over to ip2-muse, got: {r1}"
    );

    // 2. Request to services.domain.example from a caller MUST still be able to use IP-1!
    let domain_auth = base64_encode(b"~US~worker2~domain~clean:x");
    let mut c2 = TcpStream::connect(format!("127.0.0.1:{port}")).expect("c2");
    c2.set_read_timeout(Some(Duration::from_secs(5))).ok();
    c2.write_all(
        format!(
            "GET http://services.domain.example/rest/v2 HTTP/1.1\r\nHost: services.domain.example\r\nProxy-Authorization: Basic {domain_auth}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("w2");
    let r2 = read_full_response(&mut c2);
    assert!(
        r2.contains("200 OK") && r2.contains("ip1-domain"),
        "services.domain.example must still use IP-1 after app.example 429, got: {r2}"
    );

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = t1.join();
    let _ = t2.join();
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_http_cache_never_caches_dynamic_ip_auth_captcha_and_allows_static_cdns() {
    use proxy_guard::http_cache::HttpResponseCache;

    let cache = HttpResponseCache::new(HttpCacheConfig::default());
    let cfg = cache.config();
    assert_eq!(
        cfg.domain_ttl_overrides.get("cdn.jsdelivr.net").copied(),
        Some(86_400)
    );
    assert_eq!(
        cfg.domain_ttl_overrides.get("content.sheerid.com").copied(),
        Some(86_400)
    );
    assert_eq!(
        cfg.domain_ttl_overrides
            .get("assets-resources.sheerid.com")
            .copied(),
        Some(86_400)
    );
    assert_eq!(
        cfg.domain_ttl_overrides
            .get("orgsearch.sheerid.net")
            .copied(),
        Some(3_600)
    );

    let req_hdrs = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    for never_url in [
        "http://api.ipify.org/?format=json",
        "http://ipinfo.io/json",
        "http://ip-api.com/json",
        "http://accounts.google.com/ServiceLogin",
        "http://one.google.com/status",
        "http://challenges.cloudflare.com/turnstile/v0/api.js",
        "http://brunhild.challenges.cloudflare.com/cdn-cgi/challenge-platform/h/g",
        "http://apac01.safelinks.protection.outlook.com/?url=x",
        "http://services.sheerid.com/rest/v2/program",
        "http://dt.sheerid.com/fp/tags.js",
        "http://fn.us.dt.sheerid.com/fp/tags.js",
        "http://api.muse.ai/v1/files",
    ] {
        assert!(
            !cache.is_request_cacheable("GET", never_url, req_hdrs),
            "Dynamic/sensitive URL must never be cached: {never_url}"
        );
    }

    for ok_url in [
        "http://cdn.jsdelivr.net/npm/lucide@0.1.0/dist/lucide.min.js",
        "http://content.sheerid.com/static/app.js",
        "http://assets-resources.sheerid.com/images/badge.svg",
        "http://orgsearch.sheerid.net/rest/v2/organization?name=MIT",
    ] {
        assert!(
            cache.is_request_cacheable("GET", ok_url, req_hdrs),
            "Static CDN/lookup URL should be cacheable: {ok_url}"
        );
    }
}

#[test]
fn test_socks5_probe_and_https_tls_failure_reporting() {
    use proxy_guard::proxy_server::probe::probe_upstream_proxy;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (socks_port, socks_hits, _targets, socks_thread) =
        spawn_mock_socks5_tunnel_upstream("socks5-probe", Arc::clone(&stop_flag));

    // Mock SOCKS5 tunnel rejects non-TLS HTTP bytes on an https:// target instead of falsely reporting ok=true
    let proxy = UpstreamProxy::parse(
        &format!("socks5://127.0.0.1:{socks_port}"),
        Some("mock-socks5"),
        Some("US"),
        None,
    )
    .expect("parse socks5");
    let res = probe_upstream_proxy(&proxy, "https://1.1.1.1/?format=json", 2)
        .expect("probe should return structured result");
    assert_eq!(socks_hits.load(Ordering::Relaxed), 1);
    assert!(
        !res.ok,
        "Non-TLS echo over SOCKS5 must fail HTTPS TLS check"
    );
    assert!(
        res.error
            .as_deref()
            .is_some_and(|e| e.contains("TLS handshake over SOCKS5 tunnel failed")),
        "Unexpected error message: {:?}",
        res.error
    );

    stop_flag.store(true, Ordering::Relaxed);
    let _ = socks_thread.join();
}

#[test]
fn test_socks5_probe_http_target_with_auth_returns_exit_ip_and_cache_ttl_override_works() {
    use proxy_guard::http_cache::{CacheLookup, HttpResponseCache};
    use proxy_guard::proxy_server::probe::probe_upstream_proxy;

    // 1. Verify HttpResponseCache respects 3600s max-age & domain_ttl_overrides for orgsearch.sheerid.net
    let cache = HttpResponseCache::new(HttpCacheConfig::default());
    let key = HttpResponseCache::cache_key(
        "GET",
        "http://orgsearch.sheerid.net/rest/v2/organization?name=MIT",
    );
    let raw_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=3600\r\nETag: \"org-v1\"\r\nContent-Length: 10\r\n\r\n{\"ok\":true}";
    assert!(cache.store(
        &key,
        "http://orgsearch.sheerid.net/rest/v2/organization?name=MIT",
        raw_resp
    ));
    assert!(matches!(cache.lookup(&key), CacheLookup::Hit(_)));

    // 2. Verify authenticated SOCKS5 upstream probe over plain HTTP parses exit_ip & HTTP 200
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock auth socks5");
    let port = listener.local_addr().expect("addr").port();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut greet_hdr = [0u8; 2];
                if s.read_exact(&mut greet_hdr).is_err() {
                    continue;
                }
                let mut methods = vec![0u8; usize::from(greet_hdr[1])];
                if s.read_exact(&mut methods).is_err() {
                    continue;
                }
                let _ = s.write_all(&[0x05, 0x02]);
                let mut auth_hdr = [0u8; 2];
                if s.read_exact(&mut auth_hdr).is_err() {
                    continue;
                }
                let ulen = usize::from(auth_hdr[1]);
                let mut ubuf = vec![0u8; ulen + 1];
                if s.read_exact(&mut ubuf).is_err() {
                    continue;
                }
                let plen = usize::from(ubuf[ulen]);
                let mut pbuf = vec![0u8; plen];
                if s.read_exact(&mut pbuf).is_err() {
                    continue;
                }
                let ok_auth = &ubuf[..ulen] == b"s5user" && pbuf == b"s5pass";
                let _ = s.write_all(&[0x01, if ok_auth { 0x00 } else { 0x01 }]);
                if !ok_auth {
                    continue;
                }
                let mut req_hdr = [0u8; 5];
                if s.read_exact(&mut req_hdr).is_err() {
                    continue;
                }
                let dlen = usize::from(req_hdr[4]);
                let mut rest = vec![0u8; dlen + 2];
                if s.read_exact(&mut rest).is_err() {
                    continue;
                }
                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]);
                let mut req_buf = Vec::with_capacity(512);
                let mut chunk = [0u8; 256];
                while let Ok(n) = s.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() >= 4096 {
                        break;
                    }
                }
                let body = r#"{"ip":"198.51.100.42"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let proxy = UpstreamProxy::parse(
        &format!("socks5://s5user:s5pass@127.0.0.1:{port}"),
        Some("auth-s5"),
        Some("US"),
        None,
    )
    .expect("parse auth socks5");
    let res = probe_upstream_proxy(&proxy, "http://1.1.1.1/?format=json", 2)
        .expect("probe should succeed");
    assert!(
        res.ok,
        "Authenticated SOCKS5 HTTP probe failed: {:?}",
        res.error
    );
    assert_eq!(res.http_status, Some(200));
    assert_eq!(res.exit_ip.as_deref(), Some("198.51.100.42"));

    stop_flag.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_http_cache_ttl_honors_short_max_age_and_deterministic_override() {
    use proxy_guard::http_cache::{CacheLookup, HttpResponseCache};

    let mut cfg = HttpCacheConfig::default();
    cfg.domain_ttl_overrides
        .insert("sub.cdn.jsdelivr.net".to_string(), 120);
    let cache = HttpResponseCache::new(cfg);

    // 1. Short origin max-age=60 on cdn.jsdelivr.net must NOT be inflated to 86_400
    let k1 = HttpResponseCache::cache_key("GET", "http://cdn.jsdelivr.net/npm/pkg/a.js");
    let resp1 =
        b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: 2\r\n\r\nhi";
    assert!(cache.store(&k1, "http://cdn.jsdelivr.net/npm/pkg/a.js", resp1));
    let remaining1 = match cache.lookup(&k1) {
        CacheLookup::Hit(hit) => hit
            .expires_at
            .saturating_duration_since(std::time::Instant::now())
            .as_secs(),
        other => panic!("expected hit, got {other:?}"),
    };
    assert!(remaining1 <= 60, "expected <= 60s TTL, got {remaining1}s");

    // 2. More specific domain override (sub.cdn.jsdelivr.net -> 120s) wins deterministically over cdn.jsdelivr.net (86_400s)
    let k2 = HttpResponseCache::cache_key("GET", "http://sub.cdn.jsdelivr.net/npm/pkg/b.js");
    let resp2 =
        b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=500\r\nContent-Length: 2\r\n\r\nhi";
    assert!(cache.store(&k2, "http://sub.cdn.jsdelivr.net/npm/pkg/b.js", resp2));
    let remaining2 = match cache.lookup(&k2) {
        CacheLookup::Hit(hit) => hit
            .expires_at
            .saturating_duration_since(std::time::Instant::now())
            .as_secs(),
        other => panic!("expected hit, got {other:?}"),
    };
    assert!(
        remaining2 > 60 && remaining2 <= 120,
        "expected specific 120s override, got {remaining2}s"
    );
}

#[test]
fn test_socks5_probe_sets_auth_error_on_rejection_and_decodes_chunked_body() {
    use proxy_guard::proxy_server::probe::probe_upstream_proxy;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let port = listener.local_addr().expect("addr").port();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut greet_hdr = [0u8; 2];
                if s.read_exact(&mut greet_hdr).is_err() {
                    continue;
                }
                let mut methods = vec![0u8; usize::from(greet_hdr[1])];
                if s.read_exact(&mut methods).is_err() {
                    continue;
                }
                let _ = s.write_all(&[0x05, 0x02]);
                let mut auth_hdr = [0u8; 2];
                if s.read_exact(&mut auth_hdr).is_err() {
                    continue;
                }
                let ulen = usize::from(auth_hdr[1]);
                let mut ubuf = vec![0u8; ulen + 1];
                if s.read_exact(&mut ubuf).is_err() {
                    continue;
                }
                let plen = usize::from(ubuf[ulen]);
                let mut pbuf = vec![0u8; plen];
                if s.read_exact(&mut pbuf).is_err() {
                    continue;
                }
                let ok_auth = &ubuf[..ulen] == b"gooduser" && pbuf == b"goodpass";
                let _ = s.write_all(&[0x01, if ok_auth { 0x00 } else { 0x01 }]);
                if !ok_auth {
                    continue;
                }
                let mut req_hdr = [0u8; 5];
                if s.read_exact(&mut req_hdr).is_err() {
                    continue;
                }
                let mut rest = vec![0u8; usize::from(req_hdr[4]) + 2];
                if s.read_exact(&mut rest).is_err() {
                    continue;
                }
                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]);
                let mut req_buf = Vec::with_capacity(256);
                let mut chunk = [0u8; 256];
                while let Ok(n) = s.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n15\r\n{\"ip\":\"203.0.113.77\"}\r\n0\r\n\r\n";
                let _ = s.write_all(chunked);
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let bad_proxy = UpstreamProxy::parse(
        &format!("socks5://baduser:badpass@127.0.0.1:{port}"),
        None,
        None,
        None,
    )
    .expect("parse bad socks5");
    let bad_res = probe_upstream_proxy(&bad_proxy, "http://1.1.1.1/", 2).expect("probe");
    assert!(!bad_res.ok);
    assert!(
        bad_res.auth_error,
        "SOCKS5 auth rejection must set auth_error=true"
    );

    let good_proxy = UpstreamProxy::parse(
        &format!("socks5://gooduser:goodpass@127.0.0.1:{port}"),
        None,
        None,
        None,
    )
    .expect("parse good socks5");
    let good_res = probe_upstream_proxy(&good_proxy, "http://1.1.1.1/", 2).expect("probe");
    assert!(
        good_res.ok,
        "expected chunked probe ok: {:?}",
        good_res.error
    );
    assert_eq!(good_res.exit_ip.as_deref(), Some("203.0.113.77"));

    stop_flag.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_data_plane_round_robin_flag_rotates_instead_of_keeping_proxy() {
    let workspace = TestWorkspace::new("pg_dp_round_robin_flag");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));

    let (p1_port, p1_hits, _p1_thread) = spawn_tagged_mock_upstream("rr-one", 20);
    let (p2_port, p2_hits, _p2_thread) = spawn_tagged_mock_upstream("rr-two", 20);

    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://u1:p1@127.0.0.1:{p1_port}"),
                Some("static-1"),
                Some("US"),
                Some(vec!["static_ip".to_string()]),
            )
            .expect("p1"),
        )
        .expect("add p1");
    service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://u2:p2@127.0.0.1:{p2_port}"),
                Some("static-2"),
                Some("US"),
                Some(vec!["static_ip".to_string()]),
            )
            .expect("p2"),
        )
        .expect("add p2");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    let send_req = |auth_user: &str, extra_hdr: &str, step: usize| -> String {
        let auth = base64_encode(format!("{auth_user}:x").as_bytes());
        let mut c = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        c.write_all(
            format!(
                "GET http://example.com/step-{step} HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {auth}\r\n{extra_hdr}Connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .expect("write");
        let resp = read_full_response(&mut c);
        assert!(resp.contains("200 OK"), "Got: {resp}");
        resp
    };

    let mut kept_bodies = Vec::new();
    for i in 0..3 {
        kept_bodies.push(send_req("worker-sticky", "", i));
    }
    assert!(
        kept_bodies.iter().all(|b| b == &kept_bodies[0]),
        "Baseline lease_affinity must keep same proxy: {kept_bodies:?}"
    );

    let rr_acc = [
        send_req("rr", "", 10),
        send_req("rr", "", 11),
        send_req("rr", "", 12),
        send_req("rr", "", 13),
    ];
    assert!(
        rr_acc.iter().any(|b| b.ends_with("rr-one"))
            && rr_acc.iter().any(|b| b.ends_with("rr-two")),
        "Account `rr` must round-robin both proxies: {rr_acc:?}"
    );

    let rr_tilde = [
        send_req("~US~worker-sticky~rr", "", 20),
        send_req("~US~worker-sticky~rr", "", 21),
    ];
    assert_ne!(
        rr_tilde[0], rr_tilde[1],
        "Tilde `~rr` must rotate across proxies: {rr_tilde:?}"
    );

    let rr_hdr = [
        send_req("worker-sticky", "X-Proxy-Round-Robin: true\r\n", 30),
        send_req("worker-sticky", "X-Proxy-Round-Robin: true\r\n", 31),
    ];
    assert_ne!(
        rr_hdr[0], rr_hdr[1],
        "X-Proxy-Round-Robin header must rotate across proxies: {rr_hdr:?}"
    );

    let rr_strat_hdr = [
        send_req("worker-sticky", "X-Proxy-Strategy: round_robin\r\n", 40),
        send_req("worker-sticky", "X-Proxy-Strategy: round_robin\r\n", 41),
    ];
    assert_ne!(
        rr_strat_hdr[0], rr_strat_hdr[1],
        "X-Proxy-Strategy: round_robin must disable lease_affinity: {rr_strat_hdr:?}"
    );

    assert!(p1_hits.load(Ordering::Relaxed) >= 4);
    assert!(p2_hits.load(Ordering::Relaxed) >= 4);

    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn test_http_proxy_probe_uses_absolute_form_and_falls_back_to_connect_on_503() {
    use proxy_guard::proxy_server::probe::probe_upstream_proxy;

    let stop_flag = Arc::new(AtomicBool::new(false));

    // 1. Strict forward proxy: rejects origin-form (`GET /ip`) with 503, accepts absolute-form (`GET http://93.184.216.34/ip`)
    let abs_listener = TcpListener::bind("127.0.0.1:0").expect("bind abs mock");
    let abs_port = abs_listener.local_addr().expect("abs addr").port();
    let _ = abs_listener.set_nonblocking(true);
    let stop_abs = Arc::clone(&stop_flag);
    let abs_thread = thread::spawn(move || {
        while !stop_abs.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = abs_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET http://93.184.216.34/ip HTTP/1.1") {
                    let body = r#"{"ip":"198.51.100.88"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let abs_proxy = UpstreamProxy::parse(
        &format!("http://user1:pass1@127.0.0.1:{abs_port}"),
        Some("strict-abs"),
        Some("VN"),
        None,
    )
    .expect("parse abs proxy");
    let abs_res = probe_upstream_proxy(&abs_proxy, "http://93.184.216.34/ip", 3).expect("probe");
    assert!(
        abs_res.ok,
        "Probe must send absolute-form GET to HTTP proxy, got: {:?}",
        abs_res
    );
    assert_eq!(abs_res.http_status, Some(200));
    assert_eq!(abs_res.exit_ip.as_deref(), Some("198.51.100.88"));

    // 2. CONNECT-only proxy: returns 503 on direct GET, succeeds when probe falls back to CONNECT tunnel
    let conn_listener = TcpListener::bind("127.0.0.1:0").expect("bind connect-only mock");
    let conn_port = conn_listener.local_addr().expect("conn addr").port();
    let _ = conn_listener.set_nonblocking(true);
    let stop_conn = Arc::clone(&stop_flag);
    let conn_thread = thread::spawn(move || {
        while !stop_conn.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = conn_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("CONNECT 93.184.216.34:80 HTTP/1.1") {
                    let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    let _ = s.flush();
                    let mut inner_buf = [0u8; 2048];
                    let _ = s.read(&mut inner_buf);
                    let body = r#"{"ip":"198.51.100.99"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let conn_proxy = UpstreamProxy::parse(
        &format!("http://user1:pass1@127.0.0.1:{conn_port}"),
        Some("connect-only"),
        Some("VN"),
        None,
    )
    .expect("parse connect-only");
    let conn_res = probe_upstream_proxy(&conn_proxy, "http://93.184.216.34/ip", 3).expect("probe");
    assert!(
        conn_res.ok,
        "Probe must fall back to CONNECT tunnel when direct GET returns 503, got: {:?}",
        conn_res
    );
    assert_eq!(conn_res.http_status, Some(200));
    assert_eq!(conn_res.exit_ip.as_deref(), Some("198.51.100.99"));

    // 3. Proxy returning 503 on GET and 407 on CONNECT must surface auth_error=true (HTTP 407)
    let conn407_listener = TcpListener::bind("127.0.0.1:0").expect("bind 503/407 mock");
    let conn407_port = conn407_listener.local_addr().expect("407 addr").port();
    let _ = conn407_listener.set_nonblocking(true);
    let stop_407 = Arc::clone(&stop_flag);
    let conn407_thread = thread::spawn(move || {
        while !stop_407.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = conn407_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("CONNECT ") {
                    let _ = s.write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let conn407_proxy = UpstreamProxy::parse(
        &format!("http://user1:badpass@127.0.0.1:{conn407_port}"),
        Some("connect-407"),
        Some("VN"),
        None,
    )
    .expect("parse 503/407");
    let conn407_res =
        probe_upstream_proxy(&conn407_proxy, "http://93.184.216.34/ip", 3).expect("probe");
    assert!(!conn407_res.ok);
    assert!(
        conn407_res.auth_error,
        "407 on fallback CONNECT must set auth_error=true, got: {:?}",
        conn407_res
    );
    assert_eq!(conn407_res.http_status, Some(407));

    // 4. Proxy returning 503 on both GET and CONNECT must report HTTP 503 cleanly
    let dead503_listener = TcpListener::bind("127.0.0.1:0").expect("bind 503 mock");
    let dead503_port = dead503_listener.local_addr().expect("503 addr").port();
    let _ = dead503_listener.set_nonblocking(true);
    let stop_503 = Arc::clone(&stop_flag);
    let dead503_thread = thread::spawn(move || {
        while !stop_503.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = dead503_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let dead503_proxy = UpstreamProxy::parse(
        &format!("http://user1:pass1@127.0.0.1:{dead503_port}"),
        Some("dead-503"),
        Some("VN"),
        None,
    )
    .expect("parse 503");
    let dead503_res =
        probe_upstream_proxy(&dead503_proxy, "http://93.184.216.34/ip", 3).expect("probe");
    assert!(!dead503_res.ok);
    assert_eq!(dead503_res.http_status, Some(503));
    assert!(
        dead503_res
            .error
            .as_deref()
            .is_some_and(|e| e.contains("503")),
        "Expected HTTP 503 error, got: {:?}",
        dead503_res.error
    );

    stop_flag.store(true, Ordering::Relaxed);
    let _ = abs_thread.join();
    let _ = conn_thread.join();
    let _ = conn407_thread.join();
    let _ = dead503_thread.join();
}

#[test]
fn test_https_target_probe_sends_connect_with_port_and_verifies_tls() {
    use proxy_guard::proxy_server::probe::probe_upstream_proxy;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (proxy_port, _hits, targets, proxy_thread) =
        spawn_mock_http_connect_tunnel_upstream("https-probe", Arc::clone(&stop_flag));

    let proxy = UpstreamProxy::parse(
        &format!("http://u1:p1@127.0.0.1:{proxy_port}"),
        Some("http-connect-https"),
        Some("US"),
        None,
    )
    .expect("parse proxy");

    // Non-TLS echo after CONNECT 200 must fail the HTTPS TLS handshake check (not falsely succeed)
    // AND the CONNECT request line MUST include `:443` (`CONNECT 1.1.1.1:443 HTTP/1.1`).
    let res = probe_upstream_proxy(&proxy, "https://1.1.1.1/?format=json", 2)
        .expect("probe should return structured result");
    assert!(
        !res.ok,
        "Non-TLS echo over HTTP CONNECT must fail HTTPS TLS check: {:?}",
        res
    );
    assert!(
        res.error
            .as_deref()
            .is_some_and(|e| e.contains("TLS handshake")),
        "Expected TLS handshake error, got: {:?}",
        res.error
    );
    let recorded_targets = targets.lock().expect("lock targets");
    assert_eq!(
        recorded_targets.first().map(String::as_str),
        Some("CONNECT 1.1.1.1:443 HTTP/1.1"),
        "CONNECT request line must include explicit :443 port, got: {:?}",
        *recorded_targets
    );

    stop_flag.store(true, Ordering::Relaxed);
    let _ = proxy_thread.join();
}

#[test]
fn test_live_proxy_server_enforces_resi_allowed_providers_over_http_connect_and_socks5() {
    use proxy_guard::proxy_server::utils::base64_encode;

    let workspace = TestWorkspace::new("pg_live_resi_allowed_providers");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (resi_port, resi_hits, _resi_targets, resi_thread) =
        spawn_mock_http_connect_tunnel_upstream("RESI", Arc::clone(&stop_flag));
    let (static_port, static_hits, _static_targets, static_thread) =
        spawn_mock_http_connect_tunnel_upstream("STATIC", Arc::clone(&stop_flag));

    // Register RESI (DE) and Static (US) upstreams
    let mut resi_proxy = UpstreamProxy::parse(
        &format!("http://customer-resi_u1:pass@127.0.0.1:{resi_port}"),
        Some("Live Resi"),
        Some("DE"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi");
    resi_proxy.pool_name = Some("residential".to_string());
    service.add_proxy(resi_proxy).expect("add resi");

    let mut static_proxy = UpstreamProxy::parse(
        &format!("http://static_u1:pass@127.0.0.1:{static_port}"),
        Some("Live Static"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse static");
    static_proxy.pool_name = Some("static_ip".to_string());
    service.add_proxy(static_proxy).expect("add static");

    // Restrict RESI strictly to fixed providers ["meta", "domain"]
    service
        .set_resi_allowed_providers(vec!["meta".to_string(), "domain".to_string()])
        .expect("set resi allowed providers");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, listen_port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    let read_connect_head = |stream: &mut TcpStream| -> String {
        let mut buf = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        while buf.len() < 4096 {
            match stream.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    buf.push(b[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    };

    // 1. Disallowed provider ("muse") requesting RESI pool via HTTP CONNECT -> 502 Bad Gateway, 0 RESI hits
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let auth = base64_encode(b"residential~DE~w1~muse:x");
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).expect("write");
        let resp = read_connect_head(&mut c);
        assert!(
            resp.starts_with("HTTP/1.1 502"),
            "Disallowed provider must fail closed on RESI pool, got: {resp}"
        );
        assert_eq!(resi_hits.load(Ordering::Relaxed), 0);
    }

    // 2. Disallowed provider via SOCKS5 `provider-muse` requesting target -> routes to STATIC (not RESI)
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        c.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        assert_eq!(method_rep, [0x05, 0x02]);
        let auth_rep = socks5_send_rfc1929_auth(&mut c, "provider-muse", "x");
        assert_eq!(auth_rep, [0x01, 0x00]);
        let rep = socks5_connect_domain(&mut c, "example.com", 443);
        assert_eq!(rep[1], 0x00, "Static fallback should succeed");
        c.write_all(b"ping").unwrap();
        let mut echo = [0u8; 32];
        let n = c.read(&mut echo).unwrap_or(0);
        let echo_str = String::from_utf8_lossy(&echo[..n]);
        assert!(
            echo_str.starts_with("STATIC:"),
            "Disallowed provider must route via STATIC, got: {echo_str}"
        );
        assert_eq!(resi_hits.load(Ordering::Relaxed), 0);
        assert_eq!(static_hits.load(Ordering::Relaxed), 1);
    }

    // 3. Allowed provider via HTTP CONNECT (`X-Proxy-Provider: domain` + pool=residential) -> hits RESI
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let auth = base64_encode(b"residential~DE~w1:x");
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {auth}\r\nX-Proxy-Provider: domain\r\n\r\n"
        );
        c.write_all(req.as_bytes()).expect("write");
        let resp = read_connect_head(&mut c);
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "Allowed provider must connect via RESI, got: {resp}"
        );
        c.write_all(b"hello").unwrap();
        let mut echo = [0u8; 32];
        let n = c.read(&mut echo).unwrap_or(0);
        let echo_str = String::from_utf8_lossy(&echo[..n]);
        assert!(
            echo_str.starts_with("RESI:"),
            "Allowed provider must tunnel via RESI, got: {echo_str}"
        );
        assert_eq!(resi_hits.load(Ordering::Relaxed), 1);
    }

    // 4. Allowed provider inferred directly from target host (`auth.meta.com:443`) over SOCKS5 -> hits RESI when DE requested
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        c.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut method_rep = [0u8; 2];
        c.read_exact(&mut method_rep).unwrap();
        assert_eq!(method_rep, [0x05, 0x02]);
        let auth_rep = socks5_send_rfc1929_auth(&mut c, "cc-DE", "x");
        assert_eq!(auth_rep, [0x01, 0x00]);
        let rep = socks5_connect_domain(&mut c, "auth.meta.com", 443);
        assert_eq!(rep[1], 0x00, "Inferred 'meta' provider must allow RESI DE");
        c.write_all(b"meta").unwrap();
        let mut echo = [0u8; 32];
        let n = c.read(&mut echo).unwrap_or(0);
        let echo_str = String::from_utf8_lossy(&echo[..n]);
        assert!(
            echo_str.starts_with("RESI:"),
            "Inferred meta target must route via RESI DE, got: {echo_str}"
        );
        assert_eq!(resi_hits.load(Ordering::Relaxed), 2);
    }

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = resi_thread.join();
    let _ = static_thread.join();
}

#[test]
fn test_socks5_udp_relay_partitioned_by_inferred_resi_provider() {
    let workspace = TestWorkspace::new("pg_socks5_udp_resi_provider_key");
    let storage = Arc::new(FileStorageAdapter::new(&workspace.path));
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

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (s5_port, udp_hits, udp_targets, s5_thread) =
        spawn_mock_socks5_udp_upstream("upuser", "uppass", "resi-udp", Arc::clone(&stop_flag));

    let mut resi_proxy = UpstreamProxy::parse(
        &format!("socks5://upuser:uppass@127.0.0.1:{s5_port}"),
        Some("RESI UDP"),
        Some("DE"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi socks5 udp");
    resi_proxy.pool_name = Some("residential".to_string());
    service.add_proxy(resi_proxy).expect("add resi proxy");

    service
        .set_resi_allowed_providers(vec!["meta".to_string(), "domain".to_string()])
        .expect("set resi allowed providers");
    // One resident slot: a second upstream association for another permitted provider would
    // be refused, so permitted providers must share the first relay.
    service
        .set_max_concurrent_per_proxy(1)
        .expect("limit proxies to one slot");

    let cfg_set = proxy_guard::handlers::handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "proxy_password": "TopSecretUdpResi!" }
        }),
        &service,
    );
    assert_eq!(cfg_set["status"], 200);

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_handle, port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(40));

    let mut tcp_ctrl = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
    tcp_ctrl.set_read_timeout(Some(Duration::from_secs(5))).ok();
    tcp_ctrl.write_all(&[0x05, 0x01, 0x02]).unwrap();
    let mut mrep = [0u8; 2];
    tcp_ctrl.read_exact(&mut mrep).unwrap();
    assert_eq!(mrep, [0x05, 0x02]);
    assert_eq!(
        socks5_send_rfc1929_auth(&mut tcp_ctrl, "residential~DE", "TopSecretUdpResi!"),
        [0x01, 0x00]
    );
    tcp_ctrl
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    tcp_ctrl.flush().unwrap();
    let mut rep = [0u8; 10];
    tcp_ctrl.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0x00);
    let relay_ip = std::net::Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_addr = std::net::SocketAddr::from((relay_ip, relay_port));

    let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
    client_udp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .ok();
    let mut recv_buf = [0u8; 1024];

    // 1. Allowed provider (`meta` inferred from the target host) dials the RESI relay.
    let allowed = build_client_socks5_udp_domain_pkt(0x00, "auth.meta.com", 443, b"meta-ok");
    client_udp.send_to(&allowed, relay_addr).unwrap();
    let (rn, from_addr) = client_udp
        .recv_from(&mut recv_buf)
        .expect("recv allowed echo");
    assert_eq!(from_addr, relay_addr);
    assert!(recv_buf[..rn].ends_with(b"resi-udp:meta-ok"));

    // 2. A second permitted provider shares that relay despite the single proxy slot.
    let shared = build_client_socks5_udp_domain_pkt(0x00, "domain.example", 443, b"domain-ok");
    client_udp.send_to(&shared, relay_addr).unwrap();
    let (rn, from_addr) = client_udp
        .recv_from(&mut recv_buf)
        .expect("recv shared relay echo");
    assert_eq!(from_addr, relay_addr);
    assert!(recv_buf[..rn].ends_with(b"resi-udp:domain-ok"));

    // 3. A disallowed provider (`example`) must not reuse the cached RESI relay.
    let denied = build_client_socks5_udp_domain_pkt(0x00, "example.com", 443, b"denied");
    client_udp.send_to(&denied, relay_addr).unwrap();
    thread::sleep(Duration::from_millis(300));
    assert!(
        client_udp.recv_from(&mut recv_buf).is_err(),
        "disallowed provider datagram must be dropped instead of reusing the cached meta relay"
    );

    assert_eq!(
        udp_targets.lock().unwrap().as_slice(),
        &[
            "auth.meta.com:443".to_string(),
            "domain.example:443".to_string()
        ]
    );
    assert_eq!(udp_hits.load(Ordering::Relaxed), 2);

    drop(tcp_ctrl);
    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = s5_thread.join();
}
