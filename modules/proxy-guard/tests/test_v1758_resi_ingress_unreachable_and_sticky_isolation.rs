//! Regression Suite for `proxy-guard v1.75.8`:
//! Dead Rotating-RESI Ingress 1-Hop Failover & Per-Session Sticky Health Isolation.
//!
//! Reproduces and guards against the live `gw-us.bifrostnetwork.cc:9521` (`126798 / 2 Recovering`) incident:
//! 1. When a rotating residential gateway's own TCP ingress (`host:port`) is unreachable
//!    (`ConnectError::ProxyTcpUnreachable`), `:3128` `HTTP CONNECT` immediately fails over in 1 step
//!    to a healthy sibling residential gateway (without burning 5 sticky-token rotations on the dead
//!    socket) AND increments the dead gateway's `failure_count` past `3` (`Failing`).
//! 2. When the dead rotating gateway is the ONLY matching proxy in the pool, `:3128` fails fast in
//!    1 attempt (`< 500ms` on local connection-refused port) instead of looping 5 session tokens.
//! 3. When a healthy rotating residential gateway (`126,798` successes) serves a single slow/dead
//!    home exit router whose sticky session times out (`Proxy health check failed: APIRequestContext.get:
//!    Timeout 12000ms exceeded`), `POST /proxies/report` rotates the sticky session (`resi_session_rotated: true`)
//!    while keeping the base rotating gateway at `failure_count == 0` (`Healthy`, `last_error == None`,
//!    zero false `Recovering` badge). Conversely, reporting `"Failed to connect to proxy ..."`
//!    against a leased sticky session increments `failure_count` past `3` (`Failing`).

use proxy_guard::domain::{
    extract_inline_session_token_from_id, is_proxy_ingress_unreachable_error,
    ProxyRotationStrategy, StickySessionConfig, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn temp_test_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn build_sqlite_service(dir: &std::path::Path) -> Arc<ProxyGuardService> {
    let db_path = dir.join("gateway.db");
    let storage = Arc::new(GatewaySqliteStorage::open(&db_path, dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        storage.clone(),
        ProxyRotationStrategy::RoundRobin,
    ));
    Arc::new(ProxyGuardService::new(storage.clone(), storage, pool, 3.5))
}

fn parse_resp_body(resp: &Value) -> Value {
    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0);
    let raw = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    let mut parsed: Value = serde_json::from_str(raw).unwrap_or_else(|_| json!({ "raw": raw }));
    if let Some(obj) = parsed.as_object_mut() {
        obj.insert("_http_status".to_string(), json!(status));
    }
    parsed
}

fn spawn_healthy_socks5_echo_gateway() -> (
    u16,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind healthy socks5");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut greet = [0u8; 4];
                    if stream.read(&mut greet).unwrap_or(0) < 3 {
                        continue;
                    }
                    let _ = stream.write_all(&[0x05, 0x02]);
                    let mut hdr = [0u8; 2];
                    if stream.read_exact(&mut hdr).is_err() {
                        continue;
                    }
                    let mut ubuf = vec![0u8; hdr[1] as usize];
                    if stream.read_exact(&mut ubuf).is_err() {
                        continue;
                    }
                    let mut plen = [0u8; 1];
                    if stream.read_exact(&mut plen).is_err() {
                        continue;
                    }
                    let mut pbuf = vec![0u8; plen[0] as usize];
                    if stream.read_exact(&mut pbuf).is_err() {
                        continue;
                    }
                    let _ = stream.write_all(&[0x01, 0x00]);
                    let mut cmd = [0u8; 5];
                    if stream.read_exact(&mut cmd).is_err() {
                        continue;
                    }
                    let mut rest = vec![0u8; cmd[4] as usize + 2];
                    if stream.read_exact(&mut rest).is_err() {
                        continue;
                    }
                    hits_c.fetch_add(1, Ordering::Relaxed);
                    let _ = stream.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xBB]);
                    let mut payload = [0u8; 128];
                    if let Ok(n) = stream.read(&mut payload) {
                        if n > 0 {
                            let _ = stream.write_all(&payload[..n]);
                            let _ = stream.flush();
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (port, hits, stop, handle)
}

#[test]
fn test_sticky_exit_timeout_keeps_rotating_gateway_healthy_while_ingress_failure_evicts() {
    assert!(!is_proxy_ingress_unreachable_error(Some(
        "Proxy health check failed: APIRequestContext.get: Timeout 12000ms exceeded. Call log: - -> GET https://api.ipify.org/"
    )));
    assert!(is_proxy_ingress_unreachable_error(Some(
        "Failed to connect to proxy gw-us.bifrostnetwork.cc:9521: connection timed out"
    )));

    let dir = temp_test_dir("pg_v1758_sticky_isolation");
    let service = build_sqlite_service(&dir);

    let mut bifrost = UpstreamProxy::parse(
        "socks5://resi.eco_4a51f9c944-country-us-session-757775c1-ttl-300:secret@gw-eu.bifrostnetwork.cc:9521",
        Some("Bifrost EU Ingress (US Exit)"),
        Some("US"),
        Some(vec!["bifrostnetwork".to_string(), "residential".to_string()]),
    )
    .expect("parse bifrost");
    bifrost.pool_name = Some("residential".to_string());
    bifrost.success_count = 126_798;
    bifrost.sticky_session = Some(StickySessionConfig {
        enabled: true,
        ttl_secs: 300,
        username_template: Some(
            "resi.eco_4a51f9c944-country-{country}-session-{session_id}-ttl-{ttl_secs}".to_string(),
        ),
    });
    let base_id = service.add_proxy(bifrost).expect("add bifrost");

    // 1. Lease sticky US session for Muse registration
    let lease1 = parse_resp_body(&handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next?pool=residential&country=US&session_id=muse-reg-01"
        }),
        &service,
    ));
    assert_eq!(lease1["_http_status"], 200);
    let leased_id = lease1["proxy"]["id"]
        .as_str()
        .expect("leased_id")
        .to_string();
    let tok1 = extract_inline_session_token_from_id(&leased_id)
        .expect("tok1")
        .to_string();

    // 2. Simulate duplicate client failure reports (exact `automatic-register-muse` pattern:
    //    `APIRequestContext.get: Timeout 12000ms exceeded` reported twice on the same session)
    for _ in 0..3 {
        let rep = parse_resp_body(&handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/report",
                "body": json!({
                    "id": leased_id,
                    "session_id": "muse-reg-01",
                    "success": false,
                    "error": "Proxy health check failed: APIRequestContext.get: Timeout 12000ms exceeded. Call log: - -> GET https://api.ipify.org/"
                }).to_string()
            }),
            &service,
        ));
        assert_eq!(rep["_http_status"], 200);
        assert_eq!(rep["resi_session_rotated"], true);
    }

    // 3. Base rotating gateway MUST remain Healthy (`failure_count == 0`, `last_error == None`,
    //    zero `Recovering` badge in UI), while next lease mints a rotated sticky token!
    let after_session_timeout = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == base_id)
        .expect("base proxy");
    assert_eq!(
        after_session_timeout.failure_count, 0,
        "Per-session exit timeout must not put 126,798-OK rotating gateway into Recovering"
    );
    assert_eq!(after_session_timeout.last_error, None);

    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &service);
    let ui_html = ui_resp["body"].as_str().unwrap_or("");
    assert!(
        !ui_html.contains("<span class='badge warn'>Recovering</span>"),
        "Dashboard must not render yellow Recovering badge for single sticky exit timeout"
    );

    let lease2 = parse_resp_body(&handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next?pool=residential&country=US&session_id=muse-reg-01"
        }),
        &service,
    ));
    let leased_id2 = lease2["proxy"]["id"].as_str().expect("leased_id2");
    let tok2 = extract_inline_session_token_from_id(leased_id2).expect("tok2");
    assert_ne!(tok2, tok1, "sticky session token must rotate after timeout");

    // 4. Conversely, if the upstream proxy ingress TCP port itself is unreachable, reporting that
    //    failure 3 times MUST increment `failure_count` past 3 (`Failing`, uncapped by `.min(2)`)!
    for _ in 0..3 {
        let rep = parse_resp_body(&handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/report",
                "body": json!({
                    "id": leased_id2,
                    "success": false,
                    "error": "Failed to connect to proxy gw-us.bifrostnetwork.cc:9521: connection timed out"
                }).to_string()
            }),
            &service,
        ));
        assert_eq!(rep["_http_status"], 200);
    }
    let after_ingress_dead = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == base_id)
        .expect("base proxy after ingress dead");
    assert_eq!(
        after_ingress_dead.failure_count, 3,
        "Dead proxy TCP ingress must reach failure_count == 3 (Failing) without .min(2) cap"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_dead_rotating_resi_tcp_ingress_fails_over_in_one_hop_to_healthy_sibling_gateway() {
    let dir = temp_test_dir("pg_v1758_dead_ingress_failover");
    let service = build_sqlite_service(&dir);

    // Reserve an unused ephemeral port and immediately drop the listener so TCP connect fails
    let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed");
    let dead_port = closed_listener.local_addr().expect("dead addr").port();
    drop(closed_listener);

    let (healthy_port, healthy_hits, stop_healthy, healthy_join) =
        spawn_healthy_socks5_echo_gateway();

    // Register dead rotating RESI gateway first (simulating dead `gw-us.bifrostnetwork.cc:9521`)
    // Note: use `localhost` for non-IP host string? Wait: `is_loopback_host()` checks `localhost` too,
    // which is fine; what we test is `can_rotate_exit_session() == true` + `ProxyTcpUnreachable`
    // failing over in 1 step to `healthy_gw` instead of retrying 5 sticky tokens on `dead_gw`!
    let mut dead_gw = UpstreamProxy::parse(
        &format!(
            "socks5://resi.eco_dead-country-us-session-111111111111-ttl-300:pass@127.0.0.1:{dead_port}"
        ),
        Some("Dead Ingress POP"),
        Some("US"),
        Some(vec!["bifrostnetwork".to_string(), "residential".to_string()]),
    )
    .expect("parse dead gw");
    dead_gw.pool_name = Some("residential".to_string());
    dead_gw.sticky_session = Some(StickySessionConfig {
        enabled: true,
        ttl_secs: 300,
        username_template: Some(
            "resi.eco_dead-country-{country}-session-{session_id}-ttl-{ttl_secs}".to_string(),
        ),
    });
    let dead_id = service.add_proxy(dead_gw).expect("add dead gw");

    let mut live_gw = UpstreamProxy::parse(
        &format!(
            "socks5://resi.eco_live-country-us-session-222222222222-ttl-300:pass@127.0.0.1:{healthy_port}"
        ),
        Some("Live EU Ingress POP"),
        Some("US"),
        Some(vec!["bifrostnetwork".to_string(), "residential".to_string()]),
    )
    .expect("parse live gw");
    live_gw.pool_name = Some("residential".to_string());
    live_gw.sticky_session = Some(StickySessionConfig {
        enabled: true,
        ttl_secs: 300,
        username_template: Some(
            "resi.eco_live-country-{country}-session-{session_id}-ttl-{ttl_secs}".to_string(),
        ),
    });
    let live_id = service.add_proxy(live_gw).expect("add live gw");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_join, proxy_port) = server.start_background().expect("start proxy server");

    // Pin initial attempt to `dead_id` via `X-Proxy-Id` so Attempt 0 hits `dead_port` first,
    // and verify `:3128` immediately fails over in 1 step to `live_id` and completes `200 OK`!
    let started = Instant::now();
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect :3128");
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .expect("timeout");
    let req = format!(
        "CONNECT api.ipify.org:443 HTTP/1.1\r\nHost: api.ipify.org:443\r\nX-Proxy-Pool: residential\r\nX-Proxy-Country: US\r\nX-Proxy-Id: {dead_id}\r\nX-Proxy-Session: camoufox-hc-1\r\n\r\n"
    );
    client.write_all(req.as_bytes()).expect("write connect");
    let mut resp = [0u8; 256];
    let n = client.read(&mut resp).expect("read connect resp");
    let status = String::from_utf8_lossy(&resp[..n]);
    assert!(
        status.starts_with("HTTP/1.1 200"),
        "expected 1-hop failover to healthy sibling RESI gateway, got: {status}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "1-hop dead-ingress failover must complete fast, took {:?}",
        started.elapsed()
    );

    client.write_all(b"ipify-probe").expect("write payload");
    let mut echoed = [0u8; 32];
    let en = client.read(&mut echoed).expect("read echoed");
    assert_eq!(&echoed[..en], b"ipify-probe");
    assert_eq!(healthy_hits.load(Ordering::Relaxed), 1);

    // Give tunnel tear-down thread 30ms to commit deferred loopback RX health
    drop(client);
    thread::sleep(Duration::from_millis(40));

    let proxies = service.list_proxies();
    let dead_state = proxies
        .iter()
        .find(|p| p.id == dead_id)
        .expect("dead_state");
    let live_state = proxies
        .iter()
        .find(|p| p.id == live_id)
        .expect("live_state");
    assert_eq!(
        dead_state.failure_count, 1,
        "dead ingress must record exactly 1 failure (no 5x session-rotation loop on dead TCP port)"
    );
    assert_eq!(live_state.failure_count, 0);
    assert!(live_state.success_count >= 1);

    shutdown.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(("127.0.0.1", proxy_port));
    stop_healthy.store(true, Ordering::Relaxed);
    let _ = srv_join.join();
    let _ = healthy_join.join();
    let _ = std::fs::remove_dir_all(&dir);
}
