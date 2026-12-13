//! Regression & End-to-End Integration Tests for v1.62.0 RESI Bandwidth Leak Fixes (`LEAK-1..LEAK-6`).

use proxy_guard::domain::{
    is_explicit_non_resi_pool, resolve_route_pool_target, PatternType, ProxyRotationStrategy, Rule,
    RuleAction, RuleCategory, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::mock_factory::MockFactory;
use proxy_guard::ports::{
    FlowOptimizerPort, MetricsPort, ProxyPoolManagementPort, RuleManagementPort, RuleRepositoryPort,
};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::request_optimizer::{
    optimize_request_headers, optimize_request_headers_with_keep_alive,
};
use proxy_guard::rules_engine::RulesEngine;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("pg_v162_{label}_{}_{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn build_service(dir: &TempDirGuard) -> Arc<ProxyGuardService> {
    let storage = Arc::new(FileStorageAdapter::new(&dir.path));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ))
}

fn spawn_mock_http_proxy(
    response: &'static [u8],
) -> (
    u16,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream proxy");
    let port = listener.local_addr().expect("mock local_addr").port();
    listener
        .set_nonblocking(true)
        .expect("set nonblocking mock proxy");
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_c = Arc::clone(&hits);
    let stop_c = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf);
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let _ = sock.write_all(response);
                    let _ = sock.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (port, hits, stop, handle)
}

fn parse_body(resp: &serde_json::Value) -> serde_json::Value {
    match resp.get("body") {
        Some(serde_json::Value::String(s)) => serde_json::from_str(s).expect("parse JSON body"),
        Some(other) => other.clone(),
        None => serde_json::Value::Null,
    }
}

fn send_http_via_proxy(port: u16, raw_req: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect proxy-guard");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    stream
        .write_all(raw_req.as_bytes())
        .expect("write raw HTTP request");
    stream.flush().expect("flush request");
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    String::from_utf8_lossy(&resp).to_string()
}

#[test]
fn leak2_route_pool_preserves_client_non_resi_pool_and_locks_allow_heavy() {
    // 1. Pure domain unit invariants
    assert!(is_explicit_non_resi_pool(Some("static_ip")));
    assert!(is_explicit_non_resi_pool(Some("isp")));
    assert!(is_explicit_non_resi_pool(Some("datacenter")));
    assert!(!is_explicit_non_resi_pool(Some("residential")));
    assert!(!is_explicit_non_resi_pool(Some("resi_us")));
    assert!(!is_explicit_non_resi_pool(Some("default")));
    assert!(!is_explicit_non_resi_pool(None));

    assert_eq!(
        resolve_route_pool_target(Some("static_ip"), "residential"),
        ("static_ip".to_string(), false)
    );
    assert_eq!(
        resolve_route_pool_target(None, "residential"),
        ("residential".to_string(), true)
    );
    assert_eq!(
        resolve_route_pool_target(Some("residential"), "residential"),
        ("residential".to_string(), false)
    );

    // 2. Live :3128 E2E: static_ip~~unmetered MUST stay on static_ip even under RoutePool("residential")
    let dir = TempDirGuard::new("leak2_route_pool");
    let service = build_service(&dir);

    let (static_port, static_hits, static_stop, static_h) = spawn_mock_http_proxy(
        b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
    );
    let (resi_port, resi_hits, resi_stop, resi_h) = spawn_mock_http_proxy(
        b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
    );

    let mut static_proxy = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{static_port}"),
        Some("Static"),
        Some("US"),
        None,
    )
    .expect("parse static proxy");
    static_proxy.pool_name = Some("static_ip".to_string());
    service.add_proxy(static_proxy).expect("add static");

    let mut resi_proxy = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{resi_port}"),
        Some("Resi"),
        Some("US"),
        None,
    )
    .expect("parse resi proxy");
    resi_proxy.pool_name = Some("residential".to_string());
    service.add_proxy(resi_proxy).expect("add resi");

    service
        .add_pool_route_domain("target.leak2.example", "residential", Some("Force RESI"))
        .expect("add RoutePool rule");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_handle, bound_port) = server.start_background().expect("start proxy server");

    // Case A: Client explicitly requests static_ip~~unmetered -> MUST hit static_ip, 0 hits on resi!
    let auth_static = base64_encode(b"static_ip~~unmetered:x");
    let req_static = format!(
        "GET http://target.leak2.example/asset.bin HTTP/1.1\r\nHost: target.leak2.example\r\nProxy-Authorization: Basic {auth_static}\r\n\r\n"
    );
    let resp_static = send_http_via_proxy(bound_port, &req_static);
    assert!(
        resp_static.starts_with("HTTP/1.1 200 OK"),
        "static_ip~~unmetered must succeed on static_ip pool: {resp_static}"
    );
    assert_eq!(static_hits.load(Ordering::SeqCst), 1);
    assert_eq!(resi_hits.load(Ordering::SeqCst), 0);

    // Case B: Client sends NO explicit pool + X-Proxy-Tag: unmetered -> rule routes to residential,
    // so LEAK-2 MUST lock allow_heavy=false and Layer-2 Media Guard MUST abort video/mp4 with 204!
    let req_forced_resi = "GET http://target.leak2.example/stream.bin HTTP/1.1\r\nHost: target.leak2.example\r\nX-Proxy-Tag: unmetered\r\n\r\n";
    let resp_forced_resi = send_http_via_proxy(bound_port, req_forced_resi);
    assert!(
        resp_forced_resi.contains("HTTP/1.1 204 No Content")
            && resp_forced_resi.contains("X-Proxy-Guard-Blocked: blocked-video-audio-mime"),
        "Rule-forced RESI route must lock allow_heavy=false and block video/mp4: {resp_forced_resi}"
    );
    assert_eq!(resi_hits.load(Ordering::SeqCst), 1);

    // LEAK-5 check: aborted stream must NOT inflate bytes_saved to 5_000_000 or 10_485_760!
    let metrics = service.get_metrics();
    assert!(metrics.aborted_heavy_streams >= 1);
    assert!(
        metrics.bytes_saved <= 4 * 1024 * 1024,
        "LEAK-5: aborted stream bytes_saved must be bounded <= 4 MiB, got {}",
        metrics.bytes_saved
    );

    shutdown.store(true, Ordering::Relaxed);
    static_stop.store(true, Ordering::Relaxed);
    resi_stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
    let _ = static_h.join();
    let _ = resi_h.join();
}

#[test]
fn leak3_and_leak4_rules_block_modern_rum_stub_sw_and_bypass_ocsp() {
    let engine = RulesEngine::with_builtin_rules();

    // LEAK-3: Modern PostHog, Datadog regional/agent, Cloudflare Insights, Contentsquare, Mouseflow, Pendo
    for url in [
        "https://app.posthog.com/capture/",
        "https://us.i.posthog.com/s/?ip=1",
        "https://eu.i.posthog.com/e/?v=3",
        "https://browser-intake-datadoghq.com/api/v2/rum",
        "https://browser-intake-datadoghq.eu/api/v2/rum",
        "https://browser-intake-us3-datadoghq.com/api/v2/rum",
        "https://browser-intake-us5-datadoghq.com/api/v2/rum",
        "https://browser-intake-ap1-datadoghq.com/api/v2/rum",
        "https://www.datadoghq-browser-agent.com/us1/v5/datadog-rum.js",
        "https://static.cloudflareinsights.com/beacon.min.js",
        "https://cloudflareinsights.com/cdn-cgi/rum",
        "https://t.contentsquare.net/uxa/abc123.js",
        "https://cdn.mouseflow.com/projects/xyz.js",
        "https://cdn.pendo.io/agent/static/key/pendo.js",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert!(
            d.is_blocked(),
            "LEAK-3 expected blocked RUM/replay URL: {url}"
        );
    }

    // Critical anti-bot safety: challenges.cloudflare.com MUST stay ForwardUpstream!
    let cf_turnstile = engine.evaluate(
        "https://challenges.cloudflare.com/turnstile/v0/api.js",
        "GET",
        None,
    );
    assert_eq!(cf_turnstile.action, RuleAction::ForwardUpstream);

    // LEAK-3: Service Workers return anti-bot-safe MockScript no-op stub (preserves navigator.serviceWorker)
    for sw_url in [
        "https://app.example.com/sw.js",
        "https://app.example.com/service-worker.js",
        "https://app.example.com/workbox-7f3a12bc.js",
        "https://app.example.com/ngsw-worker.js",
        "https://app.example.com/firebase-messaging-sw.js",
    ] {
        let d = engine.evaluate(sw_url, "GET", None);
        assert_eq!(
            d.action,
            RuleAction::MockScript,
            "LEAK-3 SW path must return MockScript stub: {sw_url}"
        );
        let mock = MockFactory::create_mock(&d.action, sw_url).expect("SW mock payload");
        assert_eq!(mock.status, 200);
        assert!(
            mock.body.contains("self.skipWaiting()") && mock.body.contains("self.clients.claim()"),
            "SW stub must contain skipWaiting() and clients.claim(): {}",
            mock.body
        );
    }

    // Live :3128 HTTP check: Service Worker MockScript returns Service-Worker-Allowed: / header
    let dir_sw = TempDirGuard::new("leak3_sw_header");
    let svc_sw = build_service(&dir_sw);
    let srv_sw = ProxyServer::new(0, None, Arc::clone(&svc_sw));
    let shut_sw = srv_sw.shutdown_handle();
    let (h_sw, port_sw) = srv_sw
        .start_background()
        .expect("start sw header test server");
    let sw_http = send_http_via_proxy(
        port_sw,
        "GET http://pwa.example.com/service-worker.js HTTP/1.1\r\nHost: pwa.example.com\r\n\r\n",
    );
    assert!(
        sw_http.contains("HTTP/1.1 200 OK")
            && sw_http.contains("Service-Worker-Allowed: /")
            && sw_http.contains("self.clients.claim()"),
        "LEAK-3 live HTTP SW stub must include Service-Worker-Allowed: / and clients.claim(): {sw_http}"
    );
    shut_sw.store(true, Ordering::Relaxed);
    let _ = h_sw.join();

    // LEAK-4: OCSP / CRL CA responders route BypassDirect (0 RESI bytes)
    for ocsp_url in [
        "http://r10.o.lencr.org/",
        "http://ocsp.digicert.com/",
        "http://ocsp.sectigo.com/",
        "http://ocsp.pki.goog/gts1c3",
        "http://ocsp.godaddy.com/",
        "http://ocsp.globalsign.com/",
        "http://ocsp.comodoca.com/",
        "http://ocsp.usertrust.com/",
    ] {
        let d = engine.evaluate(ocsp_url, "POST", None);
        assert_eq!(
            d.action,
            RuleAction::BypassDirect,
            "LEAK-4 OCSP responder must BypassDirect: {ocsp_url}"
        );
    }

    // Upgrade migration test: persisted legacy posthog (`app.posthog.com`) upgrades to `posthog.com`
    let dir = TempDirGuard::new("leak3_upgrade");
    std::fs::create_dir_all(dir.path.join(".state")).expect("mkdir .state");
    let legacy = vec![
        Rule::new(
            "posthog",
            "Legacy PostHog",
            RuleCategory::Telemetry,
            PatternType::DomainSuffix,
            "app.posthog.com",
            RuleAction::BlockEmptyJson,
            84,
            "legacy",
        ),
        Rule::new(
            "service-worker",
            "Legacy SW",
            RuleCategory::Telemetry,
            PatternType::UrlContains,
            "/sw.js",
            RuleAction::Block204,
            60,
            "legacy",
        ),
    ];
    std::fs::write(
        dir.path.join(".state").join("rules.json"),
        serde_json::to_string(&legacy).expect("serialize legacy rules"),
    )
    .expect("write legacy rules");
    let storage = FileStorageAdapter::new(&dir.path);
    let loaded = storage.load_rules();
    let ph = loaded
        .iter()
        .find(|r| r.id == "posthog")
        .expect("posthog rule");
    assert_eq!(ph.pattern, "posthog.com");
    let sw = loaded
        .iter()
        .find(|r| r.id == "service-worker")
        .expect("sw rule");
    assert_eq!(sw.action, RuleAction::MockScript);
}

#[test]
fn leak4_sticky_exit_ip_cache_exposed_on_lease_and_invalidated_on_rotation() {
    let dir = TempDirGuard::new("leak4_exit_ip");
    let service = build_service(&dir);

    let mut proxy = UpstreamProxy::parse(
        "socks5://user-session-init:pw@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost RESI"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi");
    proxy.pool_name = Some("residential".to_string());
    service.add_proxy(proxy).expect("add resi");

    // 1. Initial lease via `/proxies/lease` alias returns null exit_ip
    let lease1 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/lease",
            "body": { "pool": "residential", "session_id": "worker-sticky-01" }
        }),
        &service,
    );
    assert_eq!(lease1["status"], 200);
    let lease1_body = parse_body(&lease1);
    let leased_id = lease1_body["proxy"]["id"]
        .as_str()
        .expect("leased proxy id")
        .to_string();
    assert!(lease1_body["exit_ip"].is_null());

    // 2. Worker reports verified exit_ip via `/proxies/report`
    let rep = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": leased_id,
                "session_id": "worker-sticky-01",
                "success": true,
                "exit_ip": "203.0.113.7"
            }
        }),
        &service,
    );
    assert_eq!(rep["status"], 200);

    // 3. Subsequent lease on same sticky session returns cached exit_ip & geoip_hint!
    let lease2 = handle_request(
        json!({
            "method": "POST",
            "path": "/api/v1/proxies/lease",
            "body": { "pool": "residential", "session_id": "worker-sticky-01" }
        }),
        &service,
    );
    assert_eq!(lease2["status"], 200);
    let lease2_body = parse_body(&lease2);
    assert_eq!(lease2_body["exit_ip"], "203.0.113.7");
    assert_eq!(lease2_body["geoip_hint"], "203.0.113.7");

    // 4. Different sticky session does NOT see worker-sticky-01's Exit IP
    let lease_other = handle_request(
        json!({
            "method": "POST",
            "path": "/api/v1/proxies/lease",
            "body": { "pool": "residential", "session_id": "worker-sticky-02" }
        }),
        &service,
    );
    assert_eq!(lease_other["status"], 200);
    let lease_other_body = parse_body(&lease_other);
    assert!(lease_other_body["exit_ip"].is_null());

    // 5. exit_ip_rotated feedback invalidates cached Exit IP AND re-calling /proxies/lease returns null
    let fb = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/feedback",
            "body": {
                "proxy_id": leased_id,
                "session_id": "worker-sticky-01",
                "provider": "sheerid",
                "signal": "exit_ip_rotated"
            }
        }),
        &service,
    );
    assert_eq!(fb["status"], 200);
    assert_eq!(
        service.get_cached_proxy_exit_ip(&leased_id, Some("worker-sticky-01")),
        None
    );
    let lease_after_rot = handle_request(
        json!({
            "method": "POST",
            "path": "/api/v1/proxies/lease",
            "body": { "pool": "residential", "session_id": "worker-sticky-01", "provider": "meta" }
        }),
        &service,
    );
    assert_eq!(lease_after_rot["status"], 200);
    let lease_after_rot_body = parse_body(&lease_after_rot);
    assert!(
        lease_after_rot_body["exit_ip"].is_null(),
        "Post-rotation /proxies/lease must NOT resurrect stale Exit IP: {lease_after_rot_body}"
    );
}

#[test]
fn leak5_request_optimizer_keep_alive_opt_in_and_default_close() {
    let raw = b"GET /step2 HTTP/1.1\r\nHost: api.example.com\r\nConnection: keep-alive\r\n\r\n";
    let default_opt = optimize_request_headers(raw);
    let default_str = std::str::from_utf8(&default_opt).expect("utf8");
    assert!(default_str.contains("Connection: close\r\n\r\n"));

    let ka_opt = optimize_request_headers_with_keep_alive(raw, false, true);
    let ka_str = std::str::from_utf8(&ka_opt).expect("utf8");
    assert!(ka_str.contains("Connection: keep-alive\r\n\r\n"));
    assert!(!ka_str.contains("Connection: close"));
}

#[test]
fn leak6_consecutive_403_fails_fast_after_2_ips_while_429_still_rotates() {
    let dir = TempDirGuard::new("leak6_403_vs_429");
    let service = build_service(&dir);

    // 1. Report API separates 403 vs 429 and sets fail_fast_recommended on 2nd consecutive 403
    let r1 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": "p1:8080",
                "success": false,
                "status_code": 403,
                "provider": "sheerid",
                "session_id": "flow-abc"
            }
        }),
        &service,
    );
    let r1_body = parse_body(&r1);
    assert_eq!(r1_body["is_forbidden_403"], true);
    assert_eq!(r1_body["is_rate_limited_429"], false);
    assert_eq!(r1_body["consecutive_403_count"], 1);
    assert_eq!(r1_body["fail_fast_recommended"], false);
    assert_eq!(r1_body["retry_recommended"], true);

    // Repeated 403 from the SAME proxy ID p1 must NOT trip fail_fast before trying a 2nd Exit IP
    let r1_dup = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": "p1:8080",
                "success": false,
                "status_code": 403,
                "provider": "sheerid",
                "session_id": "flow-abc"
            }
        }),
        &service,
    );
    let r1_dup_body = parse_body(&r1_dup);
    assert_eq!(r1_dup_body["consecutive_403_count"], 2);
    assert_eq!(r1_dup_body["fail_fast_recommended"], false);

    let r2 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": "p2:8080",
                "success": false,
                "status_code": 403,
                "provider": "sheerid",
                "session_id": "flow-abc"
            }
        }),
        &service,
    );
    let r2_body = parse_body(&r2);
    assert_eq!(r2_body["consecutive_403_count"], 3);
    assert_eq!(r2_body["fail_fast_recommended"], true);
    assert_eq!(r2_body["retry_recommended"], false);

    // 429 is NOT treated as fingerprint 403
    let r_429 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": "p3:8080",
                "success": false,
                "status_code": 429,
                "provider": "meta",
                "session_id": "flow-429"
            }
        }),
        &service,
    );
    let r_429_body = parse_body(&r_429);
    assert_eq!(r_429_body["is_rate_limited_429"], true);
    assert_eq!(r_429_body["is_forbidden_403"], false);
    assert_eq!(r_429_body["fail_fast_recommended"], false);
    assert_eq!(r_429_body["retry_recommended"], true);

    // Success resets consecutive 403 streak for flow-abc
    let r_ok = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": "p4:8080",
                "success": true,
                "provider": "sheerid",
                "session_id": "flow-abc"
            }
        }),
        &service,
    );
    let r_ok_body = parse_body(&r_ok);
    assert_eq!(r_ok_body["consecutive_403_count"], 0);
    assert_eq!(
        service.consecutive_403_for_provider(Some("sheerid"), Some("flow-abc")),
        0
    );

    // 2. Live :3128 HTTP retry loop: 4 upstream proxies ALL returning 403 must stop after 2 attempts!
    let dir_live = TempDirGuard::new("leak6_live_403");
    let svc_403 = build_service(&dir_live);
    let mut mocks = Vec::new();
    for i in 0..4 {
        let (port, hits, stop, h) = spawn_mock_http_proxy(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nWAF Block",
        );
        let p = UpstreamProxy::parse(
            &format!("http://u{i}:pw@127.0.0.1:{port}"),
            Some(&format!("P{i}")),
            Some("US"),
            None,
        )
        .expect("parse mock proxy");
        svc_403.add_proxy(p).expect("add mock proxy");
        mocks.push((hits, stop, h));
    }
    let srv_403 = ProxyServer::new(0, None, Arc::clone(&svc_403));
    let shut_403 = srv_403.shutdown_handle();
    let (h_403, port_403) = srv_403.start_background().expect("start 403 test server");

    let resp_403 = send_http_via_proxy(
        port_403,
        "GET http://api.sheerid.example/verify HTTP/1.1\r\nHost: api.sheerid.example\r\nX-Proxy-Provider: sheerid\r\nX-Proxy-Session: s403\r\n\r\n",
    );
    assert!(resp_403.contains("HTTP/1.1 403 Forbidden"));
    let total_403_hits: usize = mocks.iter().map(|(c, _, _)| c.load(Ordering::SeqCst)).sum();
    assert_eq!(
        total_403_hits, 2,
        "LEAK-6: consecutive 403 must fail fast after 2 Exit IPs instead of retrying all 4 (got {total_403_hits})"
    );

    shut_403.store(true, Ordering::Relaxed);
    let _ = h_403.join();
    for (_, stop, h) in mocks {
        stop.store(true, Ordering::Relaxed);
        let _ = h.join();
    }

    // 3. Live :3128 HTTP retry loop: 3 proxies returning 429 + 4th returning 200 MUST rotate and succeed!
    let dir_429 = TempDirGuard::new("leak6_live_429");
    let svc_429 = build_service(&dir_429);
    let mut mocks_429 = Vec::new();
    for i in 0..3 {
        let (port, hits, stop, h) = spawn_mock_http_proxy(
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSlow",
        );
        let p = UpstreamProxy::parse(
            &format!("http://r{i}:pw@127.0.0.1:{port}"),
            Some(&format!("R{i}")),
            Some("US"),
            None,
        )
        .expect("parse 429 proxy");
        svc_429.add_proxy(p).expect("add 429 proxy");
        mocks_429.push((hits, stop, h));
    }
    let (ok_port, ok_hits, ok_stop, ok_h) = spawn_mock_http_proxy(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
    );
    let ok_p = UpstreamProxy::parse(
        &format!("http://ok:pw@127.0.0.1:{ok_port}"),
        Some("OK"),
        Some("US"),
        None,
    )
    .expect("parse ok proxy");
    svc_429.add_proxy(ok_p).expect("add ok proxy");

    let srv_429 = ProxyServer::new(0, None, Arc::clone(&svc_429));
    let shut_429 = srv_429.shutdown_handle();
    let (h_429, port_429) = srv_429.start_background().expect("start 429 test server");

    let resp_429 = send_http_via_proxy(
        port_429,
        "GET http://api.meta.example/step1 HTTP/1.1\r\nHost: api.meta.example\r\nX-Proxy-Provider: meta\r\nX-Proxy-Session: s429\r\n\r\n",
    );
    assert!(
        resp_429.contains("HTTP/1.1 200 OK"),
        "HTTP 429 must continue rotating across IPs until 200 OK: {resp_429}"
    );
    assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

    shut_429.store(true, Ordering::Relaxed);
    let _ = h_429.join();
    ok_stop.store(true, Ordering::Relaxed);
    let _ = ok_h.join();
    for (_, stop, h) in mocks_429 {
        stop.store(true, Ordering::Relaxed);
        let _ = h.join();
    }
}

#[test]
fn leak1_3_4_generated_client_scripts_include_dual_tier_sw_stub_prefs_and_cdns() {
    let dir = TempDirGuard::new("leak134_scripts");
    let svc = build_service(&dir);

    let camoufox = svc
        .generate_client_script("camoufox_py")
        .expect("camoufox_py");
    for needle in [
        "EphemeralContextAssetCache",
        "SERVICE_WORKER_NOOP_STUB_JS",
        "SERVICE_WORKER_PATH_RE",
        "IMMUTABLE_BUNDLE_PATH_RE",
        "parse_cookie_safe_shared_ttl_secs",
        "parse_private_context_ttl_secs",
        "refresh_ttl",
        "_mark_locally_fulfilled",
        "_context_cache_key",
        "lease_proxy_guard_interceptor",
        "report_proxy_guard_session",
        "network.http.http3.enable",
        "security.OCSP.enabled",
        "media.preload.default",
        "media.preload.auto",
        "app.normandy.enabled",
        "app.shield.optoutstudies.enabled",
        "browser.region.network.url",
    ] {
        assert!(
            camoufox.contains(needle),
            "camoufox_py missing expected v1.62.0 symbol/pref: {needle}"
        );
    }

    let hybrid = svc
        .generate_client_script("camoufox_hybrid_py")
        .expect("camoufox_hybrid_py");
    for needle in [
        "StickyExitIpCache",
        "Consecutive403CircuitBreaker",
        "HybridBootstrapConfig",
        "SyncHybridCamoufoxSession",
        "AsyncHybridCamoufoxSession",
        "IN_PAGE_FETCH_EVAL_JS",
        "build_camoufox_launch_kwargs",
        "from camoufox_shared_bundle_cache import",
    ] {
        assert!(
            hybrid.contains(needle),
            "camoufox_hybrid_py missing expected v1.62.0 symbol: {needle}"
        );
    }

    for target in ["playwright_py", "playwright_ts"] {
        let script = svc.generate_client_script(target).expect(target);
        for needle in [
            "cdnjs.cloudflare.com",
            "unpkg.com",
            "posthog.com",
            "browser-intake-datadoghq.eu",
            "datadoghq-browser-agent.com",
            "cloudflareinsights.com",
            "contentsquare.net",
            "mouseflow.com",
            "pendo.io",
            "network.http.http3.enable",
            "app.normandy.enabled",
            "app.shield.optoutstudies.enabled",
            "browser.region.network.url",
        ] {
            assert!(
                script.contains(needle),
                "{target} missing expected v1.62.0 domain/pref: {needle}"
            );
        }
    }
}
