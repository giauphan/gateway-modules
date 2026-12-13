//! Round-4 Deep Audit Regression & E2E Tests (`R4-1`..`R4-7` + Workstream B Script Target).

use proxy_guard::domain::{
    infer_provider_from_host, is_shared_captcha_host, ProxyRotationStrategy, RuleAction,
    UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::http_cache::{
    is_cached_response_encoding_compatible, HttpCacheConfig, HttpResponseCache,
};
use proxy_guard::ports::{FlowOptimizerPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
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
            std::env::temp_dir().join(format!("pg_r4_{label}_{}_{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn build_service(dir: &TempDirGuard, strategy: ProxyRotationStrategy) -> Arc<ProxyGuardService> {
    let storage = Arc::new(FileStorageAdapter::new(&dir.path));
    let pool = Arc::new(ProxyPool::new(Arc::clone(&storage) as Arc<_>, strategy));
    Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ))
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

fn spawn_mock_connect_proxy(
    stop: Arc<AtomicBool>,
    hit_counter: Arc<AtomicUsize>,
    tag: &'static str,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream proxy");
    listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");
    let port = listener.local_addr().expect("local addr").port();
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    hit_counter.fetch_add(1, Ordering::Relaxed);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let n = conn.read(&mut buf).unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    if req_str.starts_with("CONNECT ") {
                        let _ = conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        let _ = conn.flush();
                        let _ = conn.write_all(tag.as_bytes());
                        let _ = conn.flush();
                    } else {
                        let body = format!("{{\"ip\":\"198.51.100.1\",\"tag\":\"{tag}\"}}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = conn.write_all(resp.as_bytes());
                        let _ = conn.flush();
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (port, handle)
}

#[test]
fn r4_1_threatmetrix_datadome_perimeterx_inherit_active_resi_lease_without_split_ip() {
    // 1. Domain predicate coverage for R4-1 anti-fraud & Meta hosts
    for host in [
        "h.online-metrix.net",
        "geo.captcha-delivery.com",
        "js.datadome.co",
        "client.perimeterx.net",
        "captcha.px-cdn.net",
        "collector.px-cloud.net",
        "tz.px-client.net",
        "api.kasada.io",
        "cdn.fpjs.io",
        "fp.fptls.com",
    ] {
        assert!(
            is_shared_captcha_host(host),
            "expected {host} to be recognized as shared CAPTCHA/anti-fraud host"
        );
    }
    assert_eq!(
        infer_provider_from_host("www.messenger.com:443").as_deref(),
        Some("meta")
    );
    assert_eq!(
        infer_provider_from_host("lookaside.fbsbx.com:443").as_deref(),
        Some("meta")
    );

    // 2. End-to-end `:3128` CONNECT test under both DynamicClean and StickySession without session_id
    for strategy in [
        ProxyRotationStrategy::DynamicClean,
        ProxyRotationStrategy::StickySession,
    ] {
        let dir = TempDirGuard::new("r4_1");
        let service = build_service(&dir, strategy);
        service
            .set_resi_allowed_providers(vec!["sheerid".to_string()])
            .expect("set resi allowed providers");

        let stop = Arc::new(AtomicBool::new(false));
        let resi_hits_a = Arc::new(AtomicUsize::new(0));
        let resi_hits_b = Arc::new(AtomicUsize::new(0));
        let dc_hits = Arc::new(AtomicUsize::new(0));

        let (resi_a_port, h_a) =
            spawn_mock_connect_proxy(Arc::clone(&stop), Arc::clone(&resi_hits_a), "RESI_A");
        let (resi_b_port, h_b) =
            spawn_mock_connect_proxy(Arc::clone(&stop), Arc::clone(&resi_hits_b), "RESI_B");
        let (dc_port, h_dc) =
            spawn_mock_connect_proxy(Arc::clone(&stop), Arc::clone(&dc_hits), "DC_1");

        let mut resi_a = UpstreamProxy::parse(
            &format!("http://127.0.0.1:{resi_a_port}"),
            Some("resi-a"),
            Some("US"),
            Some(vec!["residential".to_string()]),
        )
        .expect("resi_a");
        resi_a.pool_name = Some("residential".to_string());

        let mut resi_b = UpstreamProxy::parse(
            &format!("http://127.0.0.1:{resi_b_port}"),
            Some("resi-b"),
            Some("US"),
            Some(vec!["residential".to_string()]),
        )
        .expect("resi_b");
        resi_b.pool_name = Some("residential".to_string());

        let mut dc = UpstreamProxy::parse(
            &format!("http://127.0.0.1:{dc_port}"),
            Some("dc-1"),
            Some("US"),
            Some(vec!["datacenter".to_string()]),
        )
        .expect("dc");
        dc.pool_name = Some("datacenter".to_string());

        service.add_proxy(resi_a).expect("add resi_a");
        service.add_proxy(resi_b).expect("add resi_b");
        service.add_proxy(dc).expect("add dc");

        let server = ProxyServer::new(0, None, Arc::clone(&service));
        let (_server_handle, pg_port) = server.start_background().expect("start proxy server");
        thread::sleep(Duration::from_millis(60));

        // Request 1: primary origin my.sheerid.com on residential pool (no session_id)
        let auth_hdr = format!("Basic {}", base64_encode(b"residential:x"));
        let connect_and_read = |target: &str| -> String {
            let mut s = TcpStream::connect(("127.0.0.1", pg_port)).expect("connect pg");
            s.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            let req = format!(
                "CONNECT {target}:443 HTTP/1.1\r\nHost: {target}:443\r\nProxy-Authorization: {auth_hdr}\r\n\r\n"
            );
            s.write_all(req.as_bytes()).expect("write connect");
            s.flush().expect("flush");
            let mut buf = [0u8; 512];
            let mut acc = Vec::new();
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                if acc.windows(6).any(|w| w == b"RESI_A" || w == b"RESI_B") {
                    break;
                }
            }
            String::from_utf8_lossy(&acc).to_string()
        };

        let r_origin = connect_and_read("my.sheerid.com");
        assert!(
            r_origin.contains("200 Connection Established"),
            "origin CONNECT failed under {strategy:?}: {r_origin}"
        );
        let pinned_tag = if r_origin.contains("RESI_A") {
            "RESI_A"
        } else {
            "RESI_B"
        };

        // Parallel/subsequent anti-fraud subresources must inherit the exact same RESI proxy & Exit IP
        for host in [
            "h.online-metrix.net",
            "geo.captcha-delivery.com",
            "collector.px-cloud.net",
        ] {
            let r_sub = connect_and_read(host);
            assert!(
                r_sub.contains("200 Connection Established") && r_sub.contains(pinned_tag),
                "expected {host} under {strategy:?} to stay on {pinned_tag}, got: {r_sub}"
            );
        }
        assert_eq!(
            dc_hits.load(Ordering::Relaxed),
            0,
            "anti-fraud host must never spill onto datacenter IP under {strategy:?}"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = h_a.join();
        let _ = h_b.join();
        let _ = h_dc.join();
    }
}

#[test]
fn r4_3_test_all_proxies_uses_passive_cache_for_healthy_resi_and_honors_force_flag() {
    let dir = TempDirGuard::new("r4_3");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);

    let stop = Arc::new(AtomicBool::new(false));
    let dc_hits = Arc::new(AtomicUsize::new(0));
    let resi_warm_hits = Arc::new(AtomicUsize::new(0));
    let resi_cold_hits = Arc::new(AtomicUsize::new(0));

    let (dc_port, h_dc) = spawn_mock_connect_proxy(Arc::clone(&stop), Arc::clone(&dc_hits), "DC");
    let (resi_warm_port, h_rw) =
        spawn_mock_connect_proxy(Arc::clone(&stop), Arc::clone(&resi_warm_hits), "RESI_WARM");
    let (resi_cold_port, h_rc) =
        spawn_mock_connect_proxy(Arc::clone(&stop), Arc::clone(&resi_cold_hits), "RESI_COLD");

    let mut dc = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{dc_port}"),
        Some("dc-1"),
        Some("US"),
        Some(vec!["datacenter".to_string()]),
    )
    .expect("dc");
    dc.pool_name = Some("datacenter".to_string());

    let mut resi_warm = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{resi_warm_port}"),
        Some("resi-warm"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("resi_warm");
    resi_warm.pool_name = Some("residential".to_string());

    let mut resi_cold = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{resi_cold_port}"),
        Some("resi-cold"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("resi_cold");
    resi_cold.pool_name = Some("residential".to_string());

    let _dc_id = service.add_proxy(dc).expect("add dc");
    let warm_id = service.add_proxy(resi_warm).expect("add resi_warm");
    let _cold_id = service.add_proxy(resi_cold).expect("add resi_cold");

    // Seed warm RESI proxy with live ExitIpCache + 1 passive success
    service.record_proxy_result(&warm_id, true);
    service.cache_proxy_exit_ip(&warm_id, Some("sess-a"), "203.0.113.55", Some(900));

    // 1. Default test-all: warm RESI must short-circuit with 0 upstream hits
    let resp1 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test-all",
            "body": { "timeout_secs": 3 }
        }),
        &service,
    );
    let body1 = parse_body(&resp1);
    assert_eq!(body1["passive_cached_count"].as_u64(), Some(1));
    assert_eq!(body1["skipped_residential_count"].as_u64(), Some(0));
    assert_eq!(
        resi_warm_hits.load(Ordering::Relaxed),
        0,
        "warm RESI proxy must incur 0 live probe hits"
    );
    assert_eq!(dc_hits.load(Ordering::Relaxed), 1);
    assert_eq!(resi_cold_hits.load(Ordering::Relaxed), 1);

    let warm_res = body1["results"]
        .as_array()
        .expect("results")
        .iter()
        .find(|r| r["proxy_id"].as_str() == Some(warm_id.as_str()))
        .expect("warm result");
    assert_eq!(warm_res["ok"].as_bool(), Some(true));
    assert_eq!(warm_res["exit_ip"].as_str(), Some("203.0.113.55"));
    assert_eq!(warm_res["latency_ms"].as_u64(), Some(0));

    // 2. force_resi_probe: true -> probes warm RESI live
    let resp2 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test-all",
            "body": { "timeout_secs": 3, "force_resi_probe": true }
        }),
        &service,
    );
    let body2 = parse_body(&resp2);
    assert_eq!(body2["passive_cached_count"].as_u64(), Some(0));
    assert_eq!(
        resi_warm_hits.load(Ordering::Relaxed),
        1,
        "force_resi_probe=true must actively probe warm RESI"
    );

    // 3. skip_residential: true -> skips both RESI proxies
    let before_warm = resi_warm_hits.load(Ordering::Relaxed);
    let before_cold = resi_cold_hits.load(Ordering::Relaxed);
    let resp3 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test-all",
            "body": { "timeout_secs": 3, "skip_residential": true }
        }),
        &service,
    );
    let body3 = parse_body(&resp3);
    assert_eq!(body3["skipped_residential_count"].as_u64(), Some(2));
    assert_eq!(body3["total_tested"].as_u64(), Some(1));
    assert_eq!(resi_warm_hits.load(Ordering::Relaxed), before_warm);
    assert_eq!(resi_cold_hits.load(Ordering::Relaxed), before_cold);

    stop.store(true, Ordering::Relaxed);
    let _ = h_dc.join();
    let _ = h_rw.join();
    let _ = h_rc.join();
}

#[test]
fn r4_5_content_range_unknown_total_span_guard_and_named_session_lifetime_budget() {
    let dir = TempDirGuard::new("r4_5");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);
    // Set small lifetime budget (512 KiB) for named sessions to verify loop-drain guard
    service.set_resi_session_lifetime_budget_bytes(512 * 1024);

    let stop = Arc::new(AtomicBool::new(false));
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    upstream_listener
        .set_nonblocking(true)
        .expect("nonblocking");
    let up_port = upstream_listener.local_addr().expect("up addr").port();
    let stop_up = Arc::clone(&stop);
    let up_handle = thread::spawn(move || {
        let chunk_200k = vec![b'A'; 200 * 1024];
        while !stop_up.load(Ordering::Relaxed) {
            match upstream_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let n = conn.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("/unknown-total-range") {
                        // Content-Range with unknown total `*` but span = 10 MiB > 4 MiB cap
                        let hdr = "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-10485759/*\r\nConnection: close\r\n\r\n";
                        let _ = conn.write_all(hdr.as_bytes());
                        let _ = conn.write_all(b"SHOULD_NOT_BE_DELIVERED");
                    } else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                            chunk_200k.len()
                        );
                        let _ = conn.write_all(hdr.as_bytes());
                        let _ = conn.write_all(&chunk_200k);
                    }
                    let _ = conn.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut resi = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{up_port}"),
        Some("resi-up"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("resi");
    resi.pool_name = Some("residential".to_string());
    service.add_proxy(resi).expect("add resi");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let (_pg_handle, pg_port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(60));

    // 1. Content-Range: bytes 0-10485759/* blocked at header with 0 body bytes
    let auth_range = format!("Basic {}", base64_encode(b"residential~US~sess-range:x"));
    let range_req = format!(
        "GET http://example.org/unknown-total-range HTTP/1.1\r\nHost: example.org\r\nProxy-Authorization: {auth_range}\r\nConnection: close\r\n\r\n"
    );
    let range_resp = send_http_via_proxy(pg_port, &range_req);
    assert!(
        range_resp.contains("X-Proxy-Guard-Blocked: resi-content-range-exceeded"),
        "expected resi-content-range-exceeded header block, got: {range_resp}"
    );
    assert!(!range_resp.contains("SHOULD_NOT_BE_DELIVERED"));

    // 2. Named session lifetime budget (512 KiB): two 200 KiB chunks pass, 3rd (or 4th) is blocked
    let auth_loop = format!("Basic {}", base64_encode(b"residential~US~sess-loop:x"));
    let make_chunk_req = |auth: &str, idx: usize| {
        format!(
            "GET http://example.org/chunk/{idx} HTTP/1.1\r\nHost: example.org\r\nProxy-Authorization: {auth}\r\nConnection: close\r\n\r\n"
        )
    };
    let r1 = send_http_via_proxy(pg_port, &make_chunk_req(&auth_loop, 1));
    assert!(r1.starts_with("HTTP/1.1 200"), "chunk 1 should succeed");
    let r2 = send_http_via_proxy(pg_port, &make_chunk_req(&auth_loop, 2));
    assert!(r2.starts_with("HTTP/1.1 200"), "chunk 2 should succeed");
    let r3 = send_http_via_proxy(pg_port, &make_chunk_req(&auth_loop, 3));
    let r4 = send_http_via_proxy(pg_port, &make_chunk_req(&auth_loop, 4));
    assert!(
        r3.contains("resi-session-quota-exhausted") || r4.contains("resi-session-quota-exhausted"),
        "expected named session lifetime budget exhaustion after 512 KiB"
    );

    // 3. Unrelated session is completely unaffected
    let auth_other = format!("Basic {}", base64_encode(b"residential~US~sess-other:x"));
    let r_other = send_http_via_proxy(pg_port, &make_chunk_req(&auth_other, 1));
    assert!(
        r_other.starts_with("HTTP/1.1 200"),
        "independent session must remain unaffected"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
}

#[test]
fn r4_5_http_cache_rejects_shared_replay_of_rfc9842_dcb_dcz_delta_responses() {
    let req_hdrs = b"GET http://cdn.example.com/app.js HTTP/1.1\r\nHost: cdn.example.com\r\nAccept-Encoding: gzip, br, zstd, dcb, dcz\r\n\r\n";
    let dcb_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Encoding: dcb\r\nCache-Control: public, max-age=3600\r\nContent-Length: 4\r\n\r\ndelt";
    let dcz_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Encoding: dcz\r\nCache-Control: public, max-age=3600\r\nContent-Length: 4\r\n\r\ndelt";

    assert!(
        !is_cached_response_encoding_compatible(dcb_resp, req_hdrs),
        "dcb RFC 9842 response must never be replayed from shared cache"
    );
    assert!(
        !is_cached_response_encoding_compatible(dcz_resp, req_hdrs),
        "dcz RFC 9842 response must never be replayed from shared cache"
    );

    let cache = HttpResponseCache::new(HttpCacheConfig::default());
    assert!(
        !cache.store(
            "GET:http://cdn.example.com/app.js",
            "http://cdn.example.com/app.js",
            dcb_resp
        ),
        "shared HttpResponseCache must refuse storing dcb delta responses"
    );
    assert!(
        !cache.store(
            "GET:http://cdn.example.com/app2.js",
            "http://cdn.example.com/app2.js",
            dcz_resp
        ),
        "shared HttpResponseCache must refuse storing dcz delta responses"
    );
}

#[test]
fn r4_6_and_r4_7_playwright_scripts_and_facebook_upload_bypass_rules() {
    let engine = RulesEngine::with_builtin_rules();

    // R4-7: Facebook heavy upload hosts route BypassDirect, API hosts stay ForwardUpstream
    let d_rupload = engine.evaluate("https://rupload.facebook.com/fb_video/123", "POST", None);
    assert_eq!(d_rupload.action, RuleAction::BypassDirect);

    let d_gvideo = engine.evaluate(
        "https://graph-video.facebook.com/v19.0/me/videos",
        "POST",
        None,
    );
    assert_eq!(d_gvideo.action, RuleAction::BypassDirect);

    let d_biz = engine.evaluate("https://business.facebook.com/api/graphql/", "POST", None);
    assert_eq!(d_biz.action, RuleAction::ForwardUpstream);

    let d_graph = engine.evaluate("https://graph.facebook.com/me", "GET", None);
    assert_eq!(d_graph.action, RuleAction::ForwardUpstream);

    // R4-2, R4-6, Workstream B: Generated client scripts include all required hardening & classes
    let dir = TempDirGuard::new("r4_6_scripts");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);

    let pw_py = service
        .generate_client_script("playwright_py")
        .expect("playwright_py");
    for needle in [
        "media.peerconnection.ice.proxy_only_if_behind_proxy",
        "media.peerconnection.ice.no_host",
        "widget.windows.window_occlusion_tracking.enabled",
        "captcha-delivery.com",
        "px-cloud.net",
        "SERVICE_WORKER_NOOP_STUB",
        "workbox-(?!window\\b)",
        "IMMUTABLE_BUNDLE_RE",
    ] {
        assert!(pw_py.contains(needle), "playwright_py missing {needle}");
    }

    let pw_ts = service
        .generate_client_script("playwright_ts")
        .expect("playwright_ts");
    for needle in [
        "media.peerconnection.ice.proxy_only_if_behind_proxy",
        "media.peerconnection.ice.no_host",
        "widget.windows.window_occlusion_tracking.enabled",
        "captcha-delivery.com",
        "px-cloud.net",
        "SERVICE_WORKER_NOOP_STUB",
        "workbox-(?!window\\b)",
        "IMMUTABLE_BUNDLE_RE",
    ] {
        assert!(pw_ts.contains(needle), "playwright_ts missing {needle}");
    }

    let cf_py = service
        .generate_client_script("camoufox_py")
        .expect("camoufox_py");
    assert!(cf_py.contains("media.peerconnection.ice.proxy_only_if_behind_proxy"));
    assert!(cf_py.contains("widget.windows.window_occlusion_tracking.enabled"));

    let cf_hybrid = service
        .generate_client_script("camoufox_hybrid_py")
        .expect("camoufox_hybrid_py");
    for needle in [
        "ensure_safe_camoufox_virtual_display",
        "derive_firefox_impersonate_candidates",
        "_rfc6265_path_matches",
        "StickyCurlSessionPool",
        "fetch_html_until_match",
        "TieredEscalationRunner",
    ] {
        assert!(
            cf_hybrid.contains(needle),
            "camoufox_hybrid_py missing {needle}"
        );
    }

    let cf_tiered = service
        .generate_client_script("camoufox_tiered_py")
        .expect("camoufox_tiered_py");
    for needle in [
        "class StickyCurlSessionPool",
        "class AsyncStickyCurlSessionPool",
        "def fetch_html_until_match",
        "class TieredEscalationRunner",
        "class AsyncTieredEscalationRunner",
    ] {
        assert!(
            cf_tiered.contains(needle),
            "camoufox_tiered_py missing {needle}"
        );
    }
}
