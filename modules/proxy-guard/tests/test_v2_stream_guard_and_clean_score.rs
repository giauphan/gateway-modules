use proxy_guard::domain::{expand_host_range, ProxyRotationStrategy, RuleAction, UpstreamProxy};
use proxy_guard::handlers::proxy_pool::{handle_get_next_proxy, handle_proxy_feedback};
use proxy_guard::ports::{
    FlowOptimizerPort, MetricsPort, ProxyPoolManagementPort, RuleManagementPort,
};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::script_generator::ScriptGenerator;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct TestDir {
    path: PathBuf,
}

impl TestDir {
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

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn build_test_service(dir: &TestDir) -> Arc<ProxyGuardService> {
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

fn parse_rpc_body(resp: &Value) -> Value {
    let raw = resp.get("body").and_then(|v| v.as_str()).unwrap_or("{}");
    serde_json::from_str(raw).expect("valid rpc json body")
}

#[test]
fn test_utf8_multibyte_host_range_expansion_never_panics() {
    let expanded =
        expand_host_range("nhà-mạng-việt-nam-v01-03.proxy.example").expect("utf8 v-range");
    assert_eq!(
        expanded,
        vec![
            "nhà-mạng-việt-nam-v01.proxy.example".to_string(),
            "nhà-mạng-việt-nam-v02.proxy.example".to_string(),
            "nhà-mạng-việt-nam-v03.proxy.example".to_string(),
        ]
    );
    let unicode_adj = expand_host_range("nhà01-02.proxy.example").expect("utf8 adjacent letter");
    assert_eq!(
        unicode_adj,
        vec![
            "nhà01.proxy.example".to_string(),
            "nhà02.proxy.example".to_string(),
        ]
    );
    let dotdot = expand_host_range("đường-truyền-{01..02}.vn").expect("utf8 dotdot");
    assert_eq!(
        dotdot,
        vec![
            "đường-truyền-01.vn".to_string(),
            "đường-truyền-02.vn".to_string(),
        ]
    );
}

#[test]
fn test_route_pool_residential_does_not_bypass_video_font_or_video_cdns() {
    let dir = TestDir::new("pg_v2_rules");
    let service = build_test_service(&dir);

    service
        .add_pool_route_domain(
            "target-social.example",
            "residential",
            Some("Route target-social.example through residential pool"),
        )
        .expect("add route pool rule");

    let api_dec = service.evaluate_url("https://target-social.example/api/v1/profile", "GET", None);
    assert_eq!(
        api_dec.action,
        RuleAction::RoutePool("residential".to_string()),
        "API request must route to residential pool"
    );

    for heavy_url in [
        "https://target-social.example/media/feed_reel_1080p.mp4",
        "https://target-social.example/hls/master.m3u8?token=abc",
        "https://target-social.example/dash/manifest.mpd",
        "https://target-social.example/dash/chunk-0001.m4s",
        "https://target-social.example/videoplayback?itag=137",
        "https://target-social.example/static/fonts/inter.woff2",
        "https://rr3---sn-8pxuuxa.googlevideo.com:443/",
        "https://v16-webapp-prime.tiktokcdn.com/video/tos/alisg/v.bin",
    ] {
        let dec = service.evaluate_url(heavy_url, "GET", None);
        assert!(
            dec.is_blocked(),
            "Heavy media/font URL must be blocked even inside residential domain: {heavy_url} -> {:?}",
            dec.action
        );
    }

    service
        .add_blocked_domain("sheerid.com", Some("Emergency pause"))
        .expect("block sheerid");
    let blocked_dec = service.evaluate_url("https://services.sheerid.com/rest/v2", "GET", None);
    assert!(
        blocked_dec.is_blocked(),
        "Manual block must override builtin RoutePool"
    );
}

#[test]
fn test_layer2_http_video_mime_and_magic_bytes_blocked_on_residential_proxy() {
    let dir = TestDir::new("pg_v2_layer2");
    let service = build_test_service(&dir);
    let stop_flag = Arc::new(AtomicBool::new(false));

    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let up_port = up_listener.local_addr().expect("up addr").port();
    up_listener.set_nonblocking(true).expect("nb");
    let stop_clone = Arc::clone(&stop_flag);
    let up_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = up_listener.accept() {
                s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut req_buf = [0u8; 2048];
                let n = s.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.contains("/disguised-mp4") {
                    let mut body = vec![0x00, 0x00, 0x00, 0x18];
                    body.extend_from_slice(b"ftypmp42");
                    body.extend_from_slice(&[0u8; 64]);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    // Force TCP segmentation: the proxy's first read must see headers only,
                    // then probe a second chunk for the magic bytes.
                    thread::sleep(Duration::from_millis(40));
                    let _ = s.write_all(&body);
                } else if req.contains("/video-mime") {
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 32\r\nConnection: close\r\n\r\n01234567890123456789012345678901",
                    );
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                    );
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let resi_proxy = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{up_port}"),
        Some("Resi-Test"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi")
    .with_pool_and_sticky(Some("residential".to_string()), None);
    service.add_proxy(resi_proxy).expect("add resi");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_handle, proxy_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    let auth = base64_encode(b"~residential~US~sess1:x");
    for path in ["/video-mime", "/disguised-mp4"] {
        let mut client = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("connect");
        client.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let req = format!(
            "GET http://cdn.unknown-host.example{path} HTTP/1.1\r\nHost: cdn.unknown-host.example\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).expect("write req");
        let mut resp = String::new();
        let _ = client.read_to_string(&mut resp);
        assert!(
            resp.contains("204 No Content") && resp.contains("X-Proxy-Guard-Blocked:"),
            "Expected 204 No Content + X-Proxy-Guard-Blocked from Layer-2 Media Guard on {path}, got: {resp}"
        );
    }

    let mut client = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("connect json");
    client.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let ok_req = format!(
        "GET http://cdn.unknown-host.example/api/state HTTP/1.1\r\nHost: cdn.unknown-host.example\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(ok_req.as_bytes()).expect("write ok req");
    let mut ok_resp = String::new();
    let _ = client.read_to_string(&mut ok_resp);
    assert!(
        ok_resp.contains("200 OK") && ok_resp.contains("{\"ok\":true}"),
        "Normal JSON must succeed on residential proxy, got: {ok_resp}"
    );

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
}

#[test]
fn test_layer3_encrypted_connect_tunnel_budget_aborts_heavy_stream_on_residential() {
    let dir = TestDir::new("pg_v2_layer3");
    let service = build_test_service(&dir);
    let stop_flag = Arc::new(AtomicBool::new(false));

    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind connect upstream");
    let up_port = up_listener.local_addr().expect("up port").port();
    up_listener.set_nonblocking(true).expect("nb");
    let stop_clone = Arc::clone(&stop_flag);
    let up_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = up_listener.accept() {
                s.set_read_timeout(Some(Duration::from_secs(3))).ok();
                let mut hdr = [0u8; 1024];
                let _ = s.read(&mut hdr);
                if s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .is_err()
                {
                    continue;
                }
                let mut hello = [0u8; 64];
                let _ = s.read(&mut hello);
                let chunk = vec![0xABu8; 32 * 1024];
                for _ in 0..192 {
                    if s.write_all(&chunk).is_err() {
                        break;
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let resi_proxy = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{up_port}"),
        Some("Resi-Tunnel"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi tunnel")
    .with_pool_and_sticky(Some("residential".to_string()), None);
    service.add_proxy(resi_proxy).expect("add resi tunnel");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_handle, proxy_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    let auth = base64_encode(b"~residential~US~tunnel1:x");
    let mut client = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("connect tunnel");
    client.set_read_timeout(Some(Duration::from_secs(4))).ok();
    let connect_req = format!(
        "CONNECT stream.opaque-origin.example:443 HTTP/1.1\r\nHost: stream.opaque-origin.example:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    client
        .write_all(connect_req.as_bytes())
        .expect("send connect");

    let mut established = [0u8; 128];
    let n = client.read(&mut established).expect("read 200 established");
    let est_str = String::from_utf8_lossy(&established[..n]);
    assert!(
        est_str.contains("200 Connection Established"),
        "CONNECT must establish first: {est_str}"
    );

    client.write_all(b"OPAQUE_APP_DATA").expect("send trigger");

    let mut total_received = 0usize;
    let mut buf = [0u8; 16 * 1024];
    loop {
        match client.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(k) => total_received += k,
        }
    }

    assert!(
        total_received < 4 * 1024 * 1024 + 64 * 1024,
        "Layer-3 RESI Tunnel Guard must cut 6 MiB stream near 4 MiB ceiling, got {total_received} bytes"
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut aborted = 0;
    while Instant::now() < deadline {
        aborted = service.get_metrics().aborted_heavy_streams;
        if aborted >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let snap = service.get_metrics();
    assert!(
        aborted >= 1,
        "Metrics must record aborted_heavy_streams >= 1, got {}",
        snap.aborted_heavy_streams
    );
    assert!(
        snap.upstream_bytes_used > 0,
        "Metrics must record actual upstream_bytes_used > 0"
    );

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
}

#[test]
fn test_clean_score_engine_strict_sla_and_feedback_penalties() {
    let dir = TestDir::new("pg_v2_clean");
    let service = build_test_service(&dir);

    let dc = UpstreamProxy::parse(
        "http://198.51.100.10:8080",
        Some("DC-1"),
        Some("US"),
        Some(vec!["datacenter".to_string()]),
    )
    .expect("parse dc")
    .with_pool_and_sticky(Some("datacenter".to_string()), None);
    service.add_proxy(dc).expect("add dc");

    let strict_dc_resp = handle_get_next_proxy(
        &json!({ "clean_tier": "clean_strict", "country": "US" }),
        &service,
    );
    assert_eq!(
        strict_dc_resp.get("status").and_then(|v| v.as_u64()),
        Some(503),
        "clean_strict must fail closed (503) when only datacenter proxies exist: {strict_dc_resp}"
    );

    let resi = UpstreamProxy::parse(
        "http://203.0.113.25:9000",
        Some("Clean-Resi-1"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse clean resi")
    .with_pool_and_sticky(Some("residential".to_string()), None);
    let resi_id = service.add_proxy(resi).expect("add clean resi");

    let strict_ok_resp = handle_get_next_proxy(
        &json!({
            "clean_tier": "clean_strict",
            "country": "US",
            "provider": "google"
        }),
        &service,
    );
    assert_eq!(
        strict_ok_resp.get("status").and_then(|v| v.as_u64()),
        Some(200),
        "clean_strict must succeed once a verified clean residential proxy is present: {strict_ok_resp}"
    );
    let body = parse_rpc_body(&strict_ok_resp);
    let score_before = body
        .get("clean_score")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(
        score_before >= 85,
        "Clean residential proxy must have CleanScore >= 85, got {score_before} in {body}"
    );

    let fb_resp = handle_proxy_feedback(
        &json!({
            "proxy_id": resi_id,
            "provider": "google",
            "signal": "captcha"
        }),
        &service,
    );
    assert_eq!(fb_resp.get("status").and_then(|v| v.as_u64()), Some(200));
    let fb_body = parse_rpc_body(&fb_resp);
    let score_after = fb_body
        .get("clean_score")
        .and_then(|v| v.as_u64())
        .unwrap_or(100);
    assert!(
        score_after < 85,
        "CAPTCHA feedback must drop CleanScore below strict 85 threshold, got {score_after}"
    );

    let google_after = handle_get_next_proxy(
        &json!({
            "clean_tier": "clean_strict",
            "country": "US",
            "provider": "google"
        }),
        &service,
    );
    assert_eq!(
        google_after.get("status").and_then(|v| v.as_u64()),
        Some(503),
        "Tainted proxy on google must fail closed under clean_strict: {google_after}"
    );

    let sheerid_after = handle_get_next_proxy(
        &json!({
            "clean_tier": "clean_strict",
            "country": "US",
            "provider": "sheerid"
        }),
        &service,
    );
    assert_eq!(
        sheerid_after.get("status").and_then(|v| v.as_u64()),
        Some(200),
        "Isolated provider 'sheerid' must remain eligible under clean_strict: {sheerid_after}"
    );
}

#[test]
fn test_playwright_cdp_media_guard_preserves_http_disk_cache_and_threatmetrix() {
    let ts = ScriptGenerator::playwright_ts();
    let py = ScriptGenerator::playwright_py();

    for (lang, code) in [("ts", &ts), ("py", &py)] {
        assert!(
            code.contains("Network.setBlockedURLs"),
            "{lang} generator must use CDP Network.setBlockedURLs"
        );
        assert!(
            code.contains("Fetch.enable")
                && code.contains("resourceType")
                && (code.contains("'Media'") || code.contains("\"Media\""))
                && (code.contains("'Font'") || code.contains("\"Font\"")),
            "{lang} generator must scope CDP Fetch.enable strictly to Media/Font"
        );
        assert!(
            code.contains("Fetch.failRequest") && code.contains("BlockedByClient"),
            "{lang} generator must abort Media/Font via CDP Fetch.failRequest"
        );
        assert!(
            code.contains("online-metrix.net"),
            "{lang} generator must keep online-metrix.net in NEVER_CACHE_DOMAINS (not blocked!)"
        );
    }
    assert!(ts.contains("enableCdpMediaGuard = true"));
    assert!(py.contains("enable_cdp_media_guard: bool = True"));
}

#[test]
fn test_resi_allowed_providers_blocks_streaming_piggyback_and_parses_cctlds_and_two_tilde_rr() {
    use proxy_guard::domain::{
        infer_provider_from_host, resolve_effective_target_provider, CleanProxyTier,
    };
    use proxy_guard::proxy_server::auth_routing::{
        extract_proxy_query_from_headers_with_password, extract_proxy_query_from_socks5_username,
    };

    assert_eq!(
        infer_provider_from_host("portal.bbc.gov.uk:443").as_deref(),
        Some("bbc")
    );
    assert_eq!(
        infer_provider_from_host("cs.ox.ac.uk").as_deref(),
        Some("ox")
    );
    assert_eq!(
        infer_provider_from_host("portal.hcmut.edu.vn").as_deref(),
        Some("hcmut")
    );
    assert_eq!(
        infer_provider_from_host("static.xx.fbcdn.net:443").as_deref(),
        Some("meta")
    );
    assert_eq!(
        infer_provider_from_host("rr2---sn-a5mekn6z.googlevideo.com:443").as_deref(),
        Some("youtube")
    );

    let allowed = vec!["meta".to_string(), "sheerid".to_string()];
    // High-bandwidth streaming host MUST NOT piggyback on a `~meta` RESI session
    assert_eq!(
        resolve_effective_target_provider(Some("meta"), "www.youtube.com:443", &allowed).as_deref(),
        Some("youtube")
    );
    assert_eq!(
        resolve_effective_target_provider(Some("sheerid"), "www.netflix.com:443", &allowed)
            .as_deref(),
        Some("netflix")
    );
    // Normal third-party CDN helper under `~sheerid` session keeps caller's `"sheerid"` scope
    assert_eq!(
        resolve_effective_target_provider(
            Some("sheerid"),
            "d111111abcdef8.cloudfront.net:443",
            &allowed
        )
        .as_deref(),
        Some("sheerid")
    );

    // 2-tilde `~US~rr` must activate `round_robin = true` (NOT `session_id = "rr"`)
    let q_rr = extract_proxy_query_from_socks5_username("~US~rr");
    assert!(q_rr.round_robin);
    assert_eq!(q_rr.country.as_deref(), Some("US"));
    assert_eq!(q_rr.session_id, None);

    // Password containing colons must not misparse username as `<pool>:<session_id>`
    let auth_colon_pw = base64_encode(b"~US~clean_strict:sec:ret:pw");
    let hdr = format!(
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth_colon_pw}\r\n\r\n"
    );
    let q_pw = extract_proxy_query_from_headers_with_password(&hdr, Some("sec:ret:pw"));
    assert_eq!(q_pw.country.as_deref(), Some("US"));
    assert_eq!(q_pw.pool, None);
    assert_eq!(q_pw.session_id, None);
    assert_eq!(q_pw.clean_tier(), CleanProxyTier::CleanStrict);
}

#[test]
fn test_live_http_origin_form_chunked_hex10_and_etag_revalidation_overflow_stream_cleanly() {
    let dir = TestDir::new("pg_v2_http_framing");
    let service = build_test_service(&dir);
    let mut cache_cfg = service.http_cache().config();
    cache_cfg.enabled = true;
    cache_cfg.max_body_bytes = 1024; // Small capture ceiling to trigger ETag revalidation overflow on 80 KiB response
    service.configure_cache(cache_cfg);

    let stop_flag = Arc::new(AtomicBool::new(false));
    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let up_port = up_listener.local_addr().expect("up port").port();
    up_listener.set_nonblocking(true).expect("nb");
    let stop_clone = Arc::clone(&stop_flag);
    let up_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = up_listener.accept() {
                s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut req_buf = Vec::with_capacity(2048);
                let mut tmp = [0u8; 1024];
                loop {
                    match s.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&tmp[..n]);
                            let as_str = String::from_utf8_lossy(&req_buf);
                            if as_str.contains("/chunked-upload") {
                                if req_buf.ends_with(b"\r\n0\r\n\r\n") {
                                    break;
                                }
                            } else if as_str.contains("\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let first_line = req_str.lines().next().unwrap_or("");
                if req_str.contains("/origin-check") {
                    // Upstream forward HTTP proxy requires absolute-form `GET http://...`
                    let ok =
                        first_line.starts_with("GET http://app.origin-test.example/origin-check ");
                    let body = if ok { "ABS_OK" } else { "BAD_ORIGIN_FORM" };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if req_str.contains("/chunked-upload") {
                    let has_tail = req_str.contains("TAIL_CHUNK_OK");
                    let body = if has_tail {
                        "FULL_CHUNKED_OK"
                    } else {
                        "TRUNCATED"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if req_str.contains("/bundle.js") {
                    if req_str.contains("If-None-Match:") {
                        // Changed ETag with large 80 KiB payload exceeding read_bounded_response buffer!
                        let big_js = "A".repeat(80 * 1024);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nETag: \"v2\"\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            big_js.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(big_js.as_bytes());
                    } else {
                        // Short initial cached body with max-age=0 + ETag to force revalidation on 2nd request
                        let small_js = "console.log(1);";
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nETag: \"v1\"\r\nCache-Control: public, max-age=1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{small_js}",
                            small_js.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let dc_proxy = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{up_port}"),
        Some("DC-Framing"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse dc");
    service.add_proxy(dc_proxy).expect("add dc");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_handle, proxy_port) = server.start_background().expect("start proxy");
    thread::sleep(Duration::from_millis(40));

    // 1. Origin-form `GET /origin-check HTTP/1.1` -> rewritten to absolute-form for upstream HTTP proxy
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("c1");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        c.write_all(
            b"GET /origin-check HTTP/1.1\r\nHost: app.origin-test.example\r\nConnection: close\r\n\r\n",
        )
        .expect("w1");
        let mut r = String::new();
        let _ = c.read_to_string(&mut r);
        assert!(
            r.contains("ABS_OK"),
            "Origin-form must be rewritten to absolute-form: {r}"
        );
    }

    // 2. Chunked upload with `10\r\n\r\n...` (contains `0\r\n\r\n` substring!) must NOT truncate early
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("c2");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        // First chunk is 0x10 (16 bytes) starting with `\r\n` (`\r\n` + 14 bytes = 16 bytes)
        let req = concat!(
            "POST http://app.origin-test.example/chunked-upload HTTP/1.1\r\n",
            "Host: app.origin-test.example\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n\r\n",
            "10\r\n",
            "\r\n12345678901234\r\n",
            "d\r\n",
            "TAIL_CHUNK_OK\r\n",
            "0\r\n\r\n"
        );
        c.write_all(req.as_bytes()).expect("w2");
        let mut r = String::new();
        let _ = c.read_to_string(&mut r);
        assert!(
            r.contains("FULL_CHUNKED_OK"),
            "Chunked body with 10\\r\\n\\r\\n must forward completely, got: {r}"
        );
    }

    // 3. ETag revalidation returning >64 KiB response must preserve HTTP/1.1 200 OK status line & full 80 KiB body
    {
        let mut c1 = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("c3a");
        c1.set_read_timeout(Some(Duration::from_secs(3))).ok();
        c1.write_all(
            b"GET http://cdn.origin-test.example/bundle.js HTTP/1.1\r\nHost: cdn.origin-test.example\r\nConnection: close\r\n\r\n",
        )
        .expect("w3a");
        let mut r1 = String::new();
        let _ = c1.read_to_string(&mut r1);
        assert!(r1.contains("console.log(1);"), "Initial fetch ok: {r1}");

        thread::sleep(Duration::from_millis(1150));

        let mut c2 = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("c3b");
        c2.set_read_timeout(Some(Duration::from_secs(3))).ok();
        c2.write_all(
            b"GET http://cdn.origin-test.example/bundle.js HTTP/1.1\r\nHost: cdn.origin-test.example\r\nConnection: close\r\n\r\n",
        )
        .expect("w3b");
        let mut r2 = Vec::new();
        let _ = c2.read_to_end(&mut r2);
        let r2_str = String::from_utf8_lossy(&r2);
        assert!(
            r2_str.starts_with("HTTP/1.1 200 OK\r\n") && r2.len() > 80 * 1024,
            "ETag revalidation overflow must stream intact HTTP status/headers + 80 KiB body, got len={}",
            r2.len()
        );
    }

    shutdown.store(true, Ordering::Relaxed);
    stop_flag.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
}

fn build_tls_client_hello_with_sni(hostname: &str) -> Vec<u8> {
    let host_bytes = hostname.as_bytes();
    let sni_entry_len = 1 + 2 + host_bytes.len();
    let sni_list_len = sni_entry_len;
    let sni_ext_data_len = 2 + sni_list_len;
    let exts_len = 4 + sni_ext_data_len;

    let mut body = Vec::with_capacity(64 + host_bytes.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0x00); // session_id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression methods
    body.extend_from_slice(&(exts_len as u16).to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]); // SNI extension type
    body.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    body.push(0x00); // host_name type
    body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(host_bytes);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16); // TLS Handshake
    record.extend_from_slice(&[0x03, 0x01]); // record version
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[test]
fn test_non_pipelined_tls_client_hello_sni_blocked_at_zero_upstream_bytes() {
    use std::sync::atomic::AtomicUsize;

    let dir = TestDir::new("pg_v1571_sni_non_pipelined");
    let service = build_test_service(&dir);

    let upstream_accepted = Arc::new(AtomicUsize::new(0));
    let upstream_received_after_connect = Arc::new(AtomicUsize::new(0));
    let up_acc_clone = Arc::clone(&upstream_accepted);
    let up_rx_clone = Arc::clone(&upstream_received_after_connect);
    let up_stop = Arc::new(AtomicBool::new(false));
    let up_stop_clone = Arc::clone(&up_stop);
    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let up_port = up_listener.local_addr().expect("up addr").port();
    up_listener.set_nonblocking(true).expect("nb");

    let up_thread = thread::spawn(move || {
        while !up_stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = up_listener.accept() {
                up_acc_clone.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut hdr = Vec::new();
                let mut tmp = [0u8; 512];
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    hdr.extend_from_slice(&tmp[..n]);
                    if hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = stream.flush();
                let mut post_buf = [0u8; 1024];
                if let Ok(n) = stream.read(&mut post_buf) {
                    up_rx_clone.fetch_add(n, Ordering::SeqCst);
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let mut up_proxy = UpstreamProxy::parse(
        &format!("http://resi_u:p@127.0.0.1:{up_port}"),
        Some("Mock RESI"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse mock upstream");
    up_proxy.pool_name = Some("residential".to_string());
    service.add_proxy(up_proxy).expect("add mock upstream");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_handle, proxy_port) = server.start_background().expect("start proxy");

    // 1. Send plain CONNECT to raw IP (NO pipelined ClientHello) + split ClientHello across 2 TCP writes (PQ-TLS fragmentation!)
    let mut client = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(3))).ok();
    client
        .write_all(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
        .expect("send connect");

    let mut resp = [0u8; 128];
    let n = client.read(&mut resp).expect("read 200");
    let resp_str = String::from_utf8_lossy(&resp[..n]);
    assert!(
        resp_str.starts_with("HTTP/1.1 200"),
        "Expected 200, got: {resp_str}"
    );

    // Split TLS ClientHello in half so SNI extension lands in the 2nd TCP segment
    let client_hello = build_tls_client_hello_with_sni("r1---sn-test.googlevideo.com");
    let mid = client_hello.len() / 2;
    client
        .write_all(&client_hello[..mid])
        .expect("send client hello part 1");
    let _ = client.flush();
    thread::sleep(Duration::from_millis(20));
    client
        .write_all(&client_hello[mid..])
        .expect("send client hello part 2");
    let _ = client.flush();

    let mut eof_buf = [0u8; 64];
    let _ = client.read(&mut eof_buf);

    up_stop.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
    shutdown.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    assert_eq!(
        upstream_accepted.load(Ordering::SeqCst),
        0,
        "P0-4: Raw-IP blocked SNI must be rejected BEFORE dialing any upstream RESI socket"
    );
    assert_eq!(
        upstream_received_after_connect.load(Ordering::SeqCst),
        0,
        "Fragmented TLS ClientHello to blocked SNI must forward 0 bytes upstream"
    );
}

#[test]
fn test_p0_1_preferred_id_cannot_override_route_pool_and_p0_5_unified_resi_detection() {
    use proxy_guard::domain::{
        is_residential_pool_or_tag, is_residential_provider_host, ProxySelectionQuery,
    };

    // P0-5: Unified residential detection across pool names, tags, and major providers
    for pool in [
        "residential",
        "resi",
        "resi_us",
        "us-resi",
        "mobile",
        "mobile_jp",
        "brightdata",
        "smartproxy",
        "decodo",
        "soax",
        "netnut",
    ] {
        assert!(
            is_residential_pool_or_tag(pool),
            "Expected residential pool/tag classification for '{pool}'"
        );
    }
    for host in [
        "brd.superproxy.io",
        "gate.smartproxy.com",
        "gate.decodo.com",
        "proxy.soax.com",
        "gw.netnut.io",
        "gw-us.bifrostnetwork.cc",
    ] {
        assert!(
            is_residential_provider_host(host),
            "Expected residential provider host classification for '{host}'"
        );
    }

    // P0-1: preferred_id pointing to a RESI proxy must NEVER satisfy a RoutePool("static_isp") query
    let dir = TestDir::new("pg_v1590_p0_1_preferred_pool");
    let service = build_test_service(&dir);

    let mut resi = UpstreamProxy::parse(
        "http://resi_u:p@gw-us.bifrostnetwork.cc:9521",
        Some("RESI"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi");
    resi.pool_name = Some("residential".to_string());
    let resi_id = service.add_proxy(resi).expect("add resi");

    let mut isp = UpstreamProxy::parse(
        "http://isp_u:p@isp.example.com:8080",
        Some("Static ISP"),
        Some("US"),
        Some(vec!["static_isp".to_string()]),
    )
    .expect("parse isp");
    isp.pool_name = Some("static_isp".to_string());
    let isp_id = service.add_proxy(isp).expect("add isp");

    let q = ProxySelectionQuery {
        pool: Some("static_isp".to_string()),
        preferred_id: Some(resi_id),
        ..Default::default()
    };
    let selected = service.select_proxy(&q).expect("select static_isp proxy");
    assert_eq!(
        selected.id, isp_id,
        "P0-1: preferred_id belonging to 'residential' must NOT bypass pool='static_isp'"
    );
}

#[test]
fn test_find_proxy_pool_prefers_exact_identity_on_shared_host() {
    let dir = TestDir::new("pg_v1572_shared_host_pool");
    let service = build_test_service(&dir);

    let mut dc = UpstreamProxy::parse(
        "socks5://dc_user:p@gw-shared.example.com:9520",
        Some("Shared DC"),
        Some("US"),
        None,
    )
    .expect("parse dc");
    dc.pool_name = Some("datacenter".to_string());
    service.add_proxy(dc).expect("add dc");

    let mut resi = UpstreamProxy::parse(
        "socks5://resi_user-session-{session}-ttl-300:p@gw-shared.example.com:9521",
        Some("Shared RESI"),
        Some("JP"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi");
    resi.pool_name = Some("residential".to_string());
    service.add_proxy(resi).expect("add resi");

    assert_eq!(
        service
            .find_proxy_pool("gw-shared.example.com:9521:resi_user-session-deadbeef-ttl-300")
            .as_deref(),
        Some("residential")
    );
    assert_eq!(
        service
            .find_proxy_pool("gw-shared.example.com:9520:dc_user")
            .as_deref(),
        Some("datacenter")
    );
}
