use proxy_guard::domain::{ProxyRotationStrategy, ProxySelectionQuery, RuleAction, UpstreamProxy};
use proxy_guard::ports::{FlowOptimizerPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::rules_engine::RulesEngine;
use proxy_guard::service::{Provider403CircuitBreaker, ProxyGuardService};
use proxy_guard::storage::FileStorageAdapter;
use std::path::PathBuf;
use std::sync::Arc;

fn make_temp_service(tag: &str, strategy: ProxyRotationStrategy) -> (PathBuf, ProxyGuardService) {
    let dir = std::env::temp_dir().join(format!(
        "pg_v166_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(Arc::clone(&storage) as Arc<_>, strategy));
    let svc = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        4.0,
    );
    (dir, svc)
}

#[test]
fn time_decayed_failure_density_demotes_flapping_proxy_despite_zero_consecutive_failure_count() {
    let (dir, svc) = make_temp_service("flapping", ProxyRotationStrategy::LowestFailures);

    let flapping = UpstreamProxy::parse(
        "http://u1:p1@198.51.100.10:8080",
        Some("flapping"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("flapping proxy");
    let stable = UpstreamProxy::parse(
        "http://u2:p2@198.51.100.11:8080",
        Some("stable"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("stable proxy");

    let flap_id = svc.add_proxy(flapping).expect("add flapping");
    let stable_id = svc.add_proxy(stable).expect("add stable");

    // Simulate (Fail, Fail, Succeed) x 3: consecutive `failure_count` resets to 0 on every 3rd step,
    // which previously fooled memoryless LowestFailures into treating `flapping` as 100% healthy.
    for _ in 0..3 {
        svc.record_proxy_result(&flap_id, false);
        svc.record_proxy_result(&flap_id, false);
        svc.record_proxy_result(&flap_id, true);
    }
    svc.record_proxy_result(&stable_id, true);

    let listed = svc.list_proxies();
    let flap_rec = listed.iter().find(|p| p.id == flap_id).expect("flap_rec");
    assert_eq!(
        flap_rec.failure_count, 0,
        "public consecutive streak contract remains 0 after a verified success"
    );

    let query = ProxySelectionQuery {
        round_robin: false,
        lease_affinity: false,
        ..Default::default()
    };
    for _ in 0..8 {
        let picked = svc
            .select_proxy(&query)
            .expect("select under LowestFailures");
        assert_eq!(
            picked.id, stable_id,
            "LowestFailures must demote flapping proxy via continuous time-decayed failure density"
        );
    }

    // Operator explicit restore resets decayed failure density so both proxies rotate evenly again.
    let _ = svc.restore_unhealthy_proxies();
    let mut seen_flap = false;
    let mut seen_stable = false;
    for _ in 0..6 {
        let picked = svc.select_proxy(&query).expect("select after restore");
        if picked.id == flap_id {
            seen_flap = true;
        }
        if picked.id == stable_id {
            seen_stable = true;
        }
    }
    assert!(
        seen_flap && seen_stable,
        "both proxies should rotate cleanly after restore"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cost_aware_bandit_exploits_cheap_static_ip_when_clean_and_shifts_to_resi_when_blocked() {
    let (dir, svc) = make_temp_service("bandit", ProxyRotationStrategy::CostBandit);

    let mut static_px = UpstreamProxy::parse(
        "https://u_isp:p_isp@198.51.100.21:443",
        Some("cheap-static"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("static");
    static_px.pool_name = Some("static_ip".to_string());

    let mut resi_px = UpstreamProxy::parse(
        "http://customer-resi_u-cc-us:p_resi@pr.oxylabs.io:7777",
        Some("paid-resi"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("resi");
    resi_px.pool_name = Some("residential".to_string());

    let static_id = svc.add_proxy(static_px).expect("add static");
    let resi_id = svc.add_proxy(resi_px).expect("add resi");

    // Warm both arms with clean outcomes on provider "sheerid"
    for _ in 0..25 {
        svc.record_provider_proxy_outcome(&static_id, "sheerid", true);
        svc.record_provider_proxy_outcome(&resi_id, "sheerid", true);
    }

    let query = ProxySelectionQuery {
        provider: Some("sheerid".to_string()),
        country: Some("US".to_string()),
        lease_affinity: false,
        ..Default::default()
    };

    let mut static_picks_clean = 0usize;
    for _ in 0..60 {
        let picked = svc.select_proxy(&query).expect("bandit select clean");
        if picked.id == static_id {
            static_picks_clean += 1;
        }
    }
    assert!(
        static_picks_clean >= 45,
        "CostBandit must strongly prefer ~7x cheaper StaticIp when both arms succeed, got {static_picks_clean}/60"
    );

    // Non-stationary shift: target begins blocking StaticIp (consecutive failures on "sheerid")
    for _ in 0..40 {
        svc.record_provider_proxy_outcome(&static_id, "sheerid", false);
        svc.record_provider_proxy_outcome(&resi_id, "sheerid", true);
    }

    let mut resi_picks_after_block = 0usize;
    for _ in 0..60 {
        let picked = svc.select_proxy(&query).expect("bandit select post-block");
        if picked.id == resi_id {
            resi_picks_after_block += 1;
        }
    }
    assert!(
        resi_picks_after_block >= 48,
        "CostBandit must shift to Residential after StaticIp starts failing, got {resi_picks_after_block}/60"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p2c_peak_ewma_sheds_stalled_high_rtt_proxy_within_one_spike_observation() {
    let (dir, svc) = make_temp_service("p2c_ewma", ProxyRotationStrategy::P2cPeakEwma);

    let fast_a = svc
        .add_proxy(
            UpstreamProxy::parse(
                "http://u:p@198.51.100.31:8080",
                Some("fast-a"),
                Some("US"),
                None,
            )
            .expect("fast-a"),
        )
        .expect("add fast-a");
    let fast_b = svc
        .add_proxy(
            UpstreamProxy::parse(
                "http://u:p@198.51.100.32:8080",
                Some("fast-b"),
                Some("US"),
                None,
            )
            .expect("fast-b"),
        )
        .expect("add fast-b");
    let stalled_c = svc
        .add_proxy(
            UpstreamProxy::parse(
                "http://u:p@198.51.100.33:8080",
                Some("stalled-c"),
                Some("US"),
                None,
            )
            .expect("stalled-c"),
        )
        .expect("add stalled-c");

    svc.record_proxy_latency_us(&fast_a, 14_000, true); // 14 ms
    svc.record_proxy_latency_us(&fast_b, 16_000, true); // 16 ms
    svc.record_proxy_latency_us(&stalled_c, 18_000, true); // initially 18 ms
                                                           // Inject a single 1,200 ms stall spike on `stalled_c`: Peak-EWMA jumps immediately!
    svc.record_proxy_latency_us(&stalled_c, 1_200_000, true);

    let query = ProxySelectionQuery {
        lease_affinity: false,
        ..Default::default()
    };
    let mut stalled_picks = 0usize;
    for _ in 0..60 {
        let picked = svc.select_proxy(&query).expect("p2c select");
        if picked.id == stalled_c {
            stalled_picks += 1;
        }
    }
    assert_eq!(
        stalled_picks, 0,
        "P2C + Peak-EWMA with 2 fast nodes out of 3 must never lose a 2-choice comparison to a 1200ms stalled node"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zero_cliff_bounded_eviction_preserves_active_403_circuit_breaker_under_session_flood() {
    let cb = Provider403CircuitBreaker::new();

    // Seed 4,095 old scopes first
    for i in 0..4_095 {
        let scope = format!("ephemeral-worker-{i}");
        let _ = cb.record_403(Some("muse"), Some(&scope), Some("px-old"));
    }
    std::thread::sleep(std::time::Duration::from_millis(1100));

    // Record an active 403 streak on a live worker with a newer timestamp
    assert_eq!(
        cb.record_403(Some("sheerid"), Some("active-worker"), Some("px-1")),
        (1, false)
    );

    // Push capacity past 4,096: previously `map.clear()` wiped `active-worker` back to 0!
    for i in 4_095..4_200 {
        let scope = format!("ephemeral-worker-{i}");
        let _ = cb.record_403(Some("muse"), Some(&scope), Some("px-new"));
    }

    assert_eq!(
        cb.consecutive_count(Some("sheerid"), Some("active-worker")),
        1,
        "Zero-cliff eviction must preserve newer active 403 circuit-breaker state"
    );
    assert_eq!(
        cb.record_403(Some("sheerid"), Some("active-worker"), Some("px-2")),
        (2, true),
        "Second distinct-IP 403 on active-worker must still trigger fail-fast"
    );
}

#[test]
fn stateless_cdn_split_routing_and_v166_dual_tier_https_browser_cache_compile_cleanly() {
    let engine = RulesEngine::with_builtin_rules();
    for direct_cdn in [
        "https://cdn.oaistatic.com/assets/main-abc12345.js",
        "https://fastly.jsdelivr.net/npm/chart.js",
        "https://gcore.jsdelivr.net/npm/vue",
        "https://cdn.skypack.dev/canvas-confetti",
        "https://assets.vercel.com/image/upload/front/favicon.ico",
        "https://static-cdn.jtvnw.net/ttv-static/404_preview.jpg",
    ] {
        let dec = engine.evaluate(direct_cdn, "CONNECT", None);
        assert_eq!(
            dec.action,
            RuleAction::BypassDirect,
            "expected BypassDirect for stateless CDN {direct_cdn}, got {:?}",
            dec.action
        );
    }
    assert!(
        engine
            .evaluate("https://fonts.bunny.net/css", "CONNECT", None)
            .is_blocked(),
        "fonts.bunny.net must be blocked at 0 upstream bytes"
    );

    let (dir, svc) = make_temp_service("scripts_v166", ProxyRotationStrategy::CostBandit);
    let pw_py = svc.generate_client_script("playwright_py").expect("pw_py");
    let pw_ts = svc.generate_client_script("playwright_ts").expect("pw_ts");
    let cf_py = svc.generate_client_script("camoufox_py").expect("cf_py");

    for py_needle in [
        "launch_camoufox_with_proxy_guard",
        "_BoundedRamAssetLru",
        "get_browser_cache_stats",
        "canonicalize_cache_url",
        "IMMUTABLE_MAX_TTL_SECS = 604_800",
        "stale-while-revalidate",
        "_prune_disk_cache_if_needed",
    ] {
        assert!(
            pw_py.contains(py_needle),
            "playwright_py missing {py_needle}"
        );
    }

    for ts_needle in [
        "launchFirefoxWithProxyGuard",
        "BoundedRamAssetLru",
        "getBrowserCacheStats",
        "canonicalizeCacheUrl",
        "IMMUTABLE_MAX_TTL_MS = 604_800_000",
        "stale-while-revalidate",
        "pruneDiskCacheIfNeeded",
    ] {
        assert!(
            pw_ts.contains(ts_needle),
            "playwright_ts missing {ts_needle}"
        );
    }

    for cf_needle in [
        "IMMUTABLE_MAX_TTL_SECS",
        "stale-while-revalidate",
        "inflight_fetches",
        "cdn.oaistatic.com",
    ] {
        assert!(cf_py.contains(cf_needle), "camoufox_py missing {cf_needle}");
    }

    // Mechanically compile Python modules with `python3` AST compiler to guarantee valid Python syntax
    let py_file = dir.join("verify_pw_py.py");
    let cf_file = dir.join("verify_cf_py.py");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(&py_file, &pw_py).expect("write pw_py");
    std::fs::write(&cf_file, &cf_py).expect("write cf_py");
    let status = std::process::Command::new("python3")
        .args([
            "-m",
            "py_compile",
            py_file.to_str().unwrap_or(""),
            cf_file.to_str().unwrap_or(""),
        ])
        .status()
        .expect("run python3 -m py_compile");
    assert!(
        status.success(),
        "generated Python scripts must pass py_compile"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v166_browser_https_asset_cache_runtime_executes_l1_ram_disk_swr_and_query_canonicalization() {
    let (dir, svc) = make_temp_service("py_runtime_cache", ProxyRotationStrategy::CostBandit);
    let pw_py = svc.generate_client_script("playwright_py").expect("pw_py");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let mod_path = dir.join("pg_launcher.py");
    std::fs::write(&mod_path, &pw_py).expect("write pg_launcher.py");

    let harness = dir.join("run_cache_test.py");
    let cache_dir = dir.join("browser_assets");
    let harness_code = format!(
        r#"import sys, types, pathlib

# Stub playwright.sync_api before importing generated launcher
pw_pkg = types.ModuleType("playwright")
pw_sync = types.ModuleType("playwright.sync_api")
pw_sync.Playwright = object
pw_sync.BrowserContext = object
pw_sync.Page = object
sys.modules["playwright"] = pw_pkg
sys.modules["playwright.sync_api"] = pw_sync
sys.path.insert(0, {dir_str:?})

import pg_launcher as pg

# 1. Verify query canonicalization strips volatile tracking params while keeping semantic version params
u1 = "https://cdn.jsdelivr.net/npm/app@1.0/dist/bundle.a1b2c3d4e5.js?v=2&utm_source=fb&fbclid=xyz123&_ts=999"
u2 = "https://cdn.jsdelivr.net/npm/app@1.0/dist/bundle.a1b2c3d4e5.js?gclid=abc&v=2#section"
assert pg.canonicalize_cache_url(u1) == pg.canonicalize_cache_url(u2), "canonical URLs must match"

# 2. Verify 7-day immutable TTL and stale-while-revalidate grace window
ttl_imm = pg._parse_freshness_secs({{"cache-control": "public, max-age=31536000, immutable"}}, u1)
assert ttl_imm == 604_800, f"expected 604800, got {{ttl_imm}}"
ttl_swr = pg._parse_freshness_secs({{"cache-control": "public, max-age=3600, stale-while-revalidate=7200"}}, "https://gstatic.com/sdk.js")
assert ttl_swr == 10_800, f"expected 10800 (3600+7200), got {{ttl_swr}}"

# 3. End-to-end mock BrowserContext route + response capture simulation
class MockContext:
    def __init__(self):
        self.route_fn = None
        self.listeners = {{}}
    def route(self, pattern, handler):
        self.route_pattern = pattern
        self.route_fn = handler
    def on(self, event, cb):
        self.listeners[event] = cb

class MockReq:
    def __init__(self, url, headers=None):
        self.url = url
        self.method = "GET"
        self.resource_type = "script"
        self._hdrs = headers or {{}}
    def all_headers(self):
        return self._hdrs

class MockRoute:
    def __init__(self, req):
        self.request = req
        self.fulfilled = None
        self.continued = False
    def fulfill(self, **kwargs):
        self.fulfilled = kwargs
    def continue_(self):
        self.continued = True
    def abort(self, reason=""):
        self.aborted = reason

class MockResp:
    def __init__(self, req, body, headers):
        self.request = req
        self.url = req.url
        self.status = 200
        self._body = body
        self._hdrs = headers
    def all_headers(self):
        return self._hdrs
    def body(self):
        return self._body

ctx = MockContext()
stats = pg._attach_fallback_route_blocker(ctx, block_bloat=True, asset_cache_dir={cache_str:?}, max_cache_mb=32)

# First request -> MISS -> native network capture writes both L1 RAM and Disk
req1 = MockReq(u1)
r1 = MockRoute(req1)
ctx.route_fn(r1)
assert r1.continued is True and stats.misses == 1

payload = b"console.log('cached-https-bundle');"
ctx.listeners["response"](MockResp(req1, payload, {{"cache-control": "public, max-age=86400, immutable", "content-type": "application/javascript"}}))

# Second request with DIFFERENT tracking params (u2) -> L1 RAM HIT (0 disk I/O, 0 network bytes!)
req2 = MockReq(u2)
r2 = MockRoute(req2)
ctx.route_fn(r2)
assert r2.fulfilled is not None and r2.fulfilled["body"] == payload
assert stats.ram_hits == 1 and stats.bytes_saved == len(payload)

# Clear L1 RAM to simulate new worker boot -> Disk HIT (warms L1 RAM back up!)
pg._SHARED_L1_RAM_CACHE.clear()
req3 = MockReq(u2)
r3 = MockRoute(req3)
ctx.route_fn(r3)
assert r3.fulfilled is not None and r3.fulfilled["body"] == payload
assert stats.disk_hits == 1 and stats.total_hits == 2
assert pg.get_browser_cache_stats(ctx).to_report_fields() == {{"cache_hits": 2, "cache_bytes_saved": len(payload) * 2}}
print("Python Dual-Tier HTTPS Browser Cache E2E OK")
"#,
        dir_str = dir.to_str().unwrap_or("."),
        cache_str = cache_dir.to_str().unwrap_or("./cache"),
    );
    std::fs::write(&harness, harness_code).expect("write harness");
    let out = std::process::Command::new("python3")
        .arg(&harness)
        .output()
        .expect("execute python3 harness");
    assert!(
        out.status.success(),
        "Python runtime cache test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase2_event_driven_poll_and_linux_zero_copy_splice_relay_sustained_bidirectional_payloads() {
    use proxy_guard::proxy_server::kernel_io::zero_copy_spliced_bytes;
    use proxy_guard::proxy_server::tunnel::bidirectional_splice;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};

    let listener_a = TcpListener::bind("127.0.0.1:0").expect("bind a");
    let addr_a = listener_a.local_addr().expect("addr a");
    let listener_b = TcpListener::bind("127.0.0.1:0").expect("bind b");
    let addr_b = listener_b.local_addr().expect("addr b");

    let tx_payload: Vec<u8> = (0..262_144usize)
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let rx_payload: Vec<u8> = (0..524_288usize)
        .map(|i| ((i * 17 + 3) & 0xff) as u8)
        .collect();
    let tx_expected = tx_payload.clone();
    let rx_expected = rx_payload.clone();

    let client_thread = std::thread::spawn(move || {
        let mut client = TcpStream::connect(addr_a).expect("client connect");
        client.write_all(&tx_payload).expect("client write 256 KiB");
        let _ = client.shutdown(Shutdown::Write);
        let mut received = Vec::with_capacity(524_288);
        client
            .read_to_end(&mut received)
            .expect("client read 512 KiB");
        received
    });

    let origin_thread = std::thread::spawn(move || {
        let (mut origin_conn, _) = listener_b.accept().expect("origin accept");
        let write_half = origin_conn.try_clone().expect("clone origin");
        let writer = std::thread::spawn(move || {
            let mut w = write_half;
            w.write_all(&rx_payload).expect("origin write 512 KiB");
            let _ = w.shutdown(Shutdown::Write);
        });
        let mut received = Vec::with_capacity(262_144);
        origin_conn
            .read_to_end(&mut received)
            .expect("origin read 256 KiB");
        writer.join().expect("origin writer join");
        received
    });

    let (mut proxy_side_a, _) = listener_a.accept().expect("proxy accept client");
    let mut proxy_side_b = TcpStream::connect(addr_b).expect("proxy connect origin");

    let before_zc = zero_copy_spliced_bytes();
    let (tx, rx) = bidirectional_splice(&mut proxy_side_a, &mut proxy_side_b);
    let after_zc = zero_copy_spliced_bytes();

    let client_got = client_thread.join().expect("client join");
    let origin_got = origin_thread.join().expect("origin join");

    assert_eq!(tx, 262_144);
    assert_eq!(rx, 524_288);
    assert_eq!(
        origin_got, tx_expected,
        "client -> origin 256 KiB payload mismatch"
    );
    assert_eq!(
        client_got, rx_expected,
        "origin -> client 512 KiB payload mismatch"
    );

    #[cfg(target_os = "linux")]
    assert!(
        after_zc.saturating_sub(before_zc) >= 500_000,
        "sustained >=64 KiB plain-TCP flow on Linux must traverse zero-copy splice(2) pipe pool (delta={})",
        after_zc.saturating_sub(before_zc)
    );
    #[cfg(not(target_os = "linux"))]
    let _ = (before_zc, after_zc);
}

#[test]
fn phase2_prewarmed_upstream_socket_pool_reuses_warm_socket_and_evicts_dead_fin_sockets() {
    use proxy_guard::proxy_server::upstream_pool::{
        idle_prewarmed_socket_count, prewarm_proxy_socket_now, prewarmed_upstream_hits,
    };
    use proxy_guard::proxy_server::ProxyServer;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};

    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream mock");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");

    let upstream_worker = std::thread::spawn(move || {
        // 1st connection: pre-warmed socket that remote closes immediately while idle (`FIN`)
        let (stale_sock, _) = upstream_listener.accept().expect("accept stale prewarm");
        let _ = stale_sock.shutdown(Shutdown::Both);
        drop(stale_sock);

        // 2nd connection: fresh dial fallback after MSG_PEEK evicts the closed socket
        // 3rd connection: live pre-warmed socket reused at 0-RTT on the 2nd CONNECT request!
        for round in 0..2 {
            let (mut sock, _) = upstream_listener.accept().expect("accept live");
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).expect("read CONNECT");
            let req_txt = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req_txt.starts_with("CONNECT "),
                "expected CONNECT, got {req_txt}"
            );
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .expect("write 200");
            let mut ping = [0u8; 4];
            sock.read_exact(&mut ping).expect("read ping");
            assert_eq!(&ping, b"PING");
            let reply = if round == 0 { b"PONG1" } else { b"PONG2" };
            sock.write_all(reply).expect("write pong");
            let _ = sock.shutdown(Shutdown::Both);
        }
    });

    let (dir, svc) = make_temp_service("prewarm_pool", ProxyRotationStrategy::RoundRobin);
    let svc = Arc::new(svc);
    let px = UpstreamProxy::parse(
        &format!("http://u1:p1@{upstream_addr}"),
        Some("local-prewarm"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse upstream");
    let px_id = svc.add_proxy(px.clone()).expect("add proxy");

    let server = ProxyServer::new(0, None, Arc::clone(&svc));
    let shutdown = server.shutdown_handle();
    let (srv_handle, bound_port) = server.start_background().expect("start proxy server");

    // Step A: Pre-warm 1 socket that the mock upstream immediately closes (simulating idle server FIN).
    prewarm_proxy_socket_now(&px).expect("prewarm stale");
    assert_eq!(idle_prewarmed_socket_count(&px), 1);
    std::thread::sleep(std::time::Duration::from_millis(40));

    let mut c1 = TcpStream::connect(("127.0.0.1", bound_port)).expect("connect c1");
    c1.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .expect("write c1 CONNECT");
    let mut resp1 = [0u8; 128];
    let n1 = c1.read(&mut resp1).expect("read c1 200");
    assert!(String::from_utf8_lossy(&resp1[..n1]).contains("200"));
    c1.write_all(b"PING").expect("c1 ping");
    let mut pong1 = [0u8; 5];
    c1.read_exact(&mut pong1).expect("c1 pong1");
    assert_eq!(&pong1, b"PONG1");
    drop(c1);

    // Dead pre-warmed socket must NOT penalize proxy health!
    let rec = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == px_id)
        .expect("proxy rec");
    assert_eq!(
        rec.failure_count, 0,
        "stale prewarm eviction must record 0 failures"
    );

    // Step B: Pre-warm a live socket and verify 0-RTT checkout hit on the next CONNECT request!
    let hits_before = prewarmed_upstream_hits();
    prewarm_proxy_socket_now(&px).expect("prewarm live");
    assert_eq!(idle_prewarmed_socket_count(&px), 1);

    let mut c2 = TcpStream::connect(("127.0.0.1", bound_port)).expect("connect c2");
    c2.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .expect("write c2 CONNECT");
    let mut resp2 = [0u8; 128];
    let n2 = c2.read(&mut resp2).expect("read c2 200");
    assert!(String::from_utf8_lossy(&resp2[..n2]).contains("200"));
    c2.write_all(b"PING").expect("c2 ping");
    let mut pong2 = [0u8; 5];
    c2.read_exact(&mut pong2).expect("c2 pong2");
    assert_eq!(&pong2, b"PONG2");
    drop(c2);

    assert!(
        prewarmed_upstream_hits() > hits_before,
        "CONNECT must consume live pre-warmed socket from UpstreamPrewarmPool"
    );
    assert_eq!(idle_prewarmed_socket_count(&px), 0);

    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = srv_handle.join();
    upstream_worker.join().expect("upstream mock join");
    let _ = std::fs::remove_dir_all(&dir);
}
