//! Comprehensive Regression & E2E Suite for `proxy-guard v1.74.2`:
//! 1. Colon-in-tilde-session `:3128` `Proxy-Authorization` routing (`static_ip~US~100.85.236.57:5555:email~muse~rr`
//!    and `bridge_resi~US~wl:100.85.236.57:5555:email~muse`) + `"loopback_bridged": true` on remote
//!    `bridge_resi` `127.0.0.1` leases.
//! 2. Strict Geo Guard: untagged/unadaptable `socks5://127.0.0.1:7890` (`country: None`) never leaks
//!    into explicit `country` or `preferred_countries` (`client_preferred_countries` /
//!    `provider_preferred_countries`) selection or fallback, even when preferred-country static nodes
//!    are degraded or disabled.
//! 3. Fast Loopback Port Circuit-Breaker: dead `127.0.0.1:<closed_port>` listeners enter a `180s`
//!    global cooldown (`failure_count >= 2`, `cooldown_until_epoch_secs.is_some()`) after `2`
//!    consecutive failures across live `:3128` CONNECT failover and `POST /proxies/report`.

use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy, UpstreamProxyUpdate};
use proxy_guard::handlers::handle_request;
use proxy_guard::local_bridge::MIHOMO_BRIDGE_TAG;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::auth_routing::extract_proxy_query_from_headers_with_password;
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pg_v1742_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

fn build_service(dir: &std::path::Path, strategy: ProxyRotationStrategy) -> Arc<ProxyGuardService> {
    let storage = Arc::new(FileStorageAdapter::new(dir));
    let pool = Arc::new(ProxyPool::new(Arc::clone(&storage) as Arc<_>, strategy));
    Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ))
}

#[test]
fn test_colon_in_tilde_session_auth_routing_and_remote_bridge_resi_loopback_flag() {
    for (raw_user, exp_pool, exp_cc, exp_sess, exp_rr) in [
        (
            "static_ip~US~100.85.236.57:5555:noah@genrostore.com~muse~rr",
            "static_ip",
            "US",
            "100.85.236.57:5555:noah@genrostore.com",
            true,
        ),
        (
            "bridge_resi~US~wl:100.85.236.57:5555:caleb@genrostore.com~muse",
            "bridge_resi",
            "US",
            "wl:100.85.236.57:5555:caleb@genrostore.com",
            false,
        ),
    ] {
        let hdr = format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(format!("{raw_user}:pgsecret").as_bytes())
        );
        let q = extract_proxy_query_from_headers_with_password(&hdr, Some("pgsecret"));
        assert_eq!(q.pool.as_deref(), Some(exp_pool));
        assert_eq!(q.country.as_deref(), Some(exp_cc));
        assert_eq!(q.session_id.as_deref(), Some(exp_sess));
        assert_eq!(q.provider.as_deref(), Some("muse"));
        assert_eq!(q.round_robin, exp_rr);
    }

    let dir = temp_dir("remote_bridge_resi");
    let svc = build_service(&dir, ProxyRotationStrategy::RoundRobin);
    svc.set_detected_public_ip("203.0.113.10".to_string());
    svc.set_proxy_auth_password(Some("pgsecret".to_string()))
        .expect("set pw");
    svc.set_resi_allowed_providers(vec!["muse".to_string()])
        .expect("set providers");

    let mut bridge_px = UpstreamProxy::parse(
        "socks5://127.0.0.1:27909",
        Some("Mihomo US RESI 01"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            MIHOMO_BRIDGE_TAG.to_string(),
        ]),
    )
    .expect("parse bridge_resi");
    bridge_px.pool_name = Some("residential".to_string());
    svc.add_proxy(bridge_px).expect("add bridge_resi");

    let resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "headers": {
                "host": "proxy.genrostore.com",
                "cf-connecting-ip": "140.245.103.185"
            },
            "body": {
                "pool": "bridge_resi",
                "country": "US",
                "provider": "muse",
                "session_id": "wl:100.85.236.57:5555:test@genrostore.com"
            }
        }),
        &svc,
    );
    assert_eq!(resp["status"], 200);
    let body: Value = serde_json::from_str(resp["body"].as_str().expect("body str")).expect("json");
    assert_eq!(body["loopback_bridged"], json!(true));
    assert_eq!(body["module_proxy"]["protocol"], json!("http"));
    assert_eq!(
        body["module_proxy"]["username"],
        json!("bridge_resi~US~wl:100.85.236.57:5555:test@genrostore.com~muse")
    );
    assert!(
        body["playwright_config"]["server"]
            .as_str()
            .is_some_and(|s| s.starts_with("http://") && s.ends_with(":3128")),
        "Expected remote bridge_resi lease to rewrite server to :3128 HTTP bridge, got: {}",
        body["playwright_config"]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_strict_geo_guard_never_leaks_untagged_rotating_7890_to_preferred_or_explicit_country() {
    let dir = temp_dir("strict_geo");
    let svc = build_service(&dir, ProxyRotationStrategy::DynamicClean);
    svc.set_resi_allowed_providers(vec!["muse".to_string()])
        .expect("set providers");

    let mut ca_static = UpstreamProxy::parse(
        "https://u:p@ca-058.totallyacdn.com:443",
        Some("CA 058"),
        Some("CA"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse ca");
    ca_static.pool_name = Some("static_ip".to_string());
    let ca_id = svc.add_proxy(ca_static).expect("add ca");

    let mut us_static = UpstreamProxy::parse(
        "https://u:p@us-east-146.totallyacdn.com:443",
        Some("US 146"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse us");
    us_static.pool_name = Some("static_ip".to_string());
    let us_id = svc.add_proxy(us_static).expect("add us");

    // Register untagged `socks5://127.0.0.1:7890` with `country = None` (rotating JP/HK/SG/DE)
    let mut untagged_7890 = UpstreamProxy::parse(
        "socks5://127.0.0.1:7890",
        Some("Mihomo Rotating Mixed"),
        None,
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse 7890");
    untagged_7890.pool_name = Some("static_ip".to_string());
    let id_7890 = svc.add_proxy(untagged_7890).expect("add 7890");

    let _ = handle_request(
        json!({
            "method": "POST",
            "path": "/rules",
            "body": {
                "provider_preferred_countries": { "muse": "CA" }
            }
        }),
        &svc,
    );

    // 1. Degrade CA static (`failure_count = 3`) while `127.0.0.1:7890` has `failure_count = 0`:
    //    Wildcard `provider="muse"` MUST fall back to known `US` (`country="US"`), NEVER `:7890`!
    for _ in 0..3 {
        svc.record_proxy_failure_with_reason(&ca_id, Some("simulated timeout"));
    }
    for idx in 0..6 {
        let lease = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "body": {
                    "provider": "muse",
                    "dynamic_clean": true,
                    "session_id": format!("muse_wc_{idx}")
                }
            }),
            &svc,
        );
        assert_eq!(lease["status"], 200);
        let b: Value = serde_json::from_str(lease["body"].as_str().expect("str")).expect("json");
        assert_eq!(b["proxy"]["id"], json!(us_id));
        assert_ne!(b["proxy"]["id"], json!(id_7890));
    }

    // 2. Disable BOTH CA and US static nodes so ONLY `127.0.0.1:7890` (`country: None`) remains:
    //    Both explicit `country: "US,CA"` AND wildcard `provider: "muse"` MUST fail closed (404),
    //    while an unpinned provider (`provider: "generic_scraper"`) without preferred_countries can still use `:7890`.
    svc.update_proxies_batch(
        &[ca_id, us_id],
        &UpstreamProxyUpdate {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .expect("disable ca+us");

    let explicit_cc = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "provider": "muse", "country": "US,CA" }
        }),
        &svc,
    );
    assert_eq!(explicit_cc["status"], 404);

    let wildcard_muse = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "provider": "muse", "dynamic_clean": true }
        }),
        &svc,
    );
    assert_eq!(wildcard_muse["status"], 404);

    let unpinned = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "provider": "generic_scraper" }
        }),
        &svc,
    );
    assert_eq!(unpinned["status"], 200);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fast_loopback_circuit_breaker_trips_180s_cooldown_on_two_failures_and_colon_session_tunnels(
) {
    let dir = temp_dir("loopback_breaker");
    let svc = build_service(&dir, ProxyRotationStrategy::RoundRobin);
    svc.set_resi_allowed_providers(vec![
        "muse".to_string(),
        "sheerid".to_string(),
        "asus".to_string(),
    ])
    .expect("set providers");

    // Bind and immediately drop a TCP listener to obtain a guaranteed closed loopback port
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .expect("bind dead")
        .local_addr()
        .expect("addr")
        .port();

    // Start a healthy mock HTTP CONNECT upstream proxy on 127.0.0.1
    let healthy_listener = TcpListener::bind("127.0.0.1:0").expect("bind healthy");
    healthy_listener.set_nonblocking(true).expect("nonblocking");
    let healthy_port = healthy_listener.local_addr().expect("addr").port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let up_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match healthy_listener.accept() {
                Ok((mut s, _)) => {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nPONG");
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut dead_px = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{dead_port}"),
        Some("Dead Mihomo 27903"),
        Some("US"),
        Some(vec!["residential".to_string(), "bridge_resi".to_string()]),
    )
    .expect("parse dead");
    dead_px.pool_name = Some("residential".to_string());
    let dead_id = svc.add_proxy(dead_px).expect("add dead");

    let mut healthy_px = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{healthy_port}"),
        Some("Healthy Mihomo 27909"),
        Some("US"),
        Some(vec!["residential".to_string(), "bridge_resi".to_string()]),
    )
    .expect("parse healthy");
    healthy_px.pool_name = Some("residential".to_string());
    let healthy_id = svc.add_proxy(healthy_px).expect("add healthy");

    let server = ProxyServer::new(0, None, Arc::clone(&svc));
    let shutdown = server.shutdown_handle();
    let (_srv_thread, listen_port) = server.start_background().expect("start proxy server");

    // Send live `:3128` CONNECT tunnels across distinct providers using colon-containing `session_id`s
    for (prov, target_host) in [
        ("muse", "auth.muse.ai:443"),
        ("muse", "api.muse.ai:443"),
        ("sheerid", "services.sheerid.com:443"),
        ("sheerid", "my.sheerid.com:443"),
    ] {
        let auth = base64_encode(
            format!("bridge_resi~US~wl:100.85.236.57:5555:u@{prov}.test~{prov}~rr:x").as_bytes(),
        );
        let mut client = TcpStream::connect(format!("127.0.0.1:{listen_port}")).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let req = format!(
            "CONNECT {target_host} HTTP/1.1\r\nHost: {target_host}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).expect("write");
        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).unwrap_or(0);
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "Colon-in-session :3128 tunnel ({prov}) must fail over cleanly to healthy bridge_resi, got: {text}"
        );
    }

    // Verify `dead_id` hit 2 failures and entered global 180s circuit-breaker cooldown!
    let proxies = svc.list_proxies();
    let dead_after = proxies
        .iter()
        .find(|p| p.id == dead_id)
        .expect("find dead proxy");
    assert!(
        dead_after.failure_count >= 2 && dead_after.cooldown_until_epoch_secs.is_some(),
        "Expected dead loopback port to trip 180s global cooldown after 2 CONNECT failures, got failure_count={} cooldown={:?}",
        dead_after.failure_count,
        dead_after.cooldown_until_epoch_secs
    );

    // Also verify 2 client-scoped `POST /proxies/report` failures trip the 180s cooldown on a loopback port
    let _ = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/update",
            "body": { "id": dead_id, "reset_health": true }
        }),
        &svc,
    );
    for worker_ip in ["140.245.103.185", "171.243.48.66"] {
        let rep = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/report",
                "body": {
                    "id": dead_id,
                    "provider": "muse",
                    "client_ip": worker_ip,
                    "success": false,
                    "error": "SOCKS5 upstream timeout"
                }
            }),
            &svc,
        );
        assert_eq!(rep["status"], 200);
    }
    let proxies_after_rep = svc.list_proxies();
    let dead_rep_state = proxies_after_rep
        .iter()
        .find(|p| p.id == dead_id)
        .expect("find dead after report");
    assert_eq!(dead_rep_state.failure_count, 2);
    assert!(
        dead_rep_state.cooldown_until_epoch_secs.is_some(),
        "Expected 2 client-scoped /proxies/report failures on loopback port to trip 180s global cooldown"
    );

    // Subsequent lease for a brand-new 3rd provider (`asus`) MUST select `healthy_id` immediately
    let next = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "pool": "bridge_resi", "country": "US", "provider": "asus" }
        }),
        &svc,
    );
    let next_body: Value =
        serde_json::from_str(next["body"].as_str().expect("body")).expect("json");
    assert_eq!(next_body["proxy"]["id"], json!(healthy_id));

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
    let _ = std::fs::remove_dir_all(&dir);
}
