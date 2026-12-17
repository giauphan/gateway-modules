//! Integration tests for `proxy-guard v1.70.0`:
//! 1. `~unmetered` on `residential` routes permits heavy streams ONLY for explicitly whitelisted
//!    hosts (preserving `muse-ai` CVM WebSockets on `muse.ai` / `metaaivm.com`) while enforcing
//!    `TunnelBudgetPolicy` and Layer-2 MIME Guard on all non-whitelisted hosts, and keeping
//!    mismatched-SNI `BypassDirect` / `resi_allowed_providers` checks active unconditionally.
//! 2. Regional Meta/Instagram/FBSBX stateless CDNs (`static.*.fbcdn.net`, `*.cdninstagram.com`,
//!    `lookaside.fbsbx.com`) route `BypassDirect` (0 B RESI) while `scontent*`, `video-*`,
//!    `external*`, Firefox `classify-client`/`location`/`normandy`, and `error.facebook.com` block.
//! 3. `config.json` & `POST /config` sync `upstream_proxies`, `routing_rules`, `default_route`,
//!    `resi_allowed_providers`, `whitelist_domains`, and `custom_blocked_domains` across both
//!    `FileStorageAdapter` and `GatewaySqliteStorage` (`gateway.db`).
//! 4. `CONNECT` block `estimated_bytes_saved` and `effective_pool_label("default")` attribution.

use proxy_guard::domain::{
    DefaultRoute, ProxyRotationStrategy, ProxySelectionQuery, RuleAction, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{ProxyPoolManagementPort, RuleManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::rules_engine::RulesEngine;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::{FileStorageAdapter, GatewaySqliteStorage};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[test]
fn v1_70_regional_meta_cdns_bypass_direct_while_scontent_video_and_noise_block() {
    let engine = RulesEngine::with_builtin_rules();

    for direct_host in [
        "https://static.xx.fbcdn.net:443/",
        "https://static.fhan5-1.fna.fbcdn.net:443/",
        "https://static-iad3-2.xx.fbcdn.net:443/",
        "https://lookaside.fbsbx.com:443/",
        "https://static.cdninstagram.com:443/",
        "https://static-iad3.cdninstagram.com:443/",
    ] {
        let dec = engine.evaluate(direct_host, "CONNECT", None);
        assert_eq!(
            dec.action,
            RuleAction::BypassDirect,
            "Expected BypassDirect for stateless CDN {direct_host}, got {:?}",
            dec.action
        );
    }

    for blocked_host in [
        "https://scontent.xx.fbcdn.net:443/",
        "https://scontent-iad3-1.xx.fbcdn.net:443/",
        "https://scontent-nrt1-1.cdninstagram.com:443/",
        "https://video.xx.fbcdn.net:443/",
        "https://video-iad3-1.xx.fbcdn.net:443/",
        "https://video.fhan5-1.fna.fbcdn.net:443/",
        "https://external.xx.fbcdn.net:443/",
        "https://external-iad3-1.xx.fbcdn.net:443/",
        "https://classify-client.services.mozilla.com:443/",
        "https://location.services.mozilla.com:443/",
        "https://normandy.cdn.mozilla.net:443/",
        "https://services.addons.mozilla.org:443/",
        "https://error.facebook.com:443/",
    ] {
        let dec = engine.evaluate(blocked_host, "CONNECT", None);
        assert!(
            dec.is_blocked(),
            "Expected blocked decision for {blocked_host}, got {:?}",
            dec.action
        );
    }

    // Realistic CONNECT estimated_bytes_saved for HeavyMedia & Telemetry domain blocks
    let video_connect = engine.evaluate("https://googlevideo.com:443/", "CONNECT", None);
    assert_eq!(video_connect.estimated_bytes_saved, 524_288);
    let telemetry_connect = engine.evaluate("https://error.facebook.com:443/", "CONNECT", None);
    assert_eq!(telemetry_connect.estimated_bytes_saved, 45_000);
}

#[test]
fn v1_70_unmetered_on_resi_only_exempts_whitelisted_hosts_and_preserves_media_guard() {
    let tmp = std::env::temp_dir().join(format!(
        "pg_v170_unmetered_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let storage = Arc::new(FileStorageAdapter::new(&tmp));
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
        .add_whitelist_domain("metaaivm.com")
        .expect("whitelist metaaivm.com");

    let q_unmetered = ProxySelectionQuery {
        pool: Some("residential".to_string()),
        tag: Some("unmetered".to_string()),
        ..Default::default()
    };
    // Whitelisted CVM host gets heavy pass-through on residential~US~acc~unmetered
    assert!(service.allows_heavy_payload_for_route(
        &q_unmetered,
        "hatch.metaaivm.com:443",
        true,
        false,
        false
    ));
    // Non-whitelisted host on residential~US~acc~unmetered MUST keep budget & media guard active!
    assert!(!service.allows_heavy_payload_for_route(
        &q_unmetered,
        "unlisted-video.example:443",
        true,
        false,
        false
    ));
    // Explicit allow_heavy tag overrides for non-whitelisted host when intentionally requested
    let q_allow_heavy = ProxySelectionQuery {
        pool: Some("residential".to_string()),
        tag: Some("allow_heavy".to_string()),
        ..Default::default()
    };
    assert!(service.allows_heavy_payload_for_route(
        &q_allow_heavy,
        "unlisted-video.example:443",
        true,
        false,
        false
    ));

    // Live :3128 HTTP Layer-2 Media Guard test with residential~US~s1~unmetered:
    // Non-whitelisted video/mp4 response MUST be aborted with 204 blocked-video-audio-mime!
    let stop = Arc::new(AtomicBool::new(false));
    let stop_cl = Arc::clone(&stop);
    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let up_port = up_listener.local_addr().unwrap().port();
    let _ = up_listener.set_nonblocking(true);
    let up_th = thread::spawn(move || {
        while !stop_cl.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = up_listener.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 8192\r\n\r\n\x00\x00\x00\x18ftypisom",
                );
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let mut resi_px = UpstreamProxy::parse(
        &format!("http://customer-resi_u1:pw@127.0.0.1:{up_port}"),
        Some("Resi-US"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .unwrap();
    resi_px.pool_name = Some("residential".to_string());
    assert_eq!(resi_px.effective_pool_label(Some("default")), "residential");
    service.add_proxy(resi_px).unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_th, listen_port) = server.start_background().unwrap();
    thread::sleep(Duration::from_millis(30));

    let mut client = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let auth = base64_encode(b"residential~US~s1~unmetered:x");
    let req = format!(
        "GET http://nonwhitelisted.example/clip.bin HTTP/1.1\r\nHost: nonwhitelisted.example\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    client.write_all(req.as_bytes()).unwrap();
    let mut buf = [0u8; 512];
    let n = client.read(&mut buf).unwrap_or(0);
    let resp = String::from_utf8_lossy(&buf[..n]);
    assert!(
        resp.contains("HTTP/1.1 204 No Content")
            && resp.contains("X-Proxy-Guard-Blocked: blocked-video-audio-mime"),
        "Non-whitelisted host on residential~US~s1~unmetered must still enforce Layer-2 MIME Guard, got: {resp}"
    );

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = up_th.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn v1_70_sqlite_config_sync_and_post_config_apply_declarative_routing_rules() {
    let tmp = std::env::temp_dir().join(format!(
        "pg_v170_sqlsync_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let cfg_json = json!({
        "cost_per_gb_usd": 4.25,
        "default_route": "direct",
        "resi_allowed_providers": ["Muse", "MetaAiVm", "SheerID"],
        "whitelist_domains": ["muse.ai", "metaaivm.com"],
        "custom_blocked_domains": ["bloat.tracker.example"],
        "upstream_proxies": [
            {
                "name": "static-us-1",
                "pool_name": "static_ip",
                "url": "http://u1:p1@us-static.example.com:8080",
                "country": "US",
                "tags": ["static_ip", "muse"]
            }
        ],
        "routing_rules": [
            { "domain": "*.meta.com", "action": "pool", "pool": "static_ip", "name": "Meta Static" },
            { "domain": "auth.meta.com", "action": "pool", "pool": "static_ip", "name": "Meta Auth Static" },
            { "domain": "cdn.custom-assets.example", "action": "direct", "name": "Custom Static CDN" },
            { "domain": "*.ad-waste.example", "action": "reject", "name": "Reject Ad Waste" }
        ]
    });
    std::fs::write(
        tmp.join("config.json"),
        serde_json::to_string_pretty(&cfg_json).unwrap(),
    )
    .unwrap();

    let db_path = tmp.join("gateway.db");
    let sql_store = Arc::new(GatewaySqliteStorage::open(&db_path, &tmp).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&sql_store) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&sql_store) as Arc<_>,
        Arc::clone(&sql_store) as Arc<_>,
        pool,
        4.25,
    );

    assert_eq!(service.get_default_route(), DefaultRoute::Direct);
    assert_eq!(
        service.get_resi_allowed_providers(),
        vec![
            "muse".to_string(),
            "metaaivm".to_string(),
            "sheerid".to_string()
        ]
    );
    assert_eq!(service.list_proxies().len(), 1);
    assert!(service.is_host_whitelisted("https://hatch.metaaivm.com/v1/noise"));

    let dec_meta =
        service.preview_url_decision("https://accountscenter.meta.com:443/", "CONNECT", None);
    assert_eq!(
        dec_meta.action,
        RuleAction::RoutePool("static_ip".to_string())
    );
    let dec_cdn =
        service.preview_url_decision("https://cdn.custom-assets.example:443/", "CONNECT", None);
    assert_eq!(dec_cdn.action, RuleAction::BypassDirect);
    let dec_ad = service.preview_url_decision("https://px.ad-waste.example:443/", "CONNECT", None);
    assert!(dec_ad.is_blocked());
    let dec_custom =
        service.preview_url_decision("https://bloat.tracker.example:443/", "CONNECT", None);
    assert!(dec_custom.is_blocked());

    // Also test POST /config declarative routing_rules + resi_direct_bypassed_requests metric key
    let post_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/config",
            "body": {
                "routing_rules": [
                    { "domain": "static2.custom.example", "action": "direct", "name": "Static2" }
                ]
            }
        }),
        &service,
    );
    assert_eq!(post_resp["status"], 200);
    let dec_s2 =
        service.preview_url_decision("https://static2.custom.example:443/", "CONNECT", None);
    assert_eq!(dec_s2.action, RuleAction::BypassDirect);

    let m_resp = handle_request(json!({ "method": "GET", "path": "/metrics" }), &service);
    let m_val: Value = serde_json::from_str(m_resp["body"].as_str().unwrap()).unwrap();
    assert!(m_val.get("resi_direct_bypassed_requests").is_some());

    let _ = std::fs::remove_dir_all(&tmp);
}
