//! Integration & Regression Tests for `proxy-guard v1.73.4`:
//! 1. Cross-provider RESI piggyback protection (`~prov-muse` permits `auth.meta.com` /
//!    `accountscenter.meta.com` / `api.ipify.org` while blocking `www.facebook.com`,
//!    `www.instagram.com`, `messenger.com`, `play.googleapis.com`, and Xiaomi/Android background
//!    domains from draining paid RESI).
//! 2. Built-in Layer-1 catalog blocks for Meta realtime chat/MQTT sockets, Chromium `gvt2`/`gvt3`,
//!    Android FCM `mtalk` / Play sync, Xiaomi/MIUI telemetry, and `BypassDirect` for Android
//!    `connectivitycheck.android.com` + PKI CRL/AIA endpoints.
//! 3. `pool=bridge_resi` burst/outage overflow to `static_ip` (strictly `0 B` paid Bifrost RESI)
//!    and metered-only `resi_host_stats` / `TunnelBudgetPolicy` isolation.

use proxy_guard::domain::{
    resolve_effective_target_provider, ProxyRotationStrategy, ProxySelectionQuery, RuleAction,
    UpstreamProxy,
};
use proxy_guard::ports::{MetricsPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::rules_engine::RulesEngine;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pg_v1734_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

#[test]
fn test_v1734_muse_provider_blocks_facebook_instagram_and_mobile_os_piggyback_on_resi() {
    let allowed = vec![
        "muse".to_string(),
        "metaaivm".to_string(),
        "sheerid".to_string(),
    ];

    // Legitimate Muse + Meta Horizon/Accounts Center OAuth + IP check companions keep "muse"
    for allowed_companion in [
        "muse.ai:443",
        "api.muse.ai:443",
        "auth.muse.ai:443",
        "auth.meta.com:443",
        "accountscenter.meta.com:443",
        "api.ipify.org:443",
        "checkip.amazonaws.com:443",
        "challenges.cloudflare.com:443",
    ] {
        assert_eq!(
            resolve_effective_target_provider(Some("muse"), allowed_companion, &allowed).as_deref(),
            Some("muse"),
            "Expected legitimate companion {allowed_companion} to stay authorized under ~prov-muse"
        );
    }

    // Redundant Meta social feeds & Android/Xiaomi background apps MUST NOT masquerade as "muse"
    for disallowed_target in [
        "www.instagram.com:443",
        "i.instagram.com:443",
        "www.facebook.com:443",
        "m.facebook.com:443",
        "www.messenger.com:443",
        "www.threads.net:443",
        "web.whatsapp.com:443",
        "play.googleapis.com:443",
        "play.google.com:443",
        "mtalk.google.com:443",
        "tracking.miui.com:443",
        "data.mistat.xiaomi.com:443",
        "open.spotify.com:443",
        "discord.com:443",
    ] {
        let resolved = resolve_effective_target_provider(Some("muse"), disallowed_target, &allowed);
        assert_ne!(
            resolved.as_deref(),
            Some("muse"),
            "Redundant domain {disallowed_target} must NOT piggyback on ~prov-muse RESI"
        );
    }
}

#[test]
fn test_v1734_builtin_catalog_blocks_meta_sockets_android_xiaomi_noise_and_bypasses_crl() {
    let engine = RulesEngine::with_builtin_rules();

    for blocked in [
        "https://edge-chat.facebook.com:443/",
        "https://web-chat-e2ee.facebook.com:443/",
        "https://mqtt-mini.facebook.com:443/",
        "https://gateway.facebook.com:443/",
        "https://logging.facebook.com:443/",
        "https://beacons.gcp.gvt2.com:443/",
        "https://gvt3.com:443/",
        "https://mtalk.google.com:5228/",
        "https://play-fe.googleapis.com:443/",
        "https://firebaselogging-pa.googleapis.com:443/",
        "https://crashlyticsreports-pa.googleapis.com:443/",
        "https://app-analytics-services.com:443/",
        "https://tracking.miui.com:443/",
        "https://data.mistat.xiaomi.com:443/",
        "https://sdkconfig.ad.xiaomi.com:443/",
    ] {
        let dec = engine.evaluate(blocked, "CONNECT", None);
        assert!(
            dec.is_blocked(),
            "Expected {blocked} to be blocked at CONNECT (0 RESI bytes), got {:?}",
            dec.action
        );
    }

    for direct in [
        "https://connectivitycheck.android.com:443/",
        "https://crl3.digicert.com:443/",
        "https://crl4.digicert.com:443/",
        "https://cacerts.digicert.com:443/",
        "https://crl.sectigo.com:443/",
        "https://pki.goog:443/",
        "https://ocsp.entrust.net:443/",
        "https://ocsp.rootca1.amazontrust.com:443/",
    ] {
        let dec = engine.evaluate(direct, "CONNECT", None);
        assert_eq!(
            dec.action,
            RuleAction::BypassDirect,
            "Expected {direct} to BypassDirect at 0 RESI bytes, got {:?}",
            dec.action
        );
    }
}

#[test]
fn test_v1734_bridge_resi_overflows_to_static_ip_never_bifrost_and_isolates_metered_host_stats() {
    let dir = temp_dir("bridge_overflow");
    let storage = Arc::new(FileStorageAdapter::new(&dir));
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
        .set_resi_allowed_providers(vec!["muse".to_string()])
        .expect("resi_allowed_providers");

    // Spin up mock HTTP CONNECT upstreams for bridge_resi, static_ip, and paid Bifrost RESI
    let stop = Arc::new(AtomicBool::new(false));
    let bifrost_hits = Arc::new(AtomicUsize::new(0));

    let spawn_mock_connect =
        |tag: &'static str, counter: Option<Arc<AtomicUsize>>| -> (u16, thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
            let port = listener.local_addr().unwrap().port();
            let _ = listener.set_nonblocking(true);
            let stop_cl = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                while !stop_cl.load(Ordering::Relaxed) {
                    if let Ok((mut s, _)) = listener.accept() {
                        if let Some(ref c) = counter {
                            c.fetch_add(1, Ordering::Relaxed);
                        }
                        let mut buf = [0u8; 1024];
                        if let Ok(n) = s.read(&mut buf) {
                            let req = String::from_utf8_lossy(&buf[..n]);
                            if req.starts_with("CONNECT ") {
                                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                                let _ = s.flush();
                                let mut payload = [0u8; 64];
                                if let Ok(pn) = s.read(&mut payload) {
                                    if pn > 0 {
                                        let reply = format!(
                                            "{tag}:{}",
                                            String::from_utf8_lossy(&payload[..pn])
                                        );
                                        let _ = s.write_all(reply.as_bytes());
                                        let _ = s.flush();
                                    }
                                }
                            }
                        }
                    } else {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            });
            (port, handle)
        };

    let (bridge_port, bridge_th) = spawn_mock_connect("BRIDGE", None);
    let (static_port, static_th) = spawn_mock_connect("STATIC", None);
    let (bifrost_port, bifrost_th) = spawn_mock_connect("BIFROST", Some(Arc::clone(&bifrost_hits)));

    let bridge_px = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{bridge_port}"),
        Some("mihomo:美国高速家宽-01 [3x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
            "mihomo".to_string(),
        ]),
    )
    .unwrap()
    .with_pool_and_sticky(Some("residential".to_string()), None);
    let bridge_id = bridge_px.id.clone();

    let mut static_px = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{static_port}"),
        Some("windscribe-us-static"),
        Some("US"),
        Some(vec!["static_ip".to_string(), "clean".to_string()]),
    )
    .unwrap();
    static_px.pool_name = Some("static_ip".to_string());
    let static_id = static_px.id.clone();

    let mut bifrost_px = UpstreamProxy::parse(
        &format!("http://resi.eco_u1-country-us-session-s1-ttl-300:pw@127.0.0.1:{bifrost_port}"),
        Some("bifrost-paid"),
        Some("US"),
        Some(vec![
            "bifrostnetwork".to_string(),
            "residential".to_string(),
        ]),
    )
    .unwrap();
    bifrost_px.pool_name = Some("residential".to_string());

    service.add_proxy(bridge_px).unwrap();
    service.add_proxy(static_px).unwrap();
    service.add_proxy(bifrost_px).unwrap();

    // 1. Healthy bridge_resi selects bridge_px; when bridge_px is excluded/down, overflows to static_ip (NEVER bifrost)
    let mut q = ProxySelectionQuery {
        country: Some("US".to_string()),
        session_id: Some("museacc1".to_string()),
        pool: Some("bridge_resi".to_string()),
        provider: Some("muse".to_string()),
        ..Default::default()
    };
    assert_eq!(service.select_proxy(&q).unwrap().id, bridge_id);

    q.exclude_ids = vec![bridge_id.clone()];
    let overflow = service
        .select_proxy(&q)
        .expect("bridge_resi should overflow to US static_ip when Mihomo bridge is saturated");
    assert_eq!(overflow.id, static_id);
    assert!(!overflow.is_residential_product());

    let fb = service
        .select_fallback(&bridge_id, &q)
        .expect("fallback to static_ip");
    assert_eq!(fb.id, static_id);

    // 2. Live :3128 tunnel over bridge_resi records bridge_resi_upstream_bytes ONLY (0 metered resi_upstream_bytes, 0 top_resi_hosts)
    //    AND blocks www.instagram.com / www.facebook.com from piggybacking on ~prov-muse RESI!
    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_th, listen_port) = server.start_background().unwrap();
    thread::sleep(Duration::from_millis(30));

    let auth_bridge = base64_encode(b"bridge_resi~US~museacc1~prov-muse:x");
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT muse.ai:443 HTTP/1.1\r\nHost: muse.ai:443\r\nProxy-Authorization: Basic {auth_bridge}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut hdr = [0u8; 128];
        let n = c.read(&mut hdr).unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).starts_with("HTTP/1.1 200"));
        c.write_all(b"ping").unwrap();
        let mut echo = [0u8; 64];
        let en = c.read(&mut echo).unwrap();
        assert_eq!(&echo[..en], b"BRIDGE:ping");
    }
    thread::sleep(Duration::from_millis(40));

    let metrics = service.get_metrics();
    assert_eq!(
        metrics.residential_upstream_bytes(),
        0,
        "bridge_resi traffic must record 0 metered residential bytes"
    );
    assert!(
        metrics.bridge_resi_upstream_bytes() > 0,
        "bridge_resi traffic must record under bridge_resi_upstream_bytes"
    );
    assert!(
        metrics.top_resi_hosts(10).is_empty(),
        "bridge_resi traffic must not pollute metered top_resi_hosts"
    );
    assert_eq!(bifrost_hits.load(Ordering::Relaxed), 0);

    // 3a. Stateless id-<bifrost>~prov-muse rejects Bifrost on Instagram/Facebook (offloading to STATIC at 0 Bifrost hits!)
    let auth_id_muse =
        base64_encode(format!("id-{}:{bifrost_port}~prov-muse:x", "127.0.0.1").as_bytes());
    for blocked_social in ["www.instagram.com:443", "www.facebook.com:443"] {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT {blocked_social} HTTP/1.1\r\nHost: {blocked_social}\r\nProxy-Authorization: Basic {auth_id_muse}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut rbuf = [0u8; 256];
        let n = c.read(&mut rbuf).unwrap_or(0);
        let status = String::from_utf8_lossy(&rbuf[..n]);
        if status.starts_with("HTTP/1.1 200") {
            c.write_all(b"chk").unwrap();
            let mut echo = [0u8; 64];
            let en = c.read(&mut echo).unwrap_or(0);
            assert_eq!(
                &echo[..en],
                b"STATIC:chk",
                "Stateless id-<bifrost>~prov-muse must offload {blocked_social} to STATIC, never BIFROST"
            );
        }
    }

    // 3b. Explicit pool=residential (`residential~US~s1~prov-muse`) MUST fail closed 502 on Instagram/Facebook (0 RESI hits!)
    let auth_pool_resi_muse = base64_encode(b"residential~US~s1~prov-muse:x");
    for blocked_social in ["www.instagram.com:443", "www.facebook.com:443"] {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT {blocked_social} HTTP/1.1\r\nHost: {blocked_social}\r\nProxy-Authorization: Basic {auth_pool_resi_muse}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut rbuf = [0u8; 256];
        let n = c.read(&mut rbuf).unwrap_or(0);
        let status = String::from_utf8_lossy(&rbuf[..n]);
        assert!(
            status.starts_with("HTTP/1.1 502"),
            "Expected {blocked_social} to fail 502 on residential pool under ~prov-muse, got: {status}"
        );
    }
    assert_eq!(
        bifrost_hits.load(Ordering::Relaxed),
        0,
        "Zero paid Bifrost connections allowed for redundant Instagram/Facebook bloat"
    );

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = bridge_th.join();
    let _ = static_th.join();
    let _ = bifrost_th.join();
    let _ = std::fs::remove_dir_all(&dir);
}
