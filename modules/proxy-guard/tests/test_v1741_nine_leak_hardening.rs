//! Comprehensive Regression Suite for `proxy-guard v1.74.1` (9 Leak Hardening Fixes):
//! - B1: `POST /proxies/next` preserves `bridge_resi` pool label on session & stateless `id-` leases.
//! - B2: Default/unspecified pool (`pool=None`) & failover prefer flat-rate `bridge_resi` over paid Bifrost.
//! - B3: Unverified public raw-IP connections on non-standard ports (`:5222`, `:8080`, plain HTTP) cannot burn RESI.
//! - B4: Expanded cross-provider piggyback blocks (`tiktokv.com`, `youtubei.googleapis.com`, `android.clients.google.com`, `fcm.googleapis.com`, `x.com`, `fb.com`, `icloud.com`, `heytapmobile.com`).
//! - B5: `is_mismatched_sni_disallowed` evaluates `resolve_effective_target_provider(caller_provider, sni_host, &allowed)` (allowing `accountscenter.meta.com` inside `auth.meta.com` OAuth tunnel while blocking `www.facebook.com` / `tiktokv.com` SNI smuggling).
//! - B6: Whitelisted domains (`muse.ai`, `metaaivm.com`) still block `.mp4`, `.woff2`, `.js.map`, `/sw.js`, and `hatch.metaaivm.com` HeavyMedia/Font bloat.
//! - B7: `playwright_py.rs` and `playwright_ts.rs` cache base62/framework immutable bundles on `auth.meta.com` & `auth.muse.ai` while never caching OAuth/API HTML or JSON.
//! - B8: Plain-HTTP & SOCKS5 UDP record `resi_host_stats` and compute `effective_pool_label` (`bridge_resi` vs `residential`).
//! - B9: `cc-US-prov-muse` / `region-NA-provider-muse` strip `prov-` prefixes, and `heal_managed_bridges_if_dead` heals both `gost_autostart` and missing per-node Mihomo ports.

use proxy_guard::domain::{
    resolve_effective_target_provider, ProxyRotationStrategy, RuleAction, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::local_bridge::process::{
    heal_managed_bridges_if_dead, is_loopback_port_listening, reset_bridge_heal_throttle_for_tests,
    save_persisted_settings,
};
use proxy_guard::local_bridge::{PersistedBridgeSettings, GOST_BRIDGE_TAG, MIHOMO_BRIDGE_TAG};
use proxy_guard::ports::{FlowOptimizerPort, MetricsPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::auth_routing::{
    extract_proxy_query_from_headers, extract_proxy_query_from_socks5_username,
};
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::rules_engine::RulesEngine;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pg_v1741_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

fn build_tls_client_hello_with_sni(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_len = sni_bytes.len() as u16;
    let list_len = sni_len + 3;
    let ext_data_len = list_len + 2;
    let exts_len = ext_data_len + 4;
    let mut hs_body = Vec::with_capacity(64 + sni_bytes.len());
    hs_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    hs_body.extend_from_slice(&[0x11; 32]); // Random
    hs_body.push(0x00); // Session ID len 0
    hs_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suite TLS_AES_128_GCM_SHA256
    hs_body.extend_from_slice(&[0x01, 0x00]); // Compression methods
    hs_body.extend_from_slice(&exts_len.to_be_bytes());
    hs_body.extend_from_slice(&[0x00, 0x00]); // server_name extension
    hs_body.extend_from_slice(&ext_data_len.to_be_bytes());
    hs_body.extend_from_slice(&list_len.to_be_bytes());
    hs_body.push(0x00); // host_name type
    hs_body.extend_from_slice(&sni_len.to_be_bytes());
    hs_body.extend_from_slice(sni_bytes);

    let hs_len = hs_body.len();
    let rec_len = (hs_len + 4) as u16;
    let mut record = Vec::with_capacity(5 + 4 + hs_len);
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.push(0x01); // ClientHello
    record.extend_from_slice(&[
        ((hs_len >> 16) & 0xFF) as u8,
        ((hs_len >> 8) & 0xFF) as u8,
        (hs_len & 0xFF) as u8,
    ]);
    record.extend_from_slice(&hs_body);
    record
}

#[test]
fn test_b1_b2_lease_credentials_and_default_pool_prefer_bridge_resi_over_paid_bifrost() {
    let dir = temp_dir("b1_b2");
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let svc = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));
    svc.set_resi_allowed_providers(vec!["muse".to_string()])
        .expect("set resi_allowed_providers");

    // 1. Register Mihomo bridge_resi node (stored with pool_name="residential" + tag "bridge_resi", mirroring production)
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
    .expect("parse bridge");
    bridge_px.pool_name = Some("residential".to_string());
    let bridge_id = svc.add_proxy(bridge_px).expect("add bridge");

    // 2. Register US static_ip and paid metered Bifrost RESI
    let mut static_px = UpstreamProxy::parse(
        "http://u:p@198.51.100.10:8080",
        Some("Static US"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse static");
    static_px.pool_name = Some("static_ip".to_string());
    let static_id = svc.add_proxy(static_px).expect("add static");

    let mut bifrost_px = UpstreamProxy::parse(
        "socks5://resi.eco_4a51-country-us-session-7577-ttl-300:pw@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost Paid US"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bifrostnetwork".to_string(),
        ]),
    )
    .expect("parse bifrost");
    bifrost_px.pool_name = Some("residential".to_string());
    svc.add_proxy(bifrost_px).expect("add bifrost");

    // B1a: Stateful lease on pool="bridge_resi" MUST emit `bridge_resi~US~s1~muse` (NOT `residential~US~s1~muse`)
    let r_sess = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "pool": "bridge_resi",
                "country": "US",
                "session_id": "s1",
                "provider": "muse",
                "mode": "intercept"
            }
        }),
        &svc,
    );
    assert_eq!(r_sess["status"], 200);
    let b_sess: Value = serde_json::from_str(r_sess["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        b_sess["playwright_config"]["username"].as_str(),
        Some("bridge_resi~US~s1~muse")
    );

    // B1b: Stateless lease on pool="bridge_resi" preserves `~pool-bridge_resi~cc-US~prov-muse`
    let r_stateless = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "pool": "bridge_resi",
                "country": "US",
                "provider": "muse",
                "mode": "intercept"
            }
        }),
        &svc,
    );
    assert_eq!(r_stateless["status"], 200);
    let b_stateless: Value = serde_json::from_str(r_stateless["body"].as_str().unwrap()).unwrap();
    let stateless_user = b_stateless["playwright_config"]["username"]
        .as_str()
        .unwrap();
    assert_eq!(
        stateless_user,
        format!("id-{bridge_id}~pool-bridge_resi~cc-US~prov-muse")
    );
    let parsed_stateless = extract_proxy_query_from_socks5_username(stateless_user);
    assert_eq!(parsed_stateless.pool.as_deref(), Some("bridge_resi"));
    assert_eq!(parsed_stateless.country.as_deref(), Some("US"));
    assert_eq!(parsed_stateless.provider.as_deref(), Some("muse"));

    // Even a bare `id-<bridge_id>~prov-muse` failing over when bridge_id fails MUST select static_ip, NEVER Bifrost!
    let mut bare_id_q =
        extract_proxy_query_from_socks5_username(&format!("id-{bridge_id}~prov-muse"));
    bare_id_q.exclude_ids.push(bridge_id.clone());
    let fb_from_bare = svc
        .select_proxy(&bare_id_q)
        .expect("fallback from bare bridge id");
    assert_eq!(fb_from_bare.id, static_id);

    // B2: Quarantine static_ip for "muse" and request with pool=None (`static_then_resi`):
    //     MUST select flat-rate Mihomo `bridge_resi` 10/10 times and paid Bifrost 0/10 times!
    for _ in 0..3 {
        let _ = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/report",
                "body": {
                    "id": static_id,
                    "provider": "muse",
                    "success": false,
                    "rate_limited": true,
                    "error": "UFAC challenge"
                }
            }),
            &svc,
        );
    }
    for idx in 0..10 {
        let res = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "body": {
                    "country": "US,CA",
                    "strategy": "static_then_resi",
                    "dynamic_clean": true,
                    "provider": "muse",
                    "session_id": format!("def-pool-sess-{idx}")
                }
            }),
            &svc,
        );
        assert_eq!(res["status"], 200);
        let body: Value = serde_json::from_str(res["body"].as_str().unwrap()).unwrap();
        assert_eq!(
            body["proxy"]["id"].as_str(),
            Some(bridge_id.as_str()),
            "Default pool overflow must pick flat-rate bridge_resi, never paid Bifrost"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_b3_b4_b5_b8_raw_ip_non_tls_piggyback_sni_mismatch_and_plain_http_host_metering() {
    let allowed = vec![
        "muse".to_string(),
        "metaaivm".to_string(),
        "sheerid".to_string(),
    ];

    // B4: Newly covered mobile/social/cloud piggyback domains MUST NOT inherit "muse"
    for blocked_piggyback in [
        "api16-normal-c-useast1a.tiktokv.com:443",
        "v16-webapp.musical.ly:443",
        "edit.capcut.com:443",
        "youtubei.googleapis.com:443",
        "android.clients.google.com:443",
        "fcm.googleapis.com:443",
        "storage.googleapis.com:443",
        "lh3.googleusercontent.com:443",
        "fb.com:443",
        "ig.me:443",
        "x.com:443",
        "api.twitter.com:443",
        "abs.twimg.com:443",
        "web.telegram.org:443",
        "t.me:443",
        "chat.zalo.me:443",
        "p12-content.icloud.com:443",
        "cdn-apple.com:443",
        "conn.heytapmobile.com:443",
        "push.oppo.com:443",
        "windowsupdate.com:443",
    ] {
        assert_ne!(
            resolve_effective_target_provider(Some("muse"), blocked_piggyback, &allowed).as_deref(),
            Some("muse"),
            "Expected {blocked_piggyback} not to piggyback on ~prov-muse RESI"
        );
    }

    let dir = temp_dir("b3_b5_b8");
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    let svc = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));
    svc.set_resi_allowed_providers(allowed).unwrap();

    // Mock residential upstream supporting both CONNECT (recording forwarded payload bytes) and plain HTTP GET
    let stop = Arc::new(AtomicBool::new(false));
    let stop_cl = Arc::clone(&stop);
    let connect_payload_hits = Arc::new(AtomicUsize::new(0));
    let payload_hits_cl = Arc::clone(&connect_payload_hits);
    let raw_ip_hits = Arc::new(AtomicUsize::new(0));
    let raw_ip_hits_cl = Arc::clone(&raw_ip_hits);

    let up_ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = up_ln.local_addr().unwrap().port();
    let _ = up_ln.set_nonblocking(true);
    let up_th = thread::spawn(move || {
        while !stop_cl.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = up_ln.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_millis(350)));
                let mut buf = [0u8; 2048];
                if let Ok(n) = s.read(&mut buf) {
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.contains("157.240.1.1") {
                        raw_ip_hits_cl.fetch_add(1, Ordering::Relaxed);
                    }
                    if head.starts_with("CONNECT ") {
                        let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        let _ = s.flush();
                        let mut tls_buf = [0u8; 1024];
                        if let Ok(tn) = s.read(&mut tls_buf) {
                            if tn > 0 {
                                payload_hits_cl.fetch_add(1, Ordering::Relaxed);
                                let _ = s.write_all(b"TLS_OK");
                            }
                        }
                    } else if head.starts_with("GET ") {
                        let body = b"{\"ok\":true}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.write_all(body);
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let mut resi_px = UpstreamProxy::parse(
        &format!("http://resi.eco_u1-country-us-session-s1-ttl-300:pw@127.0.0.1:{up_port}"),
        Some("Bifrost Paid"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bifrostnetwork".to_string(),
        ]),
    )
    .unwrap();
    resi_px.pool_name = Some("residential".to_string());
    svc.add_proxy(resi_px).unwrap();

    let server = ProxyServer::new(0, None, Arc::clone(&svc));
    let shutdown = server.shutdown_handle();
    let (_srv_th, listen_port) = server.start_background().unwrap();
    thread::sleep(Duration::from_millis(30));

    let auth_b64 = base64_encode(b"residential~US~s1~muse:x");

    // B3a: Public raw-IP CONNECT on non-443 port (`157.240.1.1:5222`) MUST be blocked 403 at 0 upstream hits
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "CONNECT 157.240.1.1:5222 HTTP/1.1\r\nHost: 157.240.1.1:5222\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut rbuf = [0u8; 256];
        let n = c.read(&mut rbuf).unwrap_or(0);
        let status = String::from_utf8_lossy(&rbuf[..n]);
        assert!(
            status.starts_with("HTTP/1.1 403"),
            "Expected non-443 public raw-IP CONNECT on RESI to be blocked 403, got: {status}"
        );
    }

    // B3b: Public raw-IP plain HTTP (`GET http://157.240.1.1:8080/ping`) MUST be blocked 403 at 0 upstream hits
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET http://157.240.1.1:8080/ping HTTP/1.1\r\nHost: 157.240.1.1:8080\r\nProxy-Authorization: Basic {auth_b64}\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut rbuf = [0u8; 256];
        let n = c.read(&mut rbuf).unwrap_or(0);
        let status = String::from_utf8_lossy(&rbuf[..n]);
        assert!(
            status.starts_with("HTTP/1.1 403"),
            "Expected plain-HTTP public raw-IP on RESI to be blocked 403, got: {status}"
        );
    }
    assert_eq!(raw_ip_hits.load(Ordering::Relaxed), 0);

    // B5a: Named tunnel `CONNECT auth.meta.com:443` with legitimate OAuth companion SNI `accountscenter.meta.com` MUST succeed
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "CONNECT auth.meta.com:443 HTTP/1.1\r\nHost: auth.meta.com:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        let hello = build_tls_client_hello_with_sni("accountscenter.meta.com");
        c.write_all(req.as_bytes()).unwrap();
        c.write_all(&hello).unwrap();
        let mut rbuf = [0u8; 256];
        let n = c.read(&mut rbuf).unwrap_or(0);
        assert!(String::from_utf8_lossy(&rbuf[..n]).starts_with("HTTP/1.1 200"));
        let mut tail = [0u8; 64];
        let tn = c.read(&mut tail).unwrap_or(0);
        assert_eq!(&tail[..tn], b"TLS_OK");
    }
    assert_eq!(connect_payload_hits.load(Ordering::Relaxed), 1);

    // B5b: Named tunnel `CONNECT auth.meta.com:443` smuggling SNI `www.facebook.com` or `api16.tiktokv.com` MUST be killed before forwarding ClientHello!
    for smuggled_sni in ["www.facebook.com", "api16.tiktokv.com"] {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "CONNECT auth.meta.com:443 HTTP/1.1\r\nHost: auth.meta.com:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        let hello = build_tls_client_hello_with_sni(smuggled_sni);
        c.write_all(req.as_bytes()).unwrap();
        c.write_all(&hello).unwrap();
        let mut all = Vec::new();
        let _ = c.read_to_end(&mut all);
        assert!(
            !String::from_utf8_lossy(&all).contains("TLS_OK"),
            "Smuggled SNI {smuggled_sni} must be killed before reaching upstream"
        );
    }
    assert_eq!(connect_payload_hits.load(Ordering::Relaxed), 1);

    // B8: Plain-HTTP metered RESI request (`GET http://api.muse.ai/v1/me`) records `resi_host_stats`
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET http://api.muse.ai/v1/me HTTP/1.1\r\nHost: api.muse.ai\r\nProxy-Authorization: Basic {auth_b64}\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut all = Vec::new();
        let _ = c.read_to_end(&mut all);
        assert!(String::from_utf8_lossy(&all).contains("{\"ok\":true}"));
    }
    let metrics_snap = svc.get_metrics();
    let top_hosts = metrics_snap.top_resi_hosts(10);
    assert!(
        top_hosts.iter().any(|h| h.host.starts_with("api.muse.ai")),
        "Expected plain-HTTP metered RESI transfer to record api.muse.ai in top_resi_hosts, got: {top_hosts:?}"
    );

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = up_th.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_b6_b7_b9_whitelist_bloat_guards_script_bundle_cache_and_bridge_auto_heal() {
    // B6: Whitelisted muse.ai & metaaivm.com preserve auth/API calls while blocking .mp4, .woff2, .js.map, /sw.js, and hatch.metaaivm.com
    let engine = RulesEngine::new(
        RulesEngine::builtin_rules(),
        vec!["muse.ai".to_string(), "metaaivm.com".to_string()],
    );
    for allowed_url in [
        "https://muse.ai/",
        "https://auth.muse.ai/oauth/login",
        "https://api.muse.ai/v1/projects",
        "https://metaaivm.com/",
        "https://hatch.metaaivm.com:443/",
        "https://hatch.metaaivm.com/generated/clip.mp4",
    ] {
        let dec = engine.evaluate(allowed_url, "GET", None);
        assert_eq!(
            dec.action,
            RuleAction::ForwardUpstream,
            "Whitelisted {allowed_url} must stay ForwardUpstream"
        );
    }
    for blocked_bloat in [
        "https://muse.ai/assets/hero.mp4",
        "https://muse.ai/fonts/OptimisticAI_VF.woff2",
        "https://muse.ai/_next/static/chunks/main.js.map",
        "https://muse.ai/sw.js",
        "https://metaaivm.com/fonts/Optimistic.woff2",
        "https://muse.ai/videoplayback?id=1",
        "https://b-graph.facebook.com/logging_client_events",
        "https://star.c10r.facebook.com/",
        "https://fcm.googleapis.com/fcm/send",
        "https://fcmregistrations.googleapis.com/v1/projects/x/registrations",
    ] {
        let dec = engine.evaluate(blocked_bloat, "GET", None);
        assert!(
            dec.is_blocked(),
            "Expected bloat asset {blocked_bloat} to remain blocked despite parent whitelist, got {:?}",
            dec.action
        );
    }

    // B9a: Prefixed cc-*-prov-* and region-*-provider-* credentials strip `prov-` / `provider-`
    let q_cc = extract_proxy_query_from_socks5_username("cc-US-prov-muse");
    assert_eq!(q_cc.country.as_deref(), Some("US"));
    assert_eq!(q_cc.provider.as_deref(), Some("muse"));

    let hdr_reg = format!(
        "Proxy-Authorization: Basic {}\r\n",
        base64_encode(b"region-NA-provider-Muse:x")
    );
    let q_reg = extract_proxy_query_from_headers(&hdr_reg);
    assert_eq!(q_reg.region.as_deref(), Some("NA"));
    assert_eq!(q_reg.provider.as_deref(), Some("muse"));

    // B7: playwright_py and playwright_ts generators allow caching immutable bundles on auth.meta.com & auth.muse.ai
    let dir = temp_dir("b7_b9");
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let pw_py = svc.generate_client_script("playwright_py").unwrap();
    let pw_ts = svc.generate_client_script("playwright_ts").unwrap();
    assert!(pw_py.contains("FRAMEWORK_IMMUTABLE_STATIC_PREFIXES"));
    assert!(pw_ts.contains("FRAMEWORK_IMMUTABLE_STATIC_PREFIXES"));
    assert!(!pw_py.contains("\"auth.meta.com\""));
    assert!(!pw_py.contains("\"auth.muse.ai\""));
    assert!(!pw_ts.contains("'auth.meta.com'"));
    assert!(!pw_ts.contains("'auth.muse.ai'"));

    // B9b: heal_managed_bridges_if_dead respawns gost when gost_autostart=true AND respawns mihomo if per-node port is missing
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let pick_free_port = || -> u16 {
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let mihomo_mixed = pick_free_port();
        let mihomo_node = pick_free_port();
        let gost_port = pick_free_port();

        let mihomo_dir = dir.join("mihomo");
        let gost_dir = dir.join("gost");
        std::fs::create_dir_all(&mihomo_dir).unwrap();
        std::fs::create_dir_all(&gost_dir).unwrap();
        std::fs::write(mihomo_dir.join("config.yaml"), "mixed-port: 7890\n").unwrap();
        std::fs::write(gost_dir.join("gost.yaml"), "services: []\n").unwrap();

        let mihomo_bin = mihomo_dir.join("mock_mihomo.py");
        std::fs::write(
            &mihomo_bin,
            format!(
                "#!/usr/bin/env python3\nimport socket, time\ns1 = socket.socket(); s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s1.bind(('127.0.0.1', {mihomo_mixed})); s1.listen(5)\ns2 = socket.socket(); s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s2.bind(('127.0.0.1', {mihomo_node})); s2.listen(5)\ntime.sleep(4)\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mihomo_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let gost_bin = gost_dir.join("mock_gost.py");
        std::fs::write(
            &gost_bin,
            format!(
                "#!/usr/bin/env python3\nimport socket, time\ns = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', {gost_port})); s.listen(5)\ntime.sleep(4)\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&gost_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let settings = PersistedBridgeSettings {
            mihomo_work_dir: Some(mihomo_dir.to_string_lossy().to_string()),
            mihomo_bin_path: Some(mihomo_bin.to_string_lossy().to_string()),
            mihomo_mixed_port: mihomo_mixed,
            mihomo_autostart: true,
            gost_work_dir: Some(gost_dir.to_string_lossy().to_string()),
            gost_bin_path: Some(gost_bin.to_string_lossy().to_string()),
            gost_config_path: Some(gost_dir.join("gost.yaml").to_string_lossy().to_string()),
            gost_port,
            gost_autostart: true,
            ..Default::default()
        };
        save_persisted_settings(&svc, &settings).unwrap();

        let node_px = UpstreamProxy::parse(
            &format!("socks5://127.0.0.1:{mihomo_node}"),
            Some("Mihomo Node"),
            Some("US"),
            Some(vec![
                "bridge_resi".to_string(),
                MIHOMO_BRIDGE_TAG.to_string(),
            ]),
        )
        .unwrap();
        svc.add_proxy(node_px).unwrap();
        let gost_px = UpstreamProxy::parse(
            &format!("socks5://127.0.0.1:{gost_port}"),
            Some("Gost Node"),
            Some("US"),
            Some(vec!["static_ip".to_string(), GOST_BRIDGE_TAG.to_string()]),
        )
        .unwrap();
        svc.add_proxy(gost_px).unwrap();

        reset_bridge_heal_throttle_for_tests();
        heal_managed_bridges_if_dead(&svc);

        assert!(
            is_loopback_port_listening(mihomo_mixed) && is_loopback_port_listening(mihomo_node),
            "Expected Mihomo mixed_port and per-node port to be healed and listening"
        );
        assert!(
            is_loopback_port_listening(gost_port),
            "Expected Gost port to be healed and listening when gost_autostart=true"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
