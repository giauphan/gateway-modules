//! Round-3 Deep Audit Regression & E2E Tests (`R3-1`..`R3-6` + `curl_cffi` Handoff Generator).

use proxy_guard::domain::{
    is_ech_outer_sni_for_named_tunnel, ProxyRotationStrategy, RuleAction, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::http_cache::{
    is_cached_response_encoding_compatible, HttpCacheConfig, HttpResponseCache,
};
use proxy_guard::ports::{FlowOptimizerPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::{base64_decode, base64_encode};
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
            std::env::temp_dir().join(format!("pg_r3_{label}_{}_{nanos}", std::process::id()));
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

/// Builds a valid minimal TLS 1.3 `ClientHello` record containing the specified `server_name` SNI.
fn build_minimal_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let host_len = sni_bytes.len() as u16;
    let list_len = host_len + 3;
    let ext_len = list_len + 2;
    let ext_total_len = ext_len + 4;

    // ClientVersion(2) + Random(32) + SessionIDLen(1) + CipherSuitesLen(2) + Cipher(2)
    // + CompMethodsLen(1) + Comp(1) + ExtTotalLen(2) + Ext
    let hs_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + (ext_total_len as usize);
    let rec_len = 4 + hs_body_len;

    let mut pkt = Vec::with_capacity(5 + rec_len);
    pkt.extend_from_slice(&[0x16, 0x03, 0x01]);
    pkt.extend_from_slice(&(rec_len as u16).to_be_bytes());
    pkt.push(0x01); // ClientHello
    pkt.extend_from_slice(&[
        ((hs_body_len >> 16) & 0xff) as u8,
        ((hs_body_len >> 8) & 0xff) as u8,
        (hs_body_len & 0xff) as u8,
    ]);
    pkt.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    pkt.extend_from_slice(&[0x42u8; 32]); // 32-byte random
    pkt.push(0x00); // session_id_len = 0
    pkt.extend_from_slice(&2u16.to_be_bytes());
    pkt.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    pkt.push(0x01);
    pkt.push(0x00); // null compression
    pkt.extend_from_slice(&ext_total_len.to_be_bytes());
    pkt.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name extension
    pkt.extend_from_slice(&ext_len.to_be_bytes());
    pkt.extend_from_slice(&list_len.to_be_bytes());
    pkt.push(0x00); // host_name
    pkt.extend_from_slice(&host_len.to_be_bytes());
    pkt.extend_from_slice(sni_bytes);
    pkt
}

#[test]
fn r3_1_http_cache_isolates_zstd_br_from_gzip_only_clients_and_rejects_unsafe_vary() {
    let url = "http://orgsearch.sheerid.net/rest/v2/organization?name=MIT";
    let req_no_ae =
        b"GET /rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\n\r\n";
    let req_gzip = b"GET /rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\nAccept-Encoding: gzip, deflate\r\n\r\n";
    let req_zstd_br = b"GET /rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\nAccept-Encoding: zstd, br, gzip, deflate\r\n\r\n";
    let req_br_only = b"GET /rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\nAccept-Encoding: br, gzip\r\n\r\n";
    let req_identity = b"GET /rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\nAccept-Encoding: gzip;q=0, identity\r\n\r\n";

    let k_no_ae = HttpResponseCache::cache_key_for_request("GET", url, req_no_ae);
    let k_gzip = HttpResponseCache::cache_key_for_request("GET", url, req_gzip);
    let k_zstd_br = HttpResponseCache::cache_key_for_request("GET", url, req_zstd_br);
    let k_br_only = HttpResponseCache::cache_key_for_request("GET", url, req_br_only);
    let k_identity = HttpResponseCache::cache_key_for_request("GET", url, req_identity);

    // Baseline gzip-only and no-AE share the legacy default key
    assert_eq!(k_no_ae, format!("GET:{url}"));
    assert_eq!(k_gzip, k_no_ae);
    // Modern zstd/br/identity capabilities MUST have distinct scoped keys so zstd never poisons gzip!
    assert_ne!(k_zstd_br, k_gzip);
    assert_ne!(k_br_only, k_gzip);
    assert_ne!(k_zstd_br, k_br_only);
    assert_ne!(k_identity, k_gzip);

    // Defense-in-depth Content-Encoding compatibility check
    let zstd_resp = b"HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: 4\r\n\r\nZSTD";
    assert!(is_cached_response_encoding_compatible(
        zstd_resp,
        req_zstd_br
    ));
    assert!(!is_cached_response_encoding_compatible(zstd_resp, req_gzip));
    assert!(!is_cached_response_encoding_compatible(
        zstd_resp,
        req_br_only
    ));

    // Multi-line Content-Encoding and x-gzip alias checks
    let multi_ce_resp = b"HTTP/1.1 200 OK\r\nContent-Encoding: x-gzip\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\nok";
    assert!(is_cached_response_encoding_compatible(
        multi_ce_resp,
        req_br_only
    ));
    assert!(!is_cached_response_encoding_compatible(
        multi_ce_resp,
        req_gzip
    ));

    // Explicit identity rejection (`identity;q=0` or `*;q=0`)
    let plain_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let req_no_identity =
        b"GET /x HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip, identity;q=0\r\n\r\n";
    let req_star_zero =
        b"GET /x HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip, *;q=0\r\n\r\n";
    let req_star_zero_id_ok = b"GET /x HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip, *;q=0, identity;q=0.5\r\n\r\n";
    assert!(!is_cached_response_encoding_compatible(
        plain_resp,
        req_no_identity
    ));
    assert!(!is_cached_response_encoding_compatible(
        plain_resp,
        req_star_zero
    ));
    assert!(is_cached_response_encoding_compatible(
        plain_resp,
        req_star_zero_id_ok
    ));

    // Vary safety: Vary: Accept-Encoding is allowed, Vary: Origin / User-Agent is rejected
    let cache = HttpResponseCache::new(HttpCacheConfig {
        enabled: true,
        ..Default::default()
    });
    assert!(cache.store(
        &k_zstd_br,
        url,
        b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=120\r\nVary: Accept-Encoding\r\nContent-Encoding: zstd\r\nContent-Length: 4\r\n\r\nZSTD"
    ));
    assert!(!cache.store(
        "GET:http://example.com/origin-vary",
        "http://example.com/origin-vary",
        b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=120\r\nVary: Origin\r\nContent-Length: 2\r\n\r\nok"
    ));

    // Live :3128 E2E verification: Camoufox (zstd) + Python urllib (gzip) on same cacheable endpoint
    let dir = TempDirGuard::new("r3_1_live_zstd_gzip");
    let service = build_service(&dir);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind encoding-aware upstream");
    let up_port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let up_hits = Arc::new(AtomicUsize::new(0));
    let up_stop = Arc::new(AtomicBool::new(false));
    let hits_c = Arc::clone(&up_hits);
    let stop_c = Arc::clone(&up_stop);

    let up_handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    let req_s = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    if req_s.contains("zstd") {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=300\r\nVary: Accept-Encoding\r\nContent-Encoding: zstd\r\nContent-Length: 9\r\nConnection: close\r\n\r\nZSTD_BODY");
                    } else {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=300\r\nVary: Accept-Encoding\r\nContent-Encoding: gzip\r\nContent-Length: 9\r\nConnection: close\r\n\r\nGZIP_BODY");
                    }
                    let _ = sock.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let proxy = UpstreamProxy::parse(
        &format!("http://127.0.0.1:{up_port}"),
        Some("MockEnc"),
        Some("US"),
        None,
    )
    .expect("parse proxy");
    service.add_proxy(proxy).expect("add proxy");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_handle, bound_port) = server.start_background().expect("start server");

    // 1. Camoufox client advertises zstd -> caches ZSTD_BODY
    let r_cam1 = send_http_via_proxy(
        bound_port,
        "GET http://orgsearch.sheerid.net/rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\nAccept-Encoding: zstd, br, gzip, deflate\r\n\r\n",
    );
    assert!(
        r_cam1.ends_with("ZSTD_BODY"),
        "expected ZSTD_BODY, got: {r_cam1}"
    );
    assert_eq!(up_hits.load(Ordering::SeqCst), 1);

    // 2. Python urllib client advertises ONLY gzip -> MUST NOT receive ZSTD_BODY!
    let r_py1 = send_http_via_proxy(
        bound_port,
        "GET http://orgsearch.sheerid.net/rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\nAccept-Encoding: gzip, deflate\r\n\r\n",
    );
    assert!(
        r_py1.ends_with("GZIP_BODY"),
        "gzip client received poisoned body: {r_py1}"
    );
    assert_eq!(up_hits.load(Ordering::SeqCst), 2);

    // 3. Subsequent Camoufox & Python clients both hit their respective cached entries at 0 upstream hits
    let r_cam2 = send_http_via_proxy(
        bound_port,
        "GET http://orgsearch.sheerid.net/rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\nAccept-Encoding: zstd, br, gzip, deflate\r\n\r\n",
    );
    let r_py2 = send_http_via_proxy(
        bound_port,
        "GET http://orgsearch.sheerid.net/rest/v2/organization?name=MIT HTTP/1.1\r\nHost: orgsearch.sheerid.net\r\nAccept-Encoding: gzip, deflate\r\n\r\n",
    );
    assert!(r_cam2.ends_with("ZSTD_BODY"));
    assert!(r_py2.ends_with("GZIP_BODY"));
    assert_eq!(up_hits.load(Ordering::SeqCst), 2);

    shutdown.store(true, Ordering::Relaxed);
    up_stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
    let _ = up_handle.join();
}

#[test]
fn r3_3_ech_outer_sni_allowed_on_named_resi_tunnel_while_disallowed_sni_still_blocked() {
    assert!(is_ech_outer_sni_for_named_tunnel(
        "cloudflare-ech.com",
        "muse.ai"
    ));
    assert!(is_ech_outer_sni_for_named_tunnel(
        "public.cloudflare-ech.com",
        "my.sheerid.com:443"
    ));
    assert!(!is_ech_outer_sni_for_named_tunnel(
        "cloudflare-ech.com",
        "104.16.1.1"
    ));
    assert!(!is_ech_outer_sni_for_named_tunnel(
        "cloudflare-ech.com",
        "cloudflare-ech.com"
    ));
    assert!(!is_ech_outer_sni_for_named_tunnel(
        "googlevideo.com",
        "muse.ai"
    ));

    let dir = TempDirGuard::new("r3_3_ech_sni");
    let service = build_service(&dir);
    service
        .set_resi_allowed_providers(vec!["muse".to_string()])
        .expect("set resi_allowed_providers");

    // Spawn mock HTTP CONNECT residential proxy that echoes back 5 bytes once ClientHello arrives
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock connect proxy");
    let up_port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let forwarded_hellos = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let fh_c = Arc::clone(&forwarded_hellos);
    let stop_c = Arc::clone(&stop);

    let up_h = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0u8; 1024];
                    let n = sock.read(&mut req_buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    let _ = sock.flush();
                    let mut hello_buf = [0u8; 1024];
                    if let Ok(hn) = sock.read(&mut hello_buf) {
                        if hn > 0 {
                            fh_c.fetch_add(1, Ordering::SeqCst);
                            let _ = sock.write_all(b"SHLO!");
                            let _ = sock.flush();
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut resi_proxy = UpstreamProxy::parse(
        &format!("http://u:pw@127.0.0.1:{up_port}"),
        Some("ResiConnect"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi proxy");
    resi_proxy.pool_name = Some("residential".to_string());
    service.add_proxy(resi_proxy).expect("add resi proxy");

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_h, bound_port) = server.start_background().expect("start proxy server");

    let auth = base64_encode(b"residential~US~s1~muse:x");

    // Case A: CONNECT muse.ai:443 with outer SNI = cloudflare-ech.com MUST forward & receive SHLO!
    let mut c1 = TcpStream::connect(("127.0.0.1", bound_port)).expect("connect c1");
    c1.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    write!(
        c1,
        "CONNECT muse.ai:443 HTTP/1.1\r\nHost: muse.ai:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    )
    .expect("write connect");
    let mut est = [0u8; 128];
    let n_est = c1.read(&mut est).expect("read 200");
    assert!(String::from_utf8_lossy(&est[..n_est]).contains("200"));
    let ech_hello = build_minimal_tls_client_hello("cloudflare-ech.com");
    c1.write_all(&ech_hello).expect("write ech hello");
    c1.flush().expect("flush");
    let mut reply = [0u8; 16];
    let n_rep = c1.read(&mut reply).unwrap_or(0);
    assert_eq!(
        &reply[..n_rep],
        b"SHLO!",
        "ECH outer SNI on allowed named tunnel must not be killed"
    );
    assert_eq!(forwarded_hellos.load(Ordering::SeqCst), 1);
    drop(c1);

    // Case B: CONNECT muse.ai:443 smuggling SNI = googlevideo.com MUST still be blocked at 0 upstream bytes!
    let mut c2 = TcpStream::connect(("127.0.0.1", bound_port)).expect("connect c2");
    c2.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    write!(
        c2,
        "CONNECT muse.ai:443 HTTP/1.1\r\nHost: muse.ai:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    )
    .expect("write connect 2");
    let n_est2 = c2.read(&mut est).expect("read 200");
    assert!(String::from_utf8_lossy(&est[..n_est2]).contains("200"));
    let bad_hello = build_minimal_tls_client_hello("googlevideo.com");
    c2.write_all(&bad_hello).expect("write bad hello");
    c2.flush().expect("flush");
    let n_rep2 = c2.read(&mut reply).unwrap_or(0);
    assert_eq!(
        n_rep2, 0,
        "Disallowed video SNI smuggled inside muse.ai tunnel must be terminated"
    );
    assert_eq!(forwarded_hellos.load(Ordering::SeqCst), 1);
    drop(c2);

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = srv_h.join();
    let _ = up_h.join();
}

#[test]
fn r3_5_proxy_test_materializes_sticky_session_and_populates_scoped_exit_ip_cache() {
    let dir = TempDirGuard::new("r3_5_sticky_probe");
    let service = build_service(&dir);

    // Mock upstream HTTP proxy: inspects Proxy-Authorization username!
    // If sticky token replaced `init`, returns 198.51.100.42; otherwise returns rotating 192.0.2.99.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind sticky mock proxy");
    let up_port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    let up_h = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut decoded_user = String::new();
                    for line in req.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                                if let Some(b64) = v.trim().strip_prefix("Basic ") {
                                    if let Some(raw) = base64_decode(b64.trim()) {
                                        decoded_user = String::from_utf8_lossy(&raw).to_string();
                                    }
                                }
                            }
                        }
                    }
                    let ip_body = if decoded_user.contains("user-session-")
                        && !decoded_user.contains("user-session-init:")
                    {
                        r#"{"ip":"198.51.100.42"}"#
                    } else {
                        r#"{"ip":"192.0.2.99"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        ip_body.len(),
                        ip_body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                    let _ = sock.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut proxy = UpstreamProxy::parse(
        &format!("http://user-session-init:pw@127.0.0.1:{up_port}"),
        Some("StickyResi"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse sticky proxy");
    proxy.pool_name = Some("residential".to_string());
    let added_id = service.add_proxy(proxy).expect("add sticky proxy");

    // 1. POST /proxies/test with `session_id` MUST materialize sticky username and return 198.51.100.42
    let test_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test",
            "body": {
                "id": added_id,
                "session_id": "worker-sticky-99",
                "target_url": "http://api.ipify.org?format=json",
                "timeout_secs": 5
            }
        }),
        &service,
    );
    assert_eq!(test_resp["status"], 200);
    let test_body = parse_body(&test_resp);
    assert_eq!(
        test_body["result"]["exit_ip"],
        "198.51.100.42",
        "POST /proxies/test must probe materialized sticky session instead of base rotating user: {test_body}"
    );

    // 2. Subsequent `/proxies/lease` for `worker-sticky-99` gets `198.51.100.42` immediately!
    let lease_hit = handle_request(
        json!({
            "method": "POST",
            "path": "/api/v1/proxies/lease",
            "body": { "pool": "residential", "session_id": "worker-sticky-99" }
        }),
        &service,
    );
    let lease_hit_body = parse_body(&lease_hit);
    assert_eq!(lease_hit_body["exit_ip"], "198.51.100.42");
    assert_eq!(lease_hit_body["geoip_hint"], "198.51.100.42");

    // 3. Another worker session does NOT cross-read `worker-sticky-99`'s cached Exit IP
    let lease_miss = handle_request(
        json!({
            "method": "POST",
            "path": "/api/v1/proxies/lease",
            "body": { "pool": "residential", "session_id": "worker-sticky-other" }
        }),
        &service,
    );
    let lease_miss_body = parse_body(&lease_miss);
    assert!(lease_miss_body["exit_ip"].is_null());

    stop.store(true, Ordering::Relaxed);
    let _ = up_h.join();
}

#[test]
fn r3_6_chat_widgets_blocked_and_scripts_include_r3_guards_and_curl_cffi_handoff() {
    let engine = RulesEngine::with_builtin_rules();

    for widget_url in [
        "https://widget.intercom.io/widget/abc123",
        "https://js.intercomcdn.com/shim.latest.js",
        "https://client.crisp.chat/l.js",
        "https://static.zdassets.com/ekr/snippet.js",
        "https://js.driftt.com/include/123/456.js",
        "https://cdn.livechatinc.com/tracking.js",
        "https://embed.tawk.to/12345/default",
        "https://cdn.onesignal.com/sdks/web/v16/OneSignalSDK.page.js",
    ] {
        let dec = engine.evaluate(widget_url, "GET", None);
        assert_eq!(
            dec.action,
            RuleAction::Block204,
            "Expected chat/push widget blocked with Block204: {widget_url}"
        );
    }

    // Critical safety: challenges.cloudflare.com, online-metrix.net, app.launchdarkly.com,
    // and Crisp dashboard/sign-in (app.crisp.chat / crisp.chat) stay unblocked!
    for safe_url in [
        "https://challenges.cloudflare.com/turnstile/v0/api.js",
        "https://h.online-metrix.net/fp/tags.js",
        "https://app.launchdarkly.com/sdk/evalx/env/contexts/user",
        "https://app.crisp.chat/login",
        "https://crisp.chat/",
    ] {
        let dec = engine.evaluate(safe_url, "GET", None);
        assert_eq!(
            dec.action,
            RuleAction::ForwardUpstream,
            "safe URL blocked: {safe_url}"
        );
    }

    let dir = TempDirGuard::new("r3_6_scripts");
    let svc = build_service(&dir);

    for target in ["playwright_py", "playwright_ts"] {
        let script = svc.generate_client_script(target).expect(target);
        assert!(
            !script.contains("route.fetch("),
            "{target} must NEVER call route.fetch() (leaks non-browser JA3/JA4 TLS fingerprint)"
        );
        assert!(
            !script.contains("app.launchdarkly.com"),
            "{target} must NOT stub app.launchdarkly.com with empty JSON"
        );
        for needle in [
            "network.http.http2.coalesce-hostnames",
            "network.dns.echconfig.enabled",
            "network.dns.http3_echconfig.enabled",
            "network.trr.mode",
            "SpeculationRulesPrefetchProxy",
        ] {
            assert!(
                script.contains(needle),
                "{target} missing R3 guard: {needle}"
            );
        }
        if target == "playwright_py" {
            assert!(script.contains("all_headers()"));
            assert!(script.contains("fulfilled_ids"));
        } else {
            assert!(script.contains("allHeaders()"));
            assert!(script.contains("locallyFulfilled"));
        }
    }

    let camoufox = svc
        .generate_client_script("camoufox_py")
        .expect("camoufox_py");
    for needle in [
        "network.http.http2.coalesce-hostnames",
        "network.dns.echconfig.enabled",
        "network.trr.mode",
        "SCOPED_RSC_PREFETCH_ROUTE_RE",
        "is_speculative_rsc_prefetch",
        "rsc_prefetch_blocked_count",
        "lottie",
        "riv",
    ] {
        assert!(
            camoufox.contains(needle),
            "camoufox_py missing R3 symbol: {needle}"
        );
    }

    let hybrid = svc
        .generate_client_script("camoufox_hybrid_py")
        .expect("camoufox_hybrid_py");
    for needle in [
        "CurlCffiHandoffBundle",
        "CurlCffiHandoffRunner",
        "AsyncCurlCffiHandoffRunner",
        "CloudflareRechallengeError",
        "export_curl_cffi_handoff",
        "build_authenticated_proxy_guard_url",
        "FIREFOX_CURL_CFFI_IMPERSONATE_CANDIDATES",
        "enable_in_page_etag_cache",
        "_is_same_origin",
        "_is_impersonate_error",
        "_if_none_match_matches_etag",
        "http.cookiejar",
    ] {
        assert!(
            hybrid.contains(needle),
            "camoufox_hybrid_py missing R3/curl_cffi symbol: {needle}"
        );
    }
}

#[test]
fn r3_5_review_fixes_credential_aware_proxy_test_and_407_alias_invalidation() {
    let dir = TempDirGuard::new("r3_5_cred_407");
    let service = build_service(&dir);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind cred/407 mock proxy");
    let up_port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let force_407 = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let force_407_c = Arc::clone(&force_407);

    let up_h = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut decoded_user = String::new();
                    for line in req.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                                if let Some(b64) = v.trim().strip_prefix("Basic ") {
                                    if let Some(raw) = base64_decode(b64.trim()) {
                                        decoded_user = String::from_utf8_lossy(&raw).to_string();
                                    }
                                }
                            }
                        }
                    }
                    if force_407_c.load(Ordering::SeqCst) {
                        let _ = sock.write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        let _ = sock.flush();
                        continue;
                    }
                    let ip_body = if decoded_user.starts_with("userB") {
                        r#"{"ip":"203.0.113.22"}"#
                    } else {
                        r#"{"ip":"203.0.113.11"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        ip_body.len(),
                        ip_body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                    let _ = sock.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Two distinct accounts sharing the exact same host:port
    let mut proxy_a = UpstreamProxy::parse(
        &format!("http://userA-session-init:pw@127.0.0.1:{up_port}"),
        Some("AccountA"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse proxy A");
    proxy_a.pool_name = Some("residential".to_string());
    let _id_a = service.add_proxy(proxy_a).expect("add proxy A");

    let mut proxy_b = UpstreamProxy::parse(
        &format!("http://userB-session-init:pw@127.0.0.1:{up_port}"),
        Some("AccountB"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse proxy B");
    proxy_b.pool_name = Some("residential".to_string());
    let id_b = service.add_proxy(proxy_b).expect("add proxy B");

    // 1. Probing a materialized alias of AccountB MUST match AccountB (not AccountA on same host:port!)
    let alias_b = format!("127.0.0.1:{up_port}:userB-session-oldtok");
    let resp_b = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test",
            "body": {
                "id": alias_b,
                "session_id": "sess-407-check",
                "target_url": "http://api.ipify.org?format=json",
                "timeout_secs": 5
            }
        }),
        &service,
    );
    assert_eq!(resp_b["status"], 200);
    let body_b = parse_body(&resp_b);
    assert_eq!(
        body_b["result"]["exit_ip"], "203.0.113.22",
        "credential-aware alias resolution must hit userB, not userA: {body_b}"
    );
    assert_eq!(
        service
            .get_cached_proxy_exit_ip(&id_b, Some("sess-407-check"))
            .as_deref(),
        Some("203.0.113.22")
    );

    // 2. Now force HTTP 407 on upstream -> ExitIpCache must be invalidated for BOTH base & materialized ids
    force_407.store(true, Ordering::SeqCst);
    let resp_407 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test",
            "body": {
                "id": alias_b,
                "session_id": "sess-407-check",
                "target_url": "http://api.ipify.org?format=json",
                "timeout_secs": 5
            }
        }),
        &service,
    );
    assert_eq!(resp_407["status"], 200);
    let body_407 = parse_body(&resp_407);
    assert_eq!(body_407["result"]["auth_error"], true);
    assert!(
        service
            .get_cached_proxy_exit_ip(&id_b, Some("sess-407-check"))
            .is_none(),
        "407 must invalidate cached exit IP for base proxy id"
    );
    assert!(
        service
            .get_cached_proxy_exit_ip(&alias_b, Some("sess-407-check"))
            .is_none(),
        "407 must invalidate cached exit IP for requested alias id"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = up_h.join();
}
