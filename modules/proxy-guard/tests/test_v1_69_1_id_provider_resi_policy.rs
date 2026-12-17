//! Integration tests for `proxy-guard v1.69.1`:
//! Preserving caller `provider` (`id-<proxy_id>~prov-<provider>`) on stateless `/proxies/next`
//! leases (without `session_id`) so `:3128` HTTP CONNECT and SOCKS5 tunnels permit cross-domain
//! OAuth / GeoIP health-check requests (`auth.meta.com`, `accountscenter.meta.com`, `api.ipify.org`)
//! when `resi_allowed_providers` restricts RESI to `["muse", "metaaivm", "sheerid"]`, while still
//! blocking high-bandwidth streaming leaks (`youtube.com`, `tiktok.com`) and unauthorized callers.

use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::auth_routing::{
    extract_proxy_query_from_headers, extract_proxy_query_from_socks5_username,
};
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

#[test]
fn stateless_resi_lease_preserves_provider_on_id_credentials_for_meta_oauth_and_ipify() {
    let tmp = std::env::temp_dir().join(format!(
        "pg_v1691_id_prov_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let storage = Arc::new(FileStorageAdapter::new(&tmp));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    let service = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));
    service
        .set_resi_allowed_providers(vec![
            "muse".to_string(),
            "metaaivm".to_string(),
            "sheerid".to_string(),
        ])
        .expect("set resi_allowed_providers");

    // Start mock HTTP CONNECT upstream representing the residential gateway
    let stop = Arc::new(AtomicBool::new(false));
    let stop_cl = Arc::clone(&stop);
    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let up_port = up_listener.local_addr().unwrap().port();
    let _ = up_listener.set_nonblocking(true);
    let up_th = thread::spawn(move || {
        while !stop_cl.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = up_listener.accept() {
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf) {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("CONNECT ") {
                        let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        let _ = s.flush();
                    }
                }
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
    let expected_id = resi_px.id.clone();
    service.add_proxy(resi_px).unwrap();

    // 1. Call POST /proxies/next with provider="muse" and NO session_id
    let resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "provider": "muse",
                "pool": "residential",
                "country": "US",
                "mode": "intercept"
            }
        }),
        &service,
    );
    assert_eq!(resp["status"], 200);
    let body: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    let pw_user = body["playwright_config"]["username"].as_str().unwrap();
    assert_eq!(pw_user, format!("id-{expected_id}~prov-muse"));

    // 2. Verify both HTTP Basic and SOCKS5 username parsers recover preferred_id + provider="muse"
    let hdr = format!(
        "Proxy-Authorization: Basic {}\r\n",
        base64_encode(format!("{pw_user}:x").as_bytes())
    );
    let parsed_http = extract_proxy_query_from_headers(&hdr);
    assert_eq!(
        parsed_http.preferred_id.as_deref(),
        Some(expected_id.as_str())
    );
    assert_eq!(parsed_http.provider.as_deref(), Some("muse"));

    let parsed_socks = extract_proxy_query_from_socks5_username(pw_user);
    assert_eq!(
        parsed_socks.preferred_id.as_deref(),
        Some(expected_id.as_str())
    );
    assert_eq!(parsed_socks.provider.as_deref(), Some("muse"));

    // 3. Spin up :3128 ProxyServer and verify auth.meta.com + api.ipify.org succeed (200)
    //    while youtube.com streaming leak on the same id-...~prov-muse credential is blocked (502)!
    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_th, listen_port) = server.start_background().unwrap();
    thread::sleep(Duration::from_millis(30));

    let auth_b64 = base64_encode(format!("{pw_user}:x").as_bytes());
    for allowed_target in [
        "auth.meta.com:443",
        "accountscenter.meta.com:443",
        "api.ipify.org:443",
    ] {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT {allowed_target} HTTP/1.1\r\nHost: {allowed_target}\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut rbuf = [0u8; 256];
        let n = c.read(&mut rbuf).unwrap_or(0);
        let status = String::from_utf8_lossy(&rbuf[..n]);
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "Expected 200 for {allowed_target} with {pw_user}, got: {status}"
        );
    }

    // High-bandwidth streaming leak (youtube.com) must still be blocked even with ~prov-muse
    let mut c_yt = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
    c_yt.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let yt_req = format!(
        "CONNECT www.youtube.com:443 HTTP/1.1\r\nHost: www.youtube.com:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
    );
    c_yt.write_all(yt_req.as_bytes()).unwrap();
    let mut yt_buf = [0u8; 256];
    let n_yt = c_yt.read(&mut yt_buf).unwrap_or(0);
    let yt_status = String::from_utf8_lossy(&yt_buf[..n_yt]);
    assert!(
        !yt_status.starts_with("HTTP/1.1 200"),
        "Streaming leak www.youtube.com must not succeed on RESI with ~prov-muse, got: {yt_status}"
    );

    // Bare id-<expected_id> WITHOUT ~prov-muse must fail 502 on auth.meta.com
    let bare_b64 = base64_encode(format!("id-{expected_id}:x").as_bytes());
    let mut c_bare = TcpStream::connect(format!("127.0.0.1:{listen_port}")).unwrap();
    c_bare
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let bare_req = format!(
        "CONNECT auth.meta.com:443 HTTP/1.1\r\nHost: auth.meta.com:443\r\nProxy-Authorization: Basic {bare_b64}\r\n\r\n"
    );
    c_bare.write_all(bare_req.as_bytes()).unwrap();
    let mut bare_buf = [0u8; 256];
    let n_bare = c_bare.read(&mut bare_buf).unwrap_or(0);
    let bare_status = String::from_utf8_lossy(&bare_buf[..n_bare]);
    assert!(
        bare_status.starts_with("HTTP/1.1 502"),
        "Bare id- without ~prov-muse must fail 502 on auth.meta.com, got: {bare_status}"
    );

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = up_th.join();
    let _ = std::fs::remove_dir_all(&tmp);
}
