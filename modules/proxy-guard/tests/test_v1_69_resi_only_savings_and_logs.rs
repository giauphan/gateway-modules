//! Integration tests for `proxy-guard v1.69.0`:
//! 1. Static/unmetered pools (`static_ip`, `surfshark`, `datacenter`) pass traffic directly without
//!    heavy-content blocks, do NOT accumulate `bytes_saved` / `resi_bytes_saved` / `$` cost saved,
//!    and skip routine `LEASE` / `REPORT OK` / `Forwarded` entries in `request_logs`.
//! 2. Residential (`residential` / `resi`) pools enforce full optimization blocking, record exact
//!    `resi_bytes_saved` & `resi_data_reduction_percentage`, persist RESI logs, and render the
//!    dedicated `RESI Used vs. RESI Saved` panel on `/ui` and `/metrics`.

use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{MetricsPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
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

fn spawn_mock_connect_proxy(
    tag: &'static str,
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let port = listener.local_addr().expect("addr").port();
    let _ = listener.set_nonblocking(true);
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("CONNECT ") {
                    let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    let _ = s.flush();
                    let mut payload = [0u8; 256];
                    let pn = s.read(&mut payload).unwrap_or(0);
                    let reply = format!("{tag}:{}", String::from_utf8_lossy(&payload[..pn]));
                    let _ = s.write_all(reply.as_bytes());
                } else {
                    let body = format!("{tag}-http-ok");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                let _ = s.flush();
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });
    (port, handle)
}

#[test]
fn v1_69_static_proxy_skips_logs_and_gb_savings_while_resi_tracks_used_vs_saved() {
    let tmp = std::env::temp_dir().join(format!(
        "pg_v169_resi_only_{}_{}",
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

    let stop = Arc::new(AtomicBool::new(false));
    let (static_port, static_th) = spawn_mock_connect_proxy("STATIC", Arc::clone(&stop));
    let (resi_port, resi_th) = spawn_mock_connect_proxy("RESI", Arc::clone(&stop));

    let mut static_px = UpstreamProxy::parse(
        &format!("http://u_st:p_st@127.0.0.1:{static_port}"),
        Some("Static-US"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("static");
    static_px.pool_name = Some("static_ip".to_string());
    let static_id = service.add_proxy(static_px).expect("add static");

    let mut resi_px = UpstreamProxy::parse(
        &format!("http://customer-resi_u1:p_re@127.0.0.1:{resi_port}"),
        Some("Resi-US"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("resi");
    resi_px.pool_name = Some("residential".to_string());
    let resi_id = service.add_proxy(resi_px).expect("add resi");

    // 1. Leasing & reporting OK on static_ip produces ZERO request_logs and ZERO bytes_saved
    let lease_static = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "body": { "pool": "static_ip", "country": "US" }
        }),
        &service,
    );
    assert_eq!(lease_static["status"], 200);

    let rep_static = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": static_id,
                "pool": "static_ip",
                "success": true,
                "blocked_requests": 99,
                "forwarded_requests": 20,
                "bytes_saved": 75_000_000,
                "bytes_tx": 1_048_576,
                "bytes_rx": 9_437_184
            }
        }),
        &service,
    );
    assert_eq!(rep_static["status"], 200);
    assert_eq!(service.get_request_logs(50).len(), 0);
    assert_eq!(service.get_metrics().bytes_saved, 0);
    assert_eq!(service.get_metrics().effective_resi_bytes_saved(), 0);

    // 2. Live :3128 CONNECT to a normally-blocked domain (video.xx.fbcdn.net) on static_ip
    //    passes straight through without blocking, without adding bytes_saved, and without logging!
    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (_srv_th, listen_port) = server.start_background().expect("start :3128");
    thread::sleep(Duration::from_millis(40));

    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).expect("connect static");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let auth = base64_encode(b"static_ip~US~s1:x");
        let req = format!(
            "CONNECT video.xx.fbcdn.net:443 HTTP/1.1\r\nHost: video.xx.fbcdn.net:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut head = [0u8; 128];
        let hn = c.read(&mut head).unwrap_or(0);
        let head_str = String::from_utf8_lossy(&head[..hn]);
        assert!(
            head_str.starts_with("HTTP/1.1 200"),
            "static_ip must pass video.xx.fbcdn.net through without blocking, got: {head_str}"
        );
        c.write_all(b"ping").unwrap();
        let mut body = [0u8; 64];
        let bn = c.read(&mut body).unwrap_or(0);
        assert_eq!(&body[..bn], b"STATIC:ping");
    }
    assert_eq!(service.get_request_logs(50).len(), 0);
    assert_eq!(service.get_metrics().bytes_saved, 0);

    // 3. Same domain (video.xx.fbcdn.net) on RESI pool IS blocked (403), increments RESI bytes_saved, and IS logged!
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{listen_port}")).expect("connect resi");
        c.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let auth = base64_encode(b"residential~US~r1:x");
        let req = format!(
            "CONNECT video.xx.fbcdn.net:443 HTTP/1.1\r\nHost: video.xx.fbcdn.net:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut head = [0u8; 256];
        let hn = c.read(&mut head).unwrap_or(0);
        let head_str = String::from_utf8_lossy(&head[..hn]);
        assert!(
            head_str.starts_with("HTTP/1.1 403"),
            "residential pool must block video.xx.fbcdn.net to save RESI GBs, got: {head_str}"
        );
    }

    let rep_resi = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": resi_id,
                "pool": "residential",
                "success": true,
                "blocked_requests": 10,
                "forwarded_requests": 5,
                "bytes_saved": 20 * 1024 * 1024,
                "bytes_tx": 1024 * 1024,
                "bytes_rx": 4 * 1024 * 1024
            }
        }),
        &service,
    );
    assert_eq!(rep_resi["status"], 200);

    // 4. Verify /metrics and /ui surface dedicated RESI Used vs. RESI Saved metrics
    let m_resp = handle_request(json!({ "method": "GET", "path": "/metrics" }), &service);
    assert_eq!(m_resp["status"], 200);
    let m_json: Value = serde_json::from_str(m_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(m_json["resi_only_optimization"], true);
    assert_eq!(m_json["resi_upstream_bytes"], 5 * 1024 * 1024);
    assert!(m_json["resi_bytes_saved"].as_u64().unwrap() > 20 * 1024 * 1024);
    assert!(m_json["resi_data_reduction_percentage"].as_f64().unwrap() > 75.0);

    let logs = service.get_request_logs(50);
    assert!(
        logs.len() >= 2,
        "RESI block + RESI report must be persisted in logs"
    );
    assert!(logs.iter().all(|l| !l.reason.contains("pool=static_ip")));

    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &service);
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap();
    assert!(html.contains("RESI Used vs. RESI Saved"));
    assert!(html.contains("RESI Bytes Saved (RESI Only)"));
    assert!(html.contains("Static logs/GB skipped"));

    shutdown.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = static_th.join();
    let _ = resi_th.join();
    let _ = std::fs::remove_dir_all(&tmp);
}
