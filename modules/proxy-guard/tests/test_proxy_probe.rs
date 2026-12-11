use proxy_guard::domain::{ProxyProtocol, ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::probe::probe_upstream_proxy;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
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

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_service(dir: &TempDirGuard) -> Arc<ProxyGuardService> {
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

fn spawn_scripted_proxy<F>(stop: Arc<AtomicBool>, handler: F) -> (u16, thread::JoinHandle<()>)
where
    F: Fn(&str, &mut std::net::TcpStream) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock proxy");
    let port = listener.local_addr().expect("local addr").port();
    let _ = listener.set_nonblocking(true);
    let handler = Arc::new(handler);

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                handler(&req, &mut stream);
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    (port, handle)
}

#[test]
fn test_surfshark_group_shape_failing_badge_recovery_and_test_all() {
    let parsed_group = UpstreamProxy::parse(
        "https://surf_u:surf_p@vn-hcm-v010-016.prod.surfshark.com:443",
        None,
        None,
        None,
    )
    .expect("parse surfshark group");
    assert_eq!(parsed_group.protocol, ProxyProtocol::Https);
    assert_eq!(parsed_group.country.as_deref(), Some("VN"));
    assert_eq!(parsed_group.group_size(), 7);
    let hosts = parsed_group.concrete_hosts();
    assert_eq!(
        hosts.first().map(String::as_str),
        Some("vn-hcm-v010.prod.surfshark.com")
    );
    assert_eq!(
        hosts.last().map(String::as_str),
        Some("vn-hcm-v016.prod.surfshark.com")
    );

    let dir = TempDirGuard::new("pg_probe_group_503");
    let service = make_service(&dir);
    let stop = Arc::new(AtomicBool::new(false));

    // Mock #1: CONNECT-only proxy (returns 503 on direct GET, 200 on CONNECT)
    let allow_connect = Arc::new(AtomicBool::new(false));
    let allow_connect_srv = Arc::clone(&allow_connect);
    let (recoverable_port, recoverable_thread) = spawn_scripted_proxy(
        Arc::clone(&stop),
        move |req, stream| {
            let first_line = req.lines().next().unwrap_or("");
            if first_line.starts_with("CONNECT 93.184.216.34:80 HTTP/1.1")
                && allow_connect_srv.load(Ordering::Relaxed)
            {
                let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = stream.flush();
                let mut inner = [0u8; 2048];
                let _ = stream.read(&mut inner);
                let body = r#"{"ip":"198.51.100.123"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            let _ = stream.flush();
        },
    );

    // Mock #2: Always returns 503 on both GET and CONNECT
    let (dead_port, dead_thread) = spawn_scripted_proxy(Arc::clone(&stop), |_req, stream| {
        let _ = stream.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let _ = stream.flush();
    });

    let rec_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://u1:p1@127.0.0.1:{recoverable_port}"),
                Some("vn-recoverable"),
                Some("VN"),
                None,
            )
            .expect("parse recoverable"),
        )
        .expect("add recoverable");
    let dead_id = service
        .add_proxy(
            UpstreamProxy::parse(
                &format!("http://u2:p2@127.0.0.1:{dead_port}"),
                Some("vn-dead-503"),
                Some("VN"),
                None,
            )
            .expect("parse dead"),
        )
        .expect("add dead");

    // 3 consecutive 503 failures move both proxies into `Failing` state (failure_count >= 3)
    for _ in 0..3 {
        for id in [&rec_id, &dead_id] {
            let resp = handle_request(
                json!({
                    "method": "POST",
                    "path": "/proxies/test",
                    "body": { "id": id, "target_url": "http://93.184.216.34/ip", "timeout_secs": 2 }
                }),
                &service,
            );
            assert_eq!(resp["status"], 200);
            let payload: Value =
                serde_json::from_str(resp["body"].as_str().unwrap_or("{}")).expect("valid json");
            assert_eq!(payload["status"], "error");
            assert_eq!(payload["result"]["http_status"], 503);
        }
    }

    let ui_failing = handle_request(json!({ "method": "GET", "path": "/ui" }), &service);
    assert!(
        ui_failing["body"]
            .as_str()
            .unwrap_or("")
            .contains("Failing"),
        "UI must render Failing badge when failure_count >= 3"
    );

    // Enable CONNECT tunnel on Mock #1 (simulating fixed probe against CONNECT-only proxy):
    // /proxies/test must recover via CONNECT fallback and clear failure_count back to 0.
    allow_connect.store(true, Ordering::Relaxed);
    let rec_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/test",
            "body": { "id": rec_id, "target_url": "http://93.184.216.34/ip", "timeout_secs": 2 }
        }),
        &service,
    );
    assert_eq!(rec_resp["status"], 200);
    let rec_json: Value =
        serde_json::from_str(rec_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(rec_json["status"], "ok");
    assert_eq!(rec_json["result"]["ok"], true);
    assert_eq!(rec_json["result"]["http_status"], 200);
    assert_eq!(rec_json["result"]["exit_ip"], "198.51.100.123");

    let stored_rec = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == rec_id)
        .expect("recoverable proxy");
    assert_eq!(stored_rec.failure_count, 0);
    assert!(stored_rec.last_error.is_none());

    // POST /proxies/test-all reports 1 healthy + 1 HTTP 503 failure
    let all_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/test-all",
            "body": { "target_url": "http://93.184.216.34/ip", "timeout_secs": 2 }
        }),
        &service,
    );
    assert_eq!(all_resp["status"], 200);
    let all_json: Value =
        serde_json::from_str(all_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(all_json["total_tested"], 2);
    assert_eq!(all_json["healthy_count"], 1);

    stop.store(true, Ordering::Relaxed);
    let _ = recoverable_thread.join();
    let _ = dead_thread.join();
}

#[test]
fn test_probe_non_default_port_absolute_form_and_edge_fallbacks() {
    let stop = Arc::new(AtomicBool::new(false));

    // 1. Strict proxy requiring non-default port in both absolute-form URI and Host header
    let (port_abs, thread_abs) = spawn_scripted_proxy(Arc::clone(&stop), |req, stream| {
        let first_line = req.lines().next().unwrap_or("");
        let has_host_port = req
            .lines()
            .any(|l| l.eq_ignore_ascii_case("host: 93.184.216.34:8080"));
        if first_line == "GET http://93.184.216.34:8080/check?a=1 HTTP/1.1" && has_host_port {
            let body = r#"{"ip":"198.51.100.200"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        } else {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        }
        let _ = stream.flush();
    });

    let proxy_abs = UpstreamProxy::parse(
        &format!("http://u:p@127.0.0.1:{port_abs}"),
        None,
        None,
        None,
    )
    .expect("parse abs");
    let res_abs =
        probe_upstream_proxy(&proxy_abs, "http://93.184.216.34:8080/check?a=1", 2).expect("probe");
    assert!(
        res_abs.ok,
        "Expected 200 OK for non-default port: {res_abs:?}"
    );
    assert_eq!(res_abs.exit_ip.as_deref(), Some("198.51.100.200"));

    // 2. Empty response (connection closed) on GET -> falls back to CONNECT and succeeds
    let (port_empty, thread_empty) = spawn_scripted_proxy(Arc::clone(&stop), |req, stream| {
        let first_line = req.lines().next().unwrap_or("");
        if first_line.starts_with("CONNECT 93.184.216.34:8080 HTTP/1.1") {
            let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let _ = stream.flush();
            let mut inner = [0u8; 1024];
            let _ = stream.read(&mut inner);
            let body = "198.51.100.201";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        // For direct GET: drop stream immediately with 0 bytes
    });

    let proxy_empty = UpstreamProxy::parse(
        &format!("http://u:p@127.0.0.1:{port_empty}"),
        None,
        None,
        None,
    )
    .expect("parse empty");
    let res_empty =
        probe_upstream_proxy(&proxy_empty, "http://93.184.216.34:8080/ip", 2).expect("probe empty");
    assert!(
        res_empty.ok,
        "Empty GET response must fall back to CONNECT: {res_empty:?}"
    );
    assert_eq!(res_empty.exit_ip.as_deref(), Some("198.51.100.201"));

    // 3. Direct GET returns 407, CONNECT returns 200, inner target returns 404 -> must report 404 (not 407!)
    let (port_404, thread_404) = spawn_scripted_proxy(Arc::clone(&stop), |req, stream| {
        if req.starts_with("CONNECT ") {
            let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let _ = stream.flush();
            let mut inner = [0u8; 1024];
            let _ = stream.read(&mut inner);
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        } else {
            let _ = stream.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
            );
        }
        let _ = stream.flush();
    });

    let proxy_404 = UpstreamProxy::parse(
        &format!("http://u:p@127.0.0.1:{port_404}"),
        None,
        None,
        None,
    )
    .expect("parse 404");
    let res_404 =
        probe_upstream_proxy(&proxy_404, "http://93.184.216.34/missing", 2).expect("probe 404");
    assert!(!res_404.ok);
    assert!(
        !res_404.auth_error,
        "Target 404 after CONNECT 200 must NOT set auth_error=true: {res_404:?}"
    );
    assert_eq!(res_404.http_status, Some(404));

    stop.store(true, Ordering::Relaxed);
    let _ = thread_abs.join();
    let _ = thread_empty.join();
    let _ = thread_404.join();
}

#[test]
fn test_probe_early_exits_on_content_length_and_chunked_without_eof() {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_cl = Arc::clone(&stop);
    let cl_listener = TcpListener::bind("127.0.0.1:0").expect("bind cl");
    let cl_port = cl_listener.local_addr().expect("cl addr").port();
    let _ = cl_listener.set_nonblocking(true);

    // Holds socket open intentionally for 4s after sending full Content-Length payload
    let cl_thread = thread::spawn(move || {
        while !stop_cl.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = cl_listener.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let body = r#"{"ip":"198.51.100.10"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                for _ in 0..40 {
                    if stop_cl.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let stop_ck = Arc::clone(&stop);
    let ck_listener = TcpListener::bind("127.0.0.1:0").expect("bind ck");
    let ck_port = ck_listener.local_addr().expect("ck addr").port();
    let _ = ck_listener.set_nonblocking(true);

    let ck_thread = thread::spawn(move || {
        while !stop_ck.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = ck_listener.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n16\r\n{\"ip\":\"198.51.100.11\"}\r\n0\r\n\r\n";
                let _ = s.write_all(resp);
                let _ = s.flush();
                for _ in 0..40 {
                    if stop_ck.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let cl_proxy =
        UpstreamProxy::parse(&format!("http://u:p@127.0.0.1:{cl_port}"), None, None, None)
            .expect("parse cl");
    let t0 = Instant::now();
    let res_cl = probe_upstream_proxy(&cl_proxy, "http://93.184.216.34/ip", 5).expect("probe cl");
    assert!(res_cl.ok);
    assert_eq!(res_cl.exit_ip.as_deref(), Some("198.51.100.10"));
    assert!(
        t0.elapsed() < Duration::from_millis(1500),
        "Content-Length probe must not wait for 5s read timeout"
    );

    let ck_proxy =
        UpstreamProxy::parse(&format!("http://u:p@127.0.0.1:{ck_port}"), None, None, None)
            .expect("parse ck");
    let t1 = Instant::now();
    let res_ck = probe_upstream_proxy(&ck_proxy, "http://93.184.216.34/ip", 5).expect("probe ck");
    assert!(res_ck.ok);
    assert_eq!(res_ck.exit_ip.as_deref(), Some("198.51.100.11"));
    assert!(
        t1.elapsed() < Duration::from_millis(1500),
        "Chunked probe must not wait for 5s read timeout"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = cl_thread.join();
    let _ = ck_thread.join();
}

#[test]
fn test_out_of_process_stdio_probe_handles_503_connect_fallback() {
    let dir = TempDirGuard::new("pg_stdio_probe_503");
    let stop = Arc::new(AtomicBool::new(false));
    let (proxy_port, proxy_thread) = spawn_scripted_proxy(Arc::clone(&stop), |req, stream| {
        let first_line = req.lines().next().unwrap_or("");
        if first_line.starts_with("CONNECT 93.184.216.34:80 HTTP/1.1") {
            let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let _ = stream.flush();
            let mut inner = [0u8; 1024];
            let _ = stream.read(&mut inner);
            let body = r#"{"ip":"203.0.113.55"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        } else {
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
        let _ = stream.flush();
    });

    let bin = env!("CARGO_BIN_EXE_proxy-guard");
    let mut child = Command::new(bin)
        .env("PROXY_GUARD_BASE_DIR", &dir.path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy-guard binary");

    let rpc_req = json!({
        "method": "POST",
        "path": "/custom/proxy-guard/proxies/test",
        "body": {
            "url": format!("http://user1:secret1@127.0.0.1:{proxy_port}"),
            "target_url": "http://93.184.216.34/ip",
            "timeout_secs": 3,
            "record_health": false
        }
    });
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{rpc_req}").expect("write rpc req");
    }

    let output = child.wait_with_output().expect("wait proxy-guard");
    assert!(
        output.status.success(),
        "proxy-guard failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().next().expect("stdout line");
    let resp: Value = serde_json::from_str(line).expect("parse stdout json");
    assert_eq!(resp["status"], 200);
    let payload: Value =
        serde_json::from_str(resp["body"].as_str().unwrap_or("{}")).expect("parse body json");
    assert_eq!(payload["status"], "ok");
    assert_eq!(payload["result"]["ok"], true);
    assert_eq!(payload["result"]["http_status"], 200);
    assert_eq!(payload["result"]["exit_ip"], "203.0.113.55");

    stop.store(true, Ordering::Relaxed);
    let _ = proxy_thread.join();
}
