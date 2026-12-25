//! Integration tests for `proxy-guard v1.75.3`:
//! 1. `verify_clean_probe_urls` validation (HTTPS-only, SSRF deny, sheerid-only scope, no wildcards),
//!    exposure on `/config`, `/rules`, `/proxies/list`, SQLite persistence across reopen,
//!    and key removal via `null` or `""`.
//! 2. Per-provider SOCKS5 probe routing (`muse` -> `api.ipify.org:80` plain HTTP `'G'`;
//!    `sheerid` -> `services.sheerid.com:443` TLS ClientHello `0x16`), cache isolation against
//!    unprobed cached exit IPs, 4x session rotation, and fail-closed `503` / MCP `isError: true`.

use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RESI_PROXY_USER: &str = "resi.eco_4a51f9c944-country-us-session-757775c1-ttl-300";
const RESI_PROXY_PASS: &str = "secret";
const SHEERID_PROBE_URL: &str = "https://services.sheerid.com/";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDbDir {
    path: PathBuf,
}

impl TempDbDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "proxy_guard_v1753_{label}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp db dir");
        Self { path }
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_service(dir: &TempDbDir) -> ProxyGuardService {
    let db_path = dir.path.join("gateway.db");
    let storage =
        Arc::new(GatewaySqliteStorage::open(&db_path, &dir.path).expect("open sqlite storage"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    )
}

fn send_req(
    service: &ProxyGuardService,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut req = json!({
        "method": method,
        "path": path,
    });
    if let Some(b) = body {
        req["body"] = b;
    }
    let resp = handle_request(req, service);
    let status = resp["status"].as_u64().unwrap_or(500) as u16;
    let parsed = resp
        .get("body")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or_else(|| resp["body"].clone());
    (status, parsed)
}

fn seed_resi_proxy(service: &ProxyGuardService, port: u16) -> String {
    let url = format!("socks5://{RESI_PROXY_USER}:{RESI_PROXY_PASS}@127.0.0.1:{port}");
    let proxy = UpstreamProxy::parse(
        &url,
        Some("bifrost-resi"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi proxy");
    service.add_proxy(proxy).expect("register resi proxy")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Socks5DialRecord {
    username: String,
    host: String,
    port: u16,
    first_byte: u8,
}

struct MockSocks5Server {
    port: u16,
    stop: Arc<AtomicBool>,
    records: Arc<Mutex<Vec<Socks5DialRecord>>>,
    thread: Option<JoinHandle<()>>,
}

impl MockSocks5Server {
    fn start(slow_delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
        listener.set_nonblocking(true).expect("set nonblocking");
        let port = listener.local_addr().expect("local_addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let records = Arc::new(Mutex::new(Vec::new()));
        let stop_bg = Arc::clone(&stop);
        let records_bg = Arc::clone(&records);
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let recs = Arc::clone(&records_bg);
                        workers.push(thread::spawn(move || {
                            let _ = handle_socks5_client(stream, recs, slow_delay);
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        Self {
            port,
            stop,
            records,
            thread: Some(handle),
        }
    }

    fn snapshot(&self) -> Vec<Socks5DialRecord> {
        self.records.lock().expect("lock records").clone()
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MockSocks5Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn read_socks5_target(stream: &mut TcpStream) -> std::io::Result<(String, u16)> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "expected SOCKS5 CONNECT",
        ));
    }
    let host = match hdr[3] {
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut buf = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut buf)?;
            String::from_utf8_lossy(&buf).into_owned()
        }
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip)?;
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip)?;
            "::1".to_string()
        }
        _ => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "unsupported ATYP",
            ))
        }
    };
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf)?;
    Ok((host, u16::from_be_bytes(port_buf)))
}

fn handle_socks5_client(
    mut stream: TcpStream,
    records: Arc<Mutex<Vec<Socks5DialRecord>>>,
    slow_delay: Duration,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;

    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet)?;
    let mut methods = vec![0u8; usize::from(greet[1])];
    stream.read_exact(&mut methods)?;
    let use_auth = methods.contains(&0x02);
    stream.write_all(&[0x05, if use_auth { 0x02 } else { 0x00 }])?;

    let mut username = String::new();
    if use_auth {
        let mut ver_ulen = [0u8; 2];
        stream.read_exact(&mut ver_ulen)?;
        let mut ubuf = vec![0u8; usize::from(ver_ulen[1])];
        stream.read_exact(&mut ubuf)?;
        username = String::from_utf8_lossy(&ubuf).into_owned();
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen)?;
        let mut pbuf = vec![0u8; usize::from(plen[0])];
        stream.read_exact(&mut pbuf)?;
        stream.write_all(&[0x01, 0x00])?;
    }

    let (host, port) = read_socks5_target(&mut stream)?;
    stream.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])?;
    stream.flush()?;

    let mut first = [0u8; 1];
    stream.read_exact(&mut first)?;
    records
        .lock()
        .expect("lock records")
        .push(Socks5DialRecord {
            username,
            host: host.clone(),
            port,
            first_byte: first[0],
        });

    if host == "api.ipify.org" && first[0] == b'G' {
        let mut drain = [0u8; 1024];
        let _ = stream.read(&mut drain);
        let body = "198.51.100.42";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    } else if host == "services.sheerid.com" || first[0] == 0x16 {
        thread::sleep(slow_delay);
    }
    Ok(())
}

#[test]
fn test_v1753_verify_clean_probe_urls_enforces_https_ssrf_and_sheerid_only_scope() {
    let tmp = TempDbDir::new("config_validation");
    let service = open_service(&tmp);

    let rejected_payloads = [
        json!({ "verify_clean_probe_urls": { "sheerid": "http://services.sheerid.com/" } }),
        json!({ "verify_clean_probe_urls": { "sheerid": "https://127.0.0.1/" } }),
        json!({ "verify_clean_probe_urls": { "sheerid": "https://localhost/" } }),
        json!({ "verify_clean_probe_urls": { "sheerid": "https://169.254.169.254/latest/meta-data" } }),
        json!({ "verify_clean_probe_urls": { "*": SHEERID_PROBE_URL } }),
        json!({ "verify_clean_probe_urls": { "all": SHEERID_PROBE_URL } }),
    ];
    for endpoint in ["/rules", "/config"] {
        for payload in &rejected_payloads {
            let (status, body) = send_req(&service, "POST", endpoint, Some(payload.clone()));
            assert_eq!(
                status, 400,
                "expected 400 for {endpoint} with {payload}, got {status}: {body}"
            );
        }
    }

    let valid = json!({ "verify_clean_probe_urls": { "sheerid": SHEERID_PROBE_URL } });
    let (s_rules, _) = send_req(&service, "POST", "/rules", Some(valid.clone()));
    assert_eq!(s_rules, 200);
    let (s_cfg, _) = send_req(&service, "POST", "/config", Some(valid));
    assert_eq!(s_cfg, 200);

    let expected = json!({ "sheerid": SHEERID_PROBE_URL });
    for get_path in ["/config", "/rules", "/proxies/list"] {
        let (status, body) = send_req(&service, "GET", get_path, None);
        assert_eq!(status, 200);
        assert_eq!(
            body.get("verify_clean_probe_urls"),
            Some(&expected),
            "GET {get_path} must expose verify_clean_probe_urls: {body}"
        );
    }

    drop(service);
    let reopened = open_service(&tmp);
    let (status, cfg_body) = send_req(&reopened, "GET", "/config", None);
    assert_eq!(status, 200);
    assert_eq!(cfg_body.get("verify_clean_probe_urls"), Some(&expected));

    let (s_del_null, _) = send_req(
        &reopened,
        "POST",
        "/rules",
        Some(json!({ "verify_clean_probe_urls": { "sheerid": Value::Null } })),
    );
    assert_eq!(s_del_null, 200);
    let (_, after_null) = send_req(&reopened, "GET", "/config", None);
    assert_eq!(after_null.get("verify_clean_probe_urls"), Some(&json!({})));

    let (s_readd, _) = send_req(
        &reopened,
        "POST",
        "/config",
        Some(json!({ "verify_clean_probe_urls": { "sheerid": SHEERID_PROBE_URL } })),
    );
    assert_eq!(s_readd, 200);
    let (s_del_empty, _) = send_req(
        &reopened,
        "POST",
        "/config",
        Some(json!({ "verify_clean_probe_urls": { "sheerid": "" } })),
    );
    assert_eq!(s_del_empty, 200);
    let (_, after_empty) = send_req(&reopened, "GET", "/config", None);
    assert_eq!(after_empty.get("verify_clean_probe_urls"), Some(&json!({})));
}

#[test]
fn test_v1753_sheerid_uses_https_port_443_probe_while_other_providers_use_default_http_and_fails_closed_on_slow_exits(
) {
    let tmp = TempDbDir::new("https_probe_fail_closed");
    let service = open_service(&tmp);
    let mock = MockSocks5Server::start(Duration::from_millis(380));
    let base_proxy_id = seed_resi_proxy(&service, mock.port);

    let (cfg_status, cfg_resp) = send_req(
        &service,
        "POST",
        "/rules",
        Some(json!({
            "resi_allowed_providers": ["muse", "sheerid"],
            "verify_clean_providers": ["sheerid"],
            "verify_clean_probe_urls": { "sheerid": SHEERID_PROBE_URL },
            "verify_clean_max_latency_ms": 300
        })),
    );
    assert_eq!(cfg_status, 200, "rules update failed: {cfg_resp}");

    // 1. muse must keep using default plain HTTP api.ipify.org:80 probe (first_byte == b'G')
    let (muse_status, muse_body) = send_req(
        &service,
        "POST",
        "/proxies/next",
        Some(json!({
            "provider": "muse",
            "country": "US",
            "session_id": "muse-http-check",
            "verify_clean": true
        })),
    );
    assert_eq!(muse_status, 200, "muse request failed: {muse_body}");
    assert_eq!(muse_body.get("verified_clean"), Some(&json!(true)));
    assert_eq!(
        muse_body.get("probe_url"),
        Some(&json!("http://api.ipify.org?format=json"))
    );

    let after_muse = mock.snapshot();
    assert_eq!(after_muse.len(), 1);
    assert_eq!(
        (
            after_muse[0].host.as_str(),
            after_muse[0].port,
            after_muse[0].first_byte
        ),
        ("api.ipify.org", 80, b'G'),
        "muse must not be affected by sheerid HTTPS probe URL"
    );

    // 2. Pre-populate unprobed cached exit IP (simulating passive cache / CleanOk feedback):
    // must NOT bypass sheerid's HTTPS latency probe!
    service.cache_proxy_exit_ip(
        &base_proxy_id,
        Some("sheerid-slow-all"),
        "203.0.113.77",
        None,
    );

    let start_idx = after_muse.len();
    let started = Instant::now();
    let (sheerid_status, sheerid_body) = send_req(
        &service,
        "POST",
        "/proxies/next",
        Some(json!({
            "provider": "sheerid",
            "country": "VN",
            "session_id": "sheerid-slow-all"
        })),
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(
        sheerid_status, 503,
        "sheerid must fail closed with 503 on slow exits (zero slow last_selected fallback): {sheerid_body}"
    );

    let sheerid_records: Vec<Socks5DialRecord> =
        mock.snapshot().into_iter().skip(start_idx).collect();
    assert_eq!(
        sheerid_records.len(),
        4,
        "expected 4 rotated sheerid dials: {sheerid_records:?}"
    );
    let distinct_users: HashSet<&str> = sheerid_records
        .iter()
        .map(|r| r.username.as_str())
        .collect();
    assert_eq!(
        distinct_users.len(),
        4,
        "expected 4 distinct rotated session tokens: {sheerid_records:?}"
    );
    for rec in &sheerid_records {
        assert_eq!(
            (rec.host.as_str(), rec.port, rec.first_byte),
            ("services.sheerid.com", 443, 0x16),
            "every sheerid dial must hit services.sheerid.com:443 with TLS ClientHello (0x16): {rec:?}"
        );
    }

    // 3. MCP tools/call proxy-guard__get_next_proxy must also fail closed (isError == true)
    let (mcp_status, mcp_body) = send_req(
        &service,
        "POST",
        "/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "proxy-guard__get_next_proxy",
                "arguments": {
                    "provider": "sheerid",
                    "country": "VN",
                    "session_id": "sheerid-slow-mcp"
                }
            }
        })),
    );
    assert_eq!(mcp_status, 200, "MCP envelope HTTP status: {mcp_body}");
    assert_eq!(
        mcp_body.pointer("/result/isError"),
        Some(&json!(true)),
        "MCP get_next_proxy for slow sheerid must fail closed with isError=true: {mcp_body}"
    );

    mock.shutdown();
}
