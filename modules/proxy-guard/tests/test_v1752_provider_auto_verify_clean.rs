//! Integration tests for provider-default pre-lease `verify_clean` (`v1.75.2`).
//!
//! Verifies that configuring `verify_clean_providers: ["sheerid"]` automatically probes and
//! fast-cuts slow/congested residential exit sessions on `/proxies/next` without requiring
//! client scripts to pass `verify_clean: true`, caches verified sticky tokens for 0-byte
//! repeat sub-leases, and respects explicit `verify_clean: false` opt-outs.

use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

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

fn spawn_mock_bifrost_socks5(
    stop: Arc<AtomicBool>,
    dial_count: Arc<AtomicUsize>,
    seen_usernames: Arc<Mutex<Vec<String>>>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let port = listener.local_addr().expect("local addr").port();
    let _ = listener.set_nonblocking(true);

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

            // 1. SOCKS5 method negotiation -> require RFC 1929 username/password (0x02)
            let mut greet = [0u8; 32];
            let n = stream.read(&mut greet).unwrap_or(0);
            if n < 3 || greet[0] != 0x05 {
                continue;
            }
            if stream.write_all(&[0x05, 0x02]).is_err() {
                continue;
            }

            // 2. Read RFC 1929 auth packet: [0x01, ulen, user..., plen, pass...]
            let mut auth_buf = [0u8; 512];
            let an = stream.read(&mut auth_buf).unwrap_or(0);
            if an < 3 || auth_buf[0] != 0x01 {
                continue;
            }
            let ulen = usize::from(auth_buf[1]);
            let username = if an >= 2 + ulen {
                String::from_utf8_lossy(&auth_buf[2..2 + ulen]).into_owned()
            } else {
                String::new()
            };
            if let Ok(mut guard) = seen_usernames.lock() {
                guard.push(username);
            }
            if stream.write_all(&[0x01, 0x00]).is_err() {
                continue;
            }

            // 3. Read SOCKS5 CONNECT request
            let mut req_buf = [0u8; 512];
            let rn = stream.read(&mut req_buf).unwrap_or(0);
            if rn < 4 || req_buf[0] != 0x05 {
                continue;
            }
            if stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .is_err()
            {
                continue;
            }

            // 4. Read HTTP probe request over tunnel
            let idx = dial_count.fetch_add(1, Ordering::SeqCst);
            let mut http_buf = [0u8; 1024];
            let _ = stream.read(&mut http_buf);

            if idx == 0 {
                // Attempt #1: simulate congested residential router (stalls 550ms > 300ms budget)
                thread::sleep(Duration::from_millis(550));
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\n1.53.23.115\n",
                );
            } else {
                // Attempt #2+: fast, clean residential exit router (< 15ms)
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\n203.0.113.88\n",
                );
            }
        }
    });

    (port, handle)
}

#[test]
fn test_v1752_sheerid_default_prelease_verify_clean_rotates_stalled_exit_and_caches_clean_token() {
    let dir = TempDirGuard::new("pg_v1752_auto_verify");
    let db_path = dir.path.join("gateway.db");
    let storage = Arc::new(GatewaySqliteStorage::open(&db_path, &dir.path).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let stop = Arc::new(AtomicBool::new(false));
    let dial_count = Arc::new(AtomicUsize::new(0));
    let seen_usernames = Arc::new(Mutex::new(Vec::new()));
    let (socks_port, handle) = spawn_mock_bifrost_socks5(
        Arc::clone(&stop),
        Arc::clone(&dial_count),
        Arc::clone(&seen_usernames),
    );

    let bifrost = UpstreamProxy::parse(
        &format!(
            "socks5://resi.eco_4a51f9c944-country-us-session-757775c1-ttl-300:secret@127.0.0.1:{socks_port}"
        ),
        Some("bifrost-resi"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse bifrost");
    service.add_proxy(bifrost).expect("add proxy");

    // Configure sheerid in resi_allowed_providers + verify_clean_providers with 300ms fast-cut budget via POST /rules
    let cfg_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/rules",
            "body": {
                "resi_allowed_providers": ["muse", "sheerid"],
                "verify_clean_providers": ["sheerid"],
                "verify_clean_max_latency_ms": 300
            }
        }),
        &service,
    );
    assert_eq!(cfg_resp["status"], 200);
    assert_eq!(
        service.get_verify_clean_providers(),
        vec!["sheerid".to_string()]
    );
    assert_eq!(service.get_verify_clean_max_latency_ms(), 300);

    // 1. Unmodified SheerID client calls /proxies/next WITHOUT `verify_clean` in payload:
    // Attempt 1 stalls (550ms > 300ms) -> fast-cut + auto-rotates sticky session -> Attempt 2 succeeds (< 50ms, 203.0.113.88)!
    let lease1_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "provider": "sheerid",
                "country": "VN",
                "session_id": "sheerid-flow-99"
            }
        }),
        &service,
    );
    assert_eq!(lease1_resp["status"], 200);
    let lease1: Value =
        serde_json::from_str(lease1_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(lease1["verified_clean"], true);
    assert_eq!(lease1["exit_ip"], "203.0.113.88");
    assert!(lease1["probe_latency_ms"].as_u64().expect("probe_ms") <= 300);
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        2,
        "Expected 1 stalled attempt + 1 fast rotated attempt"
    );

    let users = seen_usernames.lock().expect("lock users").clone();
    assert_eq!(users.len(), 2);
    assert_ne!(
        users[0], users[1],
        "Slow first residential session token must rotate immediately before returning lease"
    );
    let id1 = lease1["proxy"]["id"].as_str().expect("id1").to_string();

    // 2. Repeat call for the SAME verified sticky session reuses cached clean verification (0 extra probes!)
    let lease2_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "provider": "sheerid",
                "country": "VN",
                "session_id": "sheerid-flow-99"
            }
        }),
        &service,
    );
    assert_eq!(lease2_resp["status"], 200);
    let lease2: Value =
        serde_json::from_str(lease2_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(lease2["proxy"]["id"], id1);
    assert_eq!(lease2["verified_clean"], true);
    assert_eq!(lease2["exit_ip"], "203.0.113.88");
    assert!(lease2["probe_latency_ms"].is_null());
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        2,
        "Repeat sub-lease on verified sticky token must not waste RESI probe bytes"
    );

    // 3. Explicit `verify_clean: false` opts out even on a brand-new session_id
    let lease_optout_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "provider": "sheerid",
                "country": "VN",
                "session_id": "sheerid-optout-1",
                "verify_clean": false
            }
        }),
        &service,
    );
    assert_eq!(lease_optout_resp["status"], 200);
    let lease_optout: Value =
        serde_json::from_str(lease_optout_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(lease_optout["verified_clean"], false);
    assert_eq!(dial_count.load(Ordering::SeqCst), 2);

    // 4. Non-listed provider (`muse`) does not auto-probe unless requested
    let lease_muse_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "provider": "muse",
                "country": "CA",
                "session_id": "muse-flow-1"
            }
        }),
        &service,
    );
    assert_eq!(lease_muse_resp["status"], 200);
    let lease_muse: Value =
        serde_json::from_str(lease_muse_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(lease_muse["verified_clean"], false);
    assert_eq!(dial_count.load(Ordering::SeqCst), 2);

    // 5. Persistence check across a second worker instance opening the same gateway.db
    let storage2 =
        Arc::new(GatewaySqliteStorage::open(&db_path, &dir.path).expect("open sqlite 2"));
    let pool2 = Arc::new(ProxyPool::new(
        Arc::clone(&storage2) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    assert_eq!(
        pool2.get_verify_clean_providers(),
        vec!["sheerid".to_string()]
    );
    assert_eq!(pool2.get_verify_clean_max_latency_ms(), 300);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}
