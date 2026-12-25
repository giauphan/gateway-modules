//! Integration & E2E Tests for Provider-Aware Smart Round-Robin on Static IPs (`proxy-guard v1.64.0`).

use proxy_guard::domain::{
    infer_provider_from_url_or_host, resolve_explicit_or_inferred_provider, ProxyRotationStrategy,
    UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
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
            std::env::temp_dir().join(format!("pg_v164_{label}_{}_{nanos}", std::process::id()));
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

fn build_service(dir: &TempDirGuard, strategy: ProxyRotationStrategy) -> Arc<ProxyGuardService> {
    let storage = Arc::new(FileStorageAdapter::new(&dir.path));
    let pool = Arc::new(ProxyPool::new(Arc::clone(&storage) as Arc<_>, strategy));
    Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ))
}

fn parse_body(resp: &Value) -> Value {
    match resp.get("body") {
        Some(Value::String(s)) => serde_json::from_str(s).expect("parse JSON body"),
        Some(other) => other.clone(),
        None => Value::Null,
    }
}

fn add_static_ip(service: &ProxyGuardService, url: &str, name: &str) -> String {
    let proxy = UpstreamProxy::parse(url, Some(name), Some("US"), Some(vec!["static_ip".into()]))
        .expect("parse static proxy");
    service.add_proxy(proxy).expect("add static proxy")
}

#[test]
fn test_auto_infer_provider_from_target_url_in_next_lease_report_and_feedback() {
    assert_eq!(
        infer_provider_from_url_or_host("https://my.sheerid.com/verify/abc?x=1").as_deref(),
        Some("sheerid")
    );
    assert_eq!(
        infer_provider_from_url_or_host("https://www.muse.ai/pricing").as_deref(),
        Some("muse")
    );
    assert_eq!(
        infer_provider_from_url_or_host("https://checkout.acme-store.io/pay").as_deref(),
        Some("acme-store.io")
    );
    assert_eq!(
        infer_provider_from_url_or_host("https://sub.service.co.uk/api").as_deref(),
        Some("service.co.uk")
    );
    assert_eq!(
        infer_provider_from_url_or_host("https://challenges.cloudflare.com/turnstile"),
        None
    );
    assert_eq!(
        resolve_explicit_or_inferred_provider(Some("CustomProv"), Some("https://www.muse.ai/")),
        (Some("customprov".to_string()), false)
    );

    let dir = TempDirGuard::new("infer_provider");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);
    let id1 = add_static_ip(&service, "http://u1:p1@198.51.100.11:8080", "Static-1");
    let id2 = add_static_ip(&service, "http://u2:p2@198.51.100.12:8080", "Static-2");

    // 1. GET /proxies/next with target_url -> infers "sheerid"
    let resp_sheerid = handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next?round_robin=true&target_url=https%3A%2F%2Fmy.sheerid.com%2Fverify%2Fabc"
        }),
        &service,
    );
    assert_eq!(resp_sheerid["status"], 200);
    let b_sheerid = parse_body(&resp_sheerid);
    assert_eq!(b_sheerid["provider_applied"], "sheerid");
    assert_eq!(b_sheerid["provider_inferred"], true);
    assert!(b_sheerid["module_proxy"]["username"]
        .as_str()
        .expect("username")
        .contains("~sheerid~rr"));

    // 2. POST /proxies/lease with url -> infers "muse"
    let resp_muse = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/lease",
            "body": { "url": "https://www.muse.ai/pricing", "round_robin": true }
        }),
        &service,
    );
    assert_eq!(resp_muse["status"], 200);
    let b_muse = parse_body(&resp_muse);
    assert_eq!(b_muse["provider_applied"], "muse");
    assert_eq!(b_muse["provider_inferred"], true);
    assert!(b_muse["module_proxy"]["username"]
        .as_str()
        .expect("username")
        .contains("~muse~rr"));

    // 3. Custom domain -> infers eTLD+1 "acme-store.io"
    let resp_custom = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "target_url": "https://checkout.acme-store.io/pay", "round_robin": true }
        }),
        &service,
    );
    assert_eq!(resp_custom["status"], 200);
    let b_custom = parse_body(&resp_custom);
    assert_eq!(b_custom["provider_applied"], "acme-store.io");
    assert_eq!(b_custom["provider_inferred"], true);

    // 4. GET /module-proxy with domain -> infers "muse"
    let resp_mp = handle_request(
        json!({
            "method": "GET",
            "path": "/module-proxy?round_robin=true&domain=api.muse.ai"
        }),
        &service,
    );
    assert_eq!(resp_mp["status"], 200);
    let b_mp = parse_body(&resp_mp);
    assert_eq!(b_mp["provider_applied"], "muse");
    assert_eq!(b_mp["provider_inferred"], true);
    assert!(b_mp["module_proxy"]["account"]
        .as_str()
        .expect("account")
        .contains("~muse~rr"));

    // 5. POST /proxies/report with target_url only (no explicit provider) -> isolates 429 to "muse"
    let resp_rep = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": {
                "id": id1,
                "success": false,
                "status_code": 429,
                "target_url": "https://www.muse.ai/login"
            }
        }),
        &service,
    );
    assert_eq!(resp_rep["status"], 200);
    let b_rep = parse_body(&resp_rep);
    assert_eq!(b_rep["provider"], "muse");
    assert_eq!(b_rep["provider_inferred"], true);
    assert_eq!(b_rep["provider_scoped"], true);

    // On "muse", id1 is cooled down -> only id2 is leased
    for _ in 0..3 {
        let r = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "body": { "round_robin": true, "target_url": "https://www.muse.ai/app" }
            }),
            &service,
        );
        let b = parse_body(&r);
        assert_eq!(b["proxy"]["id"], id2);
    }
    // On "sheerid", id1 is unaffected -> both id1 and id2 are leased
    let mut seen_sheerid = HashSet::new();
    for _ in 0..2 {
        let r = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "body": { "round_robin": true, "target_url": "https://my.sheerid.com/verify" }
            }),
            &service,
        );
        let b = parse_body(&r);
        seen_sheerid.insert(b["proxy"]["id"].as_str().expect("id").to_string());
    }
    assert!(seen_sheerid.contains(&id1) && seen_sheerid.contains(&id2));
}

#[test]
fn test_provider_aware_round_robin_skips_degraded_ip_for_same_provider_only() {
    let dir = TempDirGuard::new("skip_degraded");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);
    let id1 = add_static_ip(&service, "http://u1:p1@198.51.100.21:8080", "Static-1");
    let id2 = add_static_ip(&service, "http://u2:p2@198.51.100.22:8080", "Static-2");
    let id3 = add_static_ip(&service, "http://u3:p3@198.51.100.23:8080", "Static-3");

    // Mark p2 degraded via CAPTCHA feedback on "muse"
    let fb = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/feedback",
            "body": { "proxy_id": id2, "signal": "captcha", "target_url": "https://www.muse.ai/signup" }
        }),
        &service,
    );
    assert_eq!(fb["status"], 200);
    let fb_body = parse_body(&fb);
    assert_eq!(fb_body["provider"], "muse");
    assert_eq!(fb_body["provider_inferred"], true);

    // 4 round-robin requests for "muse" -> must rotate strictly between id1 and id3, never id2
    let mut muse_picks = Vec::new();
    for _ in 0..4 {
        let r = handle_request(
            json!({
                "method": "GET",
                "path": "/proxies/next?round_robin=true&provider=muse"
            }),
            &service,
        );
        assert_eq!(r["status"], 200);
        let b = parse_body(&r);
        muse_picks.push(b["proxy"]["id"].as_str().expect("id").to_string());
    }
    assert!(
        muse_picks.iter().all(|id| id != &id2),
        "degraded p2 must be skipped for muse: {muse_picks:?}"
    );
    assert_eq!(
        muse_picks.iter().filter(|id| *id == &id1).count(),
        2,
        "id1 should get 50% of muse leases: {muse_picks:?}"
    );
    assert_eq!(
        muse_picks.iter().filter(|id| *id == &id3).count(),
        2,
        "id3 should get 50% of muse leases: {muse_picks:?}"
    );

    // 3 round-robin requests for "sheerid" -> must rotate across all 3 IPs (id1, id2, id3)
    let mut sheerid_set = HashSet::new();
    for _ in 0..3 {
        let r = handle_request(
            json!({
                "method": "GET",
                "path": "/proxies/next?round_robin=true&provider=sheerid"
            }),
            &service,
        );
        assert_eq!(r["status"], 200);
        let b = parse_body(&r);
        sheerid_set.insert(b["proxy"]["id"].as_str().expect("id").to_string());
    }
    assert_eq!(
        sheerid_set.len(),
        3,
        "sheerid must still rotate across all 3 IPs: {sheerid_set:?}"
    );
}

#[test]
fn test_provider_aware_round_robin_rotates_strictly_by_lru_per_provider() {
    let dir = TempDirGuard::new("lru_per_provider");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);
    let ids: Vec<String> = (1..=4)
        .map(|i| {
            add_static_ip(
                &service,
                &format!("http://u{i}:p{i}@198.51.100.{}:8080", 30 + i),
                &format!("Static-{i}"),
            )
        })
        .collect();

    let mut muse_counts: HashMap<String, usize> = HashMap::new();
    let mut sheerid_counts: HashMap<String, usize> = HashMap::new();

    // Interleave uneven traffic (3 muse calls per 1 sheerid call) across 4 cycles
    for _ in 0..4 {
        for _ in 0..3 {
            let r = handle_request(
                json!({
                    "method": "GET",
                    "path": "/proxies/next?round_robin=true&provider=muse"
                }),
                &service,
            );
            let id = parse_body(&r)["proxy"]["id"]
                .as_str()
                .expect("muse id")
                .to_string();
            *muse_counts.entry(id).or_insert(0) += 1;
        }
        let r = handle_request(
            json!({
                "method": "GET",
                "path": "/proxies/next?round_robin=true&provider=sheerid"
            }),
            &service,
        );
        let id = parse_body(&r)["proxy"]["id"]
            .as_str()
            .expect("sheerid id")
            .to_string();
        *sheerid_counts.entry(id).or_insert(0) += 1;
    }

    for id in &ids {
        assert_eq!(
            muse_counts.get(id).copied().unwrap_or(0),
            3,
            "muse must distribute evenly (25% each): {muse_counts:?}"
        );
        assert_eq!(
            sheerid_counts.get(id).copied().unwrap_or(0),
            1,
            "sheerid must distribute evenly (25% each): {sheerid_counts:?}"
        );
    }
}

#[test]
fn test_concurrent_workers_same_provider_never_collide_within_inflight_window() {
    let dir = TempDirGuard::new("concurrent_inflight");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);
    let _id1 = add_static_ip(&service, "http://u1:p1@198.51.100.41:8080", "Static-1");
    let _id2 = add_static_ip(&service, "http://u2:p2@198.51.100.42:8080", "Static-2");
    let _id3 = add_static_ip(&service, "http://u3:p3@198.51.100.43:8080", "Static-3");

    let mut leased = Vec::new();
    for worker in ["w1", "w2", "w3"] {
        let r = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "body": {
                    "round_robin": true,
                    "provider": "muse",
                    "client_ip": "127.0.0.1",
                    "session_id": worker
                }
            }),
            &service,
        );
        assert_eq!(r["status"], 200);
        let id = parse_body(&r)["proxy"]["id"]
            .as_str()
            .expect("worker id")
            .to_string();
        leased.push(id);
    }
    let unique: HashSet<&String> = leased.iter().collect();
    assert_eq!(
        unique.len(),
        3,
        "3 workers within 15s inflight window must receive 3 distinct IPs: {leased:?}"
    );
}

#[test]
fn test_group_static_ip_per_concrete_host_provider_scoring_and_isolation() {
    let dir = TempDirGuard::new("group_concrete_scoring");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);

    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "url": "https://user:pass@us-nyc-v{050-052}.prod.surfshark.com:443",
                "group_proxy": true,
                "country": "US",
                "tags": ["static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(add_resp["status"], 200);
    let add_body = parse_body(&add_resp);
    assert_eq!(add_body["group_proxy"], true);
    assert_eq!(add_body["group_size"], 3);

    // Penalize v051 via /proxies/report (429 + target_url) and v052 via /proxies/feedback (cloudflare_challenge)
    let rep_v051 = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": {
                "id": "us-nyc-v051.prod.surfshark.com:443:user",
                "success": false,
                "status_code": 429,
                "target_url": "https://www.muse.ai/"
            }
        }),
        &service,
    );
    assert_eq!(rep_v051["status"], 200);

    let fb_v052 = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/feedback",
            "body": {
                "proxy_id": "us-nyc-v052.prod.surfshark.com:443:user",
                "signal": "cloudflare_challenge",
                "provider": "muse"
            }
        }),
        &service,
    );
    assert_eq!(fb_v052["status"], 200);

    // For "muse", 3 leases must all select v050 (only clean concrete host on "muse")
    for _ in 0..3 {
        let r = handle_request(
            json!({
                "method": "GET",
                "path": "/proxies/next?round_robin=true&provider=muse"
            }),
            &service,
        );
        assert_eq!(r["status"], 200);
        let b = parse_body(&r);
        assert_eq!(
            b["proxy"]["host"], "us-nyc-v050.prod.surfshark.com",
            "only clean concrete host v050 should be leased for muse"
        );
    }

    // For "sheerid", all 3 concrete hosts (v050, v051, v052) must rotate evenly
    let mut sheerid_hosts = HashSet::new();
    for _ in 0..3 {
        let r = handle_request(
            json!({
                "method": "GET",
                "path": "/proxies/next?round_robin=true&provider=sheerid"
            }),
            &service,
        );
        assert_eq!(r["status"], 200);
        let b = parse_body(&r);
        sheerid_hosts.insert(b["proxy"]["host"].as_str().expect("host").to_string());
    }
    assert_eq!(
        sheerid_hosts.len(),
        3,
        "sheerid must rotate across all 3 concrete hosts: {sheerid_hosts:?}"
    );
}

fn spawn_single_response_http_proxy(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    response: &'static [u8],
) -> thread::JoinHandle<()> {
    listener.set_nonblocking(true).expect("set nonblocking");
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    hits.fetch_add(1, Ordering::Relaxed);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = conn.read(&mut buf);
                    let _ = conn.write_all(response);
                    let _ = conn.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    })
}

#[test]
fn test_http_interceptor_429_on_group_concrete_host_fails_over_to_sibling_host() {
    let dir = TempDirGuard::new("http_group_429_failover");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);

    // Bind two distinct loopback hosts on the same port so `127.0.0.1-2:<port>` forms a 2-host Group Proxy.
    let listener1 = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
    let port = listener1.local_addr().expect("addr1").port();
    let listener2 = TcpListener::bind(("127.0.0.2", port)).expect("bind 127.0.0.2 on same port");

    let stop = Arc::new(AtomicBool::new(false));
    let hits1 = Arc::new(AtomicUsize::new(0));
    let hits2 = Arc::new(AtomicUsize::new(0));

    let h1 = spawn_single_response_http_proxy(
        listener1,
        Arc::clone(&stop),
        Arc::clone(&hits1),
        b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nrate",
    );
    let h2 = spawn_single_response_http_proxy(
        listener2,
        Arc::clone(&stop),
        Arc::clone(&hits2),
        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nsibling",
    );

    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "url": format!("http://127.0.0.1-2:{port}"),
                "group_proxy": true,
                "pool_name": "static_ip",
                "tags": ["static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(add_resp["status"], 200);
    assert_eq!(parse_body(&add_resp)["group_size"], 2);

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let (_server_handle, listen_port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(60));

    let auth_header = base64_encode(b"static_ip~~~muse~rr:x");
    let raw_req = format!(
        "GET http://api.muse.ai/v1/check HTTP/1.1\r\nHost: api.muse.ai\r\nProxy-Authorization: Basic {auth_header}\r\nConnection: close\r\n\r\n"
    );
    let mut client = TcpStream::connect(("127.0.0.1", listen_port)).expect("connect proxy-guard");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    client.write_all(raw_req.as_bytes()).expect("write request");
    client.flush().expect("flush");
    let mut resp_buf = Vec::new();
    let _ = client.read_to_end(&mut resp_buf);
    let resp_str = String::from_utf8_lossy(&resp_buf);

    stop.store(true, Ordering::Relaxed);
    let _ = h1.join();
    let _ = h2.join();

    assert!(
        resp_str.contains("200 OK") && resp_str.contains("sibling"),
        "expected transparent failover to sibling concrete host on 429, got: {resp_str}"
    );
    assert!(
        hits2.load(Ordering::Relaxed) >= 1,
        "sibling host 127.0.0.2 must have served the request"
    );
}

#[test]
fn test_group_concrete_feedback_returns_actual_clean_score_and_leases_clean_sibling() {
    let dir = TempDirGuard::new("group_concrete_feedback_score");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);

    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "url": "https://user:pass@us-nyc-v{050-052}.prod.surfshark.com:443",
                "group_proxy": true,
                "country": "US",
                "tags": ["static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(add_resp["status"], 200);

    // Feedback against concrete member v051 must return its computed provider CleanScore (15 in cooldown),
    // not the unfound-proxy fallback (35).
    let fb = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/feedback",
            "body": {
                "proxy_id": "us-nyc-v051.prod.surfshark.com:443:user",
                "signal": "captcha",
                "target_url": "https://www.muse.ai/"
            }
        }),
        &service,
    );
    assert_eq!(fb["status"], 200);
    let fb_body = parse_body(&fb);
    assert_eq!(fb_body["provider"], "muse");
    assert_eq!(fb_body["provider_inferred"], true);
    assert_eq!(
        fb_body["clean_score"].as_u64().expect("clean_score"),
        15,
        "concrete group member in cooldown must report actual computed CleanScore 15, got: {fb_body}"
    );

    // Subsequent lease for muse must pick a clean sibling (v050 or v052) with clean_score >= 90.
    let next = handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next?round_robin=true&target_url=https%3A%2F%2Fwww.muse.ai%2F"
        }),
        &service,
    );
    assert_eq!(next["status"], 200);
    let next_body = parse_body(&next);
    let leased_host = next_body["proxy"]["host"].as_str().expect("leased host");
    assert!(
        leased_host == "us-nyc-v050.prod.surfshark.com"
            || leased_host == "us-nyc-v052.prod.surfshark.com",
        "expected clean sibling host, got {leased_host}"
    );
    assert!(
        next_body["clean_score"].as_u64().expect("clean_score") >= 90,
        "clean sibling must report clean_score >= 90, got: {next_body}"
    );
}

#[test]
fn test_https_connect_group_concrete_host_records_provider_outcome_without_polluting_siblings() {
    let dir = TempDirGuard::new("https_connect_group_concrete");
    let service = build_service(&dir, ProxyRotationStrategy::RoundRobin);

    let listener1 = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
    let port = listener1.local_addr().expect("addr1").port();
    let listener2 = TcpListener::bind(("127.0.0.2", port)).expect("bind 127.0.0.2 on same port");

    let stop = Arc::new(AtomicBool::new(false));
    let hits1 = Arc::new(AtomicUsize::new(0));
    let hits2 = Arc::new(AtomicUsize::new(0));

    // Host 1 rejects CONNECT with 502; Host 2 accepts CONNECT with 200 Connection Established.
    let h1 = spawn_single_response_http_proxy(
        listener1,
        Arc::clone(&stop),
        Arc::clone(&hits1),
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let h2 = spawn_single_response_http_proxy(
        listener2,
        Arc::clone(&stop),
        Arc::clone(&hits2),
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
    );

    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "url": format!("http://127.0.0.1-2:{port}"),
                "group_proxy": true,
                "pool_name": "static_ip",
                "tags": ["static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(add_resp["status"], 200);

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let (_server_handle, listen_port) = server.start_background().expect("start proxy server");
    thread::sleep(Duration::from_millis(60));

    let auth_header = base64_encode(b"static_ip~~~muse~rr:x");
    let connect_req = format!(
        "CONNECT api.muse.ai:443 HTTP/1.1\r\nHost: api.muse.ai:443\r\nProxy-Authorization: Basic {auth_header}\r\n\r\n"
    );
    let mut client = TcpStream::connect(("127.0.0.1", listen_port)).expect("connect proxy-guard");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    client
        .write_all(connect_req.as_bytes())
        .expect("write CONNECT");
    client.flush().expect("flush");
    let mut resp_buf = [0u8; 512];
    let n = client.read(&mut resp_buf).unwrap_or(0);
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    drop(client);

    stop.store(true, Ordering::Relaxed);
    let _ = h1.join();
    let _ = h2.join();

    assert!(
        resp_str.contains("200 Connection Established"),
        "expected CONNECT failover to sibling host 127.0.0.2, got: {resp_str}"
    );
    assert!(hits1.load(Ordering::Relaxed) >= 1 && hits2.load(Ordering::Relaxed) >= 1);

    // Verify telemetry was recorded per concrete_id(): 127.0.0.1 degraded on "muse", 127.0.0.2 stays clean!
    let group_record = service
        .list_proxies()
        .into_iter()
        .find(|p| p.group_size() == 2)
        .expect("group record");
    let host1_concrete = group_record
        .materialize_host("127.0.0.1")
        .with_concrete_lease_id();
    let host2_concrete = group_record
        .materialize_host("127.0.0.2")
        .with_concrete_lease_id();
    let score1 = service.compute_proxy_clean_score(&host1_concrete, Some("muse"));
    let score2 = service.compute_proxy_clean_score(&host2_concrete, Some("muse"));
    assert!(
        score1 < score2 && score2 >= 85,
        "failed concrete host 127.0.0.1 ({score1}) must be penalized on muse while sibling 127.0.0.2 ({score2}) stays clean"
    );
}
