//! Regression Suite for `proxy-guard v1.75.1`:
//! Dirty / Congested Residential (`RESI`) Exit-IP Quarantine & Cross-Process Sticky-Session Rotation.
//!
//! Covers all 5 root causes reproduced from the live `1.53.23.115` (`sheerid`) incident:
//! 1. Single rotating RESI gateway (`gw-us.bifrostnetwork.cc:9521`) never gets locked out (404/503)
//!    by per-session `-session-<12hex>-` cooldowns, client blocks, or `CleanStrict` `exclude_ids`.
//! 2. Cross-process SQLite `resi_rotation_state_v1` sync rotates sticky `session_id` and quarantines
//!    dirty `exit_ip` (`1.53.23.115`) across independent `stdio-stream` workers and `:3128` daemon.
//! 3. `Provider403CircuitBreaker` does NOT trigger false-positive `fail_fast_recommended=true` on
//!    congestion timeouts (`VERIFICATION_UNAVAILABLE: Request timeout`) or rotatable RESI
//!    `fraudRulesReject` reports, while still tripping on genuine multi-IP WAF/TLS fingerprint 403s.
//! 4. `/proxies/next` (`rotate_session`, `exclude_exit_ips`) & `/proxies/test` (`max_latency_ms`)
//!    reject congested exits and auto-rotate to a fresh sticky session token.
//! 5. Local mock SOCKS5 data-plane probe/test fast-cuts slow sessions and rotates to a fast session.

use proxy_guard::domain::{
    compute_sticky_token_hex, extract_inline_session_token_from_id, ProxyRotationStrategy,
    UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_test_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn build_sqlite_service(dir: &std::path::Path) -> ProxyGuardService {
    let db_path = dir.join("gateway.db");
    let storage = Arc::new(GatewaySqliteStorage::open(&db_path, dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        storage.clone(),
        ProxyRotationStrategy::RoundRobin,
    ));
    ProxyGuardService::new(storage.clone(), storage, pool, 3.5)
}

fn parse_resp_body(resp: &Value) -> Value {
    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0);
    let raw = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    let mut parsed: Value = serde_json::from_str(raw).unwrap_or_else(|_| json!({ "raw": raw }));
    if let Some(obj) = parsed.as_object_mut() {
        obj.insert("_http_status".to_string(), json!(status));
    }
    parsed
}

#[test]
fn test_single_bifrost_resi_gateway_rotates_on_dirty_and_congested_sheerid_reports() {
    let dir = temp_test_dir("pg_v1751_sheerid_rotation");
    let service = build_sqlite_service(&dir);

    let mut bifrost = UpstreamProxy::parse(
        "socks5://resi.eco_4a51f9c944-country-us-session-757775c1-ttl-300:secretpass@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost RESI"),
        None,
        Some(vec!["residential".to_string()]),
    )
    .expect("parse bifrost proxy");
    bifrost.pool_name = Some("residential".to_string());
    service.add_proxy(bifrost).expect("add bifrost");
    service
        .set_resi_allowed_providers(vec![
            "muse".to_string(),
            "metaaivm".to_string(),
            "sheerid".to_string(),
        ])
        .expect("set resi providers");

    // 1. Lease initial VN RESI session for sheerid (exact live incident parameters)
    let lease1 = parse_resp_body(&handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next?provider=sheerid&country=VN&session_id=session-c7ceb4fb&strategy=dynamic_clean",
            "headers": { "x-forwarded-for": "171.243.49.229" }
        }),
        &service,
    ));
    assert_eq!(lease1["_http_status"], 200);
    let id1 = lease1["proxy"]["id"].as_str().expect("id1").to_string();
    let tok1 = extract_inline_session_token_from_id(&id1)
        .expect("tok1")
        .to_string();
    assert!(id1.contains("-country-vn-session-"));

    // 2. Client reports exact 57s congestion timeout on exit IP 1.53.23.115 (sent via body client_ip!)
    let rep1 = parse_resp_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "headers": { "x-forwarded-for": "171.243.49.229" },
            "body": json!({
                "id": id1,
                "provider": "sheerid",
                "session_id": "session-c7ceb4fb",
                "success": false,
                "status_code": 403,
                "reason": "HTTP 403: VERIFICATION_UNAVAILABLE: Request timeout",
                "client_ip": "1.53.23.115"
            }).to_string()
        }),
        &service,
    ));
    assert_eq!(rep1["_http_status"], 200);
    assert_eq!(rep1["fail_fast_recommended"], false);
    assert_eq!(rep1["retry_recommended"], true);
    assert_eq!(rep1["resi_session_rotated"], true);
    assert_eq!(rep1["quarantined_exit_ip"], "1.53.23.115");
    assert!(service.is_resi_exit_ip_quarantined("1.53.23.115"));

    // 3. Repeat 4 more dirty/fraud reports on the SAME single Bifrost gateway & SAME session_id:
    //    must NEVER lock out with 404/503, must NEVER trip fail_fast_recommended, and MUST mint
    //    a distinct sticky session token every single time!
    let mut seen_tokens: HashSet<String> = HashSet::new();
    seen_tokens.insert(tok1);

    let mut prev_id = id1;
    for round in 0..4 {
        let next_lease = parse_resp_body(&handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "headers": { "x-forwarded-for": "171.243.49.229" },
                "body": json!({
                    "provider": "sheerid",
                    "country": "VN",
                    "session_id": "session-c7ceb4fb",
                    "clean_tier": "clean_strict",
                    "exclude_ids": [prev_id]
                }).to_string()
            }),
            &service,
        ));
        assert_eq!(
            next_lease["_http_status"], 200,
            "single Bifrost gateway must never 404/503 on round {round}: {next_lease}"
        );
        let next_id = next_lease["proxy"]["id"]
            .as_str()
            .expect("next_id")
            .to_string();
        let next_tok = extract_inline_session_token_from_id(&next_id)
            .expect("next_tok")
            .to_string();
        assert!(
            seen_tokens.insert(next_tok.clone()),
            "expected brand-new rotated sticky session token on round {round}, got duplicate {next_tok}"
        );

        let reason = if round % 2 == 0 {
            "HTTP 403: fraudRulesReject: The request is rejected due to fraud prevention rules."
        } else {
            "HTTP 403: VERIFICATION_UNAVAILABLE: Request timeout"
        };
        let rep = parse_resp_body(&handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/report",
                "headers": { "x-forwarded-for": "171.243.49.229" },
                "body": json!({
                    "id": next_id,
                    "provider": "sheerid",
                    "session_id": "session-c7ceb4fb",
                    "success": false,
                    "status_code": 403,
                    "reason": reason,
                    "exit_ip": format!("1.53.23.{}", 116 + round)
                }).to_string()
            }),
            &service,
        ));
        assert_eq!(rep["fail_fast_recommended"], false);
        assert_eq!(rep["retry_recommended"], true);
        assert_eq!(rep["resi_session_rotated"], true);
        prev_id = next_id;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cross_process_sqlite_syncs_rotated_session_and_quarantined_exit_ip() {
    let dir = temp_test_dir("pg_v1751_cross_proc");
    let worker_a = build_sqlite_service(&dir);
    let worker_b = build_sqlite_service(&dir);

    let mut bifrost = UpstreamProxy::parse(
        "socks5://resi.eco_4a51f9c944-country-vn-session-757775c1-ttl-300:secretpass@gw-us.bifrostnetwork.cc:9521",
        None,
        Some("VN"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse bifrost");
    bifrost.pool_name = Some("residential".to_string());
    worker_a.add_proxy(bifrost).expect("add proxy on worker_a");
    worker_b.reload_live_state();

    let raw_expected_hex = compute_sticky_token_hex("sheerid-cross-proc-sid");

    // Worker A leases initial sticky session
    let lease_a = parse_resp_body(&handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next?provider=sheerid&country=VN&session_id=sheerid-cross-proc-sid"
        }),
        &worker_a,
    ));
    let id_a = lease_a["proxy"]["id"].as_str().expect("id_a");
    let tok_a = extract_inline_session_token_from_id(id_a).expect("tok_a");
    assert_eq!(tok_a, raw_expected_hex);

    // Worker A receives dirty exit_ip report on 1.53.23.115
    let rep = parse_resp_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": json!({
                "id": id_a,
                "provider": "sheerid",
                "session_id": "sheerid-cross-proc-sid",
                "success": false,
                "status_code": 429,
                "exit_ip": "1.53.23.115",
                "reason": "Dirty congested residential IP"
            }).to_string()
        }),
        &worker_a,
    ));
    assert_eq!(rep["resi_session_rotated"], true);

    // Separate OS worker process (`worker_b`) syncs from SQLite and serves `/proxies/next`
    // WITHOUT exclude_ids and with the SAME session_id: must immediately issue the rotated token!
    worker_b.reload_live_state();
    assert!(worker_b.is_resi_exit_ip_quarantined("1.53.23.115"));

    let lease_b = parse_resp_body(&handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next?provider=sheerid&country=VN&session_id=sheerid-cross-proc-sid"
        }),
        &worker_b,
    ));
    assert_eq!(lease_b["_http_status"], 200);
    let id_b = lease_b["proxy"]["id"].as_str().expect("id_b");
    let tok_b = extract_inline_session_token_from_id(id_b).expect("tok_b");
    assert_ne!(
        tok_b, tok_a,
        "worker_b must pick up SQLite-persisted rotated sticky session instead of re-issuing dirty token"
    );

    // Explicit `rotate_session=true` on `/proxies/next` rotates again to a 3rd token
    let lease_c = parse_resp_body(&handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next?provider=sheerid&country=VN&session_id=sheerid-cross-proc-sid&rotate_session=true"
        }),
        &worker_b,
    ));
    let id_c = lease_c["proxy"]["id"].as_str().expect("id_c");
    let tok_c = extract_inline_session_token_from_id(id_c).expect("tok_c");
    assert_ne!(tok_c, tok_b);
    assert_ne!(tok_c, tok_a);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_congested_socks5_probe_exceeding_max_latency_fails_and_rotates_resi_session() {
    let dir = temp_test_dir("pg_v1751_slow_socks5");
    let service = build_sqlite_service(&dir);

    let slow_sid = "sid-congested-14s";
    let slow_tok = compute_sticky_token_hex(slow_sid);

    let socks_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let socks_port = socks_listener.local_addr().expect("local addr").port();
    let slow_tok_clone = slow_tok.clone();

    let server_handle = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = socks_listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut greet = [0u8; 4];
            let n = stream.read(&mut greet).unwrap_or(0);
            if n < 3 {
                continue;
            }
            let _ = stream.write_all(&[0x05, 0x02]);
            let mut hdr = [0u8; 2];
            if stream.read_exact(&mut hdr).is_err() {
                continue;
            }
            let ulen = hdr[1] as usize;
            let mut ubuf = vec![0u8; ulen];
            if stream.read_exact(&mut ubuf).is_err() {
                continue;
            }
            let username = String::from_utf8_lossy(&ubuf).to_string();
            let mut plen_b = [0u8; 1];
            let _ = stream.read_exact(&mut plen_b);
            let mut pbuf = vec![0u8; plen_b[0] as usize];
            let _ = stream.read_exact(&mut pbuf);
            let _ = stream.write_all(&[0x01, 0x00]);

            let mut cmd_hdr = [0u8; 5];
            if stream.read_exact(&mut cmd_hdr).is_err() {
                continue;
            }
            let host_len = cmd_hdr[4] as usize;
            let mut rest = vec![0u8; host_len + 2];
            let _ = stream.read_exact(&mut rest);

            let is_congested = username.contains(&slow_tok_clone);
            if is_congested {
                thread::sleep(Duration::from_millis(650));
            }
            let _ = stream.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50]);
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let body = if is_congested {
                r#"{"ip":"1.53.23.115"}"#
            } else {
                r#"{"ip":"123.18.184.198"}"#
            };
            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(http_resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let mut mock_resi = UpstreamProxy::parse(
        &format!(
            "socks5://resi.eco_test-country-vn-session-111111111111-ttl-300:pass@127.0.0.1:{socks_port}"
        ),
        Some("Mock Bifrost SOCKS5"),
        Some("VN"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse mock resi");
    mock_resi.pool_name = Some("residential".to_string());
    mock_resi.sticky_session = Some(proxy_guard::domain::StickySessionConfig {
        enabled: true,
        ttl_secs: 300,
        username_template: None,
    });
    let proxy_id = service.add_proxy(mock_resi).expect("add mock resi");

    let test1 = parse_resp_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/test",
            "body": json!({
                "id": proxy_id,
                "session_id": slow_sid,
                "target_url": "http://1.1.1.1/",
                "max_latency_ms": 300
            }).to_string()
        }),
        &service,
    ));
    assert_eq!(test1["status"], "error", "slow probe must fail: {test1}");
    assert_eq!(test1["result"]["ok"], false);

    let lease2 = parse_resp_body(&handle_request(
        json!({
            "method": "GET",
            "path": format!("/proxies/next?pool=residential&country=VN&session_id={slow_sid}")
        }),
        &service,
    ));
    assert_eq!(lease2["_http_status"], 200);
    let rotated_id = lease2["proxy"]["id"].as_str().expect("rotated_id");
    let rotated_tok = extract_inline_session_token_from_id(rotated_id).expect("rotated_tok");
    assert_ne!(rotated_tok, slow_tok);

    let test2 = parse_resp_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/test",
            "body": json!({
                "id": rotated_id,
                "target_url": "http://1.1.1.1/",
                "max_latency_ms": 300
            }).to_string()
        }),
        &service,
    ));
    assert_eq!(
        test2["status"], "ok",
        "rotated session must pass fast probe: {test2}"
    );
    assert_eq!(test2["result"]["ok"], true);
    assert_eq!(test2["result"]["exit_ip"], "123.18.184.198");

    let _ = server_handle.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_genuine_waf_fingerprint_403_across_two_static_ips_still_recommends_fail_fast() {
    let dir = temp_test_dir("pg_v1751_waf_403_preserved");
    let service = build_sqlite_service(&dir);

    for idx in 1..=2 {
        let mut px = UpstreamProxy::parse(
            &format!("http://u:p@198.51.100.{idx}:8080"),
            None,
            Some("US"),
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse static proxy");
        px.pool_name = Some("static_ip".to_string());
        service.add_proxy(px).expect("add static proxy");
    }

    let r1 = parse_resp_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": json!({
                "id": "198.51.100.1:8080:u",
                "provider": "muse",
                "session_id": "worker-1",
                "success": false,
                "status_code": 403,
                "reason": "Cloudflare WAF JA4 fingerprint blocked"
            }).to_string()
        }),
        &service,
    ));
    assert_eq!(r1["fail_fast_recommended"], false);

    let r2 = parse_resp_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": json!({
                "id": "198.51.100.2:8080:u",
                "provider": "muse",
                "session_id": "worker-1",
                "success": false,
                "status_code": 403,
                "reason": "Cloudflare WAF JA4 fingerprint blocked"
            }).to_string()
        }),
        &service,
    ));
    assert_eq!(r2["fail_fast_recommended"], true);
    assert_eq!(r2["retry_recommended"], false);

    let _ = std::fs::remove_dir_all(&dir);
}
