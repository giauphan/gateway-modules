//! Integration & Regression Suite for `proxy-guard v1.75.5`:
//! 1. SOCKS5 plain-HTTP port-80 immediate EOF (`"Empty or malformed HTTP response over SOCKS5 proxy"`)
//!    automatically falls back to HTTPS port-443 (`rustls`) and recovers healthy Mihomo Hysteria2 nodes.
//! 2. Application-level workflow rejections (`"Browser returned to unauthenticated login page. Meta session
//!    was not established."`, `"Meta rejected login OTP request..."`) reported via `POST /proxies/report`
//!    (with or without `client_ip`) rotate provider/client leases without globally poisoning healthy
//!    loopback `bridge_resi` (`127.0.0.1:27904` `17822 / 3`) or static proxies (`failure_count == 0`).
//! 3. Genuine transport/SOCKS5/TLS failures on loopback ports still trip the 2-strike `180s` loopback
//!    circuit breaker, AND once `cooldown_until_epoch_secs` expires, half-open recovery automatically
//!    readmits the port instead of starving it behind a single `0`-failure sibling.
//! 4. Mihomo `sync_mihomo_proxies_to_pool` preserves operator `Disabled` (`enabled = false`) state on
//!    unchanged `(id, name)` nodes (`mihomo:韩国 01 [1x]`), and UI badges match `unhealthy_failure_threshold()`.

use proxy_guard::domain::{
    infer_provider_from_error_message, is_proxy_transport_or_gateway_failure,
    ProxyRotationStrategy, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::local_bridge::pool_sync::{sync_mihomo_proxies_to_pool, MihomoPoolSyncRequest};
use proxy_guard::local_bridge::{BridgeRegisterMode, MihomoNodeInfo};
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::probe::probe_upstream_proxy;
use proxy_guard::proxy_server::upstream_stream::register_test_root_ca_der;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Static ECDSA P-256 test Root CA + Leaf certificate (`SAN=DNS:us-west-084.totallyacdn.com`).
const TEST_CA_DER: &[u8] = &[
    48, 130, 1, 169, 48, 130, 1, 79, 160, 3, 2, 1, 2, 2, 20, 0, 146, 156, 94, 126, 60, 233, 104,
    213, 59, 141, 113, 44, 242, 35, 173, 35, 174, 182, 97, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4,
    3, 2, 48, 34, 49, 32, 48, 30, 6, 3, 85, 4, 3, 12, 23, 80, 114, 111, 120, 121, 71, 117, 97, 114,
    100, 32, 84, 101, 115, 116, 32, 82, 111, 111, 116, 32, 67, 65, 48, 30, 23, 13, 50, 54, 49, 50,
    49, 56, 49, 53, 48, 53, 52, 53, 90, 23, 13, 52, 54, 49, 50, 49, 51, 49, 53, 48, 53, 52, 53, 90,
    48, 34, 49, 32, 48, 30, 6, 3, 85, 4, 3, 12, 23, 80, 114, 111, 120, 121, 71, 117, 97, 114, 100,
    32, 84, 101, 115, 116, 32, 82, 111, 111, 116, 32, 67, 65, 48, 89, 48, 19, 6, 7, 42, 134, 72,
    206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 80, 39, 14, 13, 183, 118, 80,
    64, 162, 105, 106, 66, 142, 203, 254, 61, 166, 173, 183, 255, 113, 99, 51, 10, 253, 16, 231,
    48, 145, 66, 221, 231, 34, 150, 50, 217, 139, 158, 4, 104, 123, 249, 43, 109, 237, 124, 100,
    28, 134, 155, 232, 147, 127, 144, 39, 13, 69, 50, 245, 161, 38, 31, 169, 163, 99, 48, 97, 48,
    29, 6, 3, 85, 29, 14, 4, 22, 4, 20, 59, 5, 225, 225, 245, 148, 27, 34, 28, 95, 219, 76, 158,
    189, 98, 82, 94, 0, 230, 111, 48, 31, 6, 3, 85, 29, 35, 4, 24, 48, 22, 128, 20, 59, 5, 225,
    225, 245, 148, 27, 34, 28, 95, 219, 76, 158, 189, 98, 82, 94, 0, 230, 111, 48, 15, 6, 3, 85,
    29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2, 1,
    6, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 72, 0, 48, 69, 2, 32, 81, 137, 123, 112, 95,
    203, 37, 179, 139, 180, 181, 135, 28, 159, 176, 16, 228, 151, 238, 181, 171, 166, 7, 225, 93,
    47, 106, 87, 4, 183, 115, 136, 2, 33, 0, 156, 105, 213, 80, 33, 103, 137, 184, 116, 0, 111, 64,
    201, 252, 140, 150, 180, 120, 51, 121, 64, 231, 138, 0, 5, 96, 194, 131, 148, 143, 165, 179,
];

// Exact bytes matching test_v1_72_3_https_raw_ip_tls_sni.rs
const TEST_CA_EXACT_DER: &[u8] = &[
    48, 130, 1, 169, 48, 130, 1, 79, 160, 3, 2, 1, 2, 2, 20, 0, 146, 156, 94, 126, 60, 233, 104,
    213, 59, 141, 113, 44, 242, 35, 173, 35, 174, 182, 97, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4,
    3, 2, 48, 34, 49, 32, 48, 30, 6, 3, 85, 4, 3, 12, 23, 80, 114, 111, 120, 121, 71, 117, 97, 114,
    100, 32, 84, 101, 115, 116, 32, 82, 111, 111, 116, 32, 67, 65, 48, 30, 23, 13, 50, 54, 49, 50,
    49, 56, 49, 53, 48, 53, 52, 53, 90, 23, 13, 52, 54, 49, 50, 49, 51, 49, 53, 48, 53, 52, 53, 90,
    48, 34, 49, 32, 48, 30, 6, 3, 85, 4, 3, 12, 23, 80, 114, 111, 120, 121, 71, 117, 97, 114, 100,
    32, 84, 101, 115, 116, 32, 82, 111, 111, 116, 32, 67, 65, 48, 89, 48, 19, 6, 7, 42, 134, 72,
    206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 80, 39, 14, 13, 183, 118, 80,
    64, 162, 105, 106, 66, 142, 203, 254, 61, 166, 173, 183, 255, 113, 99, 51, 10, 253, 16, 231,
    48, 145, 66, 221, 231, 185, 34, 150, 50, 217, 139, 158, 4, 104, 123, 249, 43, 109, 237, 124,
    100, 28, 134, 155, 232, 147, 127, 144, 39, 13, 69, 50, 245, 161, 38, 31, 169, 163, 99, 48, 97,
    48, 29, 6, 3, 85, 29, 14, 4, 22, 4, 20, 59, 5, 225, 225, 245, 148, 27, 34, 28, 95, 219, 76,
    158, 189, 98, 82, 94, 0, 230, 111, 48, 31, 6, 3, 85, 29, 35, 4, 24, 48, 22, 128, 20, 59, 5,
    225, 225, 245, 148, 27, 34, 28, 95, 219, 76, 158, 189, 98, 82, 94, 0, 230, 111, 48, 15, 6, 3,
    85, 29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2,
    1, 6, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 72, 0, 48, 69, 2, 32, 81, 137, 123, 112,
    95, 203, 37, 179, 139, 180, 181, 135, 28, 159, 176, 16, 228, 151, 238, 181, 171, 166, 7, 225,
    93, 47, 106, 87, 4, 183, 115, 136, 2, 33, 0, 156, 105, 213, 80, 33, 103, 137, 184, 116, 0, 111,
    64, 201, 252, 140, 150, 180, 120, 51, 121, 64, 231, 138, 0, 5, 96, 194, 131, 148, 143, 165,
    179,
];

const TEST_LEAF_DER: &[u8] = &[
    48, 130, 2, 4, 48, 130, 1, 169, 160, 3, 2, 1, 2, 2, 20, 97, 119, 97, 222, 4, 86, 97, 189, 84,
    107, 108, 17, 208, 250, 215, 86, 8, 51, 50, 227, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2,
    48, 34, 49, 32, 48, 30, 6, 3, 85, 4, 3, 12, 23, 80, 114, 111, 120, 121, 71, 117, 97, 114, 100,
    32, 84, 101, 115, 116, 32, 82, 111, 111, 116, 32, 67, 65, 48, 30, 23, 13, 50, 54, 49, 50, 49,
    56, 49, 53, 48, 53, 52, 53, 90, 23, 13, 52, 54, 49, 50, 49, 51, 49, 53, 48, 53, 52, 53, 90, 48,
    38, 49, 36, 48, 34, 6, 3, 85, 4, 3, 12, 27, 117, 115, 45, 119, 101, 115, 116, 45, 48, 56, 52,
    46, 116, 111, 116, 97, 108, 108, 121, 97, 99, 100, 110, 46, 99, 111, 109, 48, 89, 48, 19, 6, 7,
    42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 114, 186, 20, 59,
    96, 97, 74, 96, 47, 91, 178, 115, 68, 76, 209, 181, 251, 159, 80, 24, 239, 65, 221, 157, 209,
    216, 18, 10, 233, 216, 32, 117, 107, 125, 186, 113, 65, 60, 255, 180, 172, 39, 70, 93, 23, 170,
    252, 180, 27, 50, 93, 149, 161, 191, 151, 170, 89, 29, 162, 172, 167, 77, 153, 91, 163, 129,
    184, 48, 129, 181, 48, 9, 6, 3, 85, 29, 19, 4, 2, 48, 0, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255,
    4, 4, 3, 2, 5, 160, 48, 19, 6, 3, 85, 29, 37, 4, 12, 48, 10, 6, 8, 43, 6, 1, 5, 5, 7, 3, 1, 48,
    67, 6, 3, 85, 29, 17, 4, 60, 48, 58, 130, 27, 115, 101, 97, 45, 50, 57, 48, 45, 105, 107, 101,
    46, 116, 111, 116, 97, 108, 108, 121, 97, 99, 100, 110, 46, 99, 111, 109, 130, 27, 117, 115,
    45, 119, 101, 115, 116, 45, 48, 56, 52, 46, 116, 111, 116, 97, 108, 108, 121, 97, 99, 100, 110,
    46, 99, 111, 109, 48, 29, 6, 3, 85, 29, 14, 4, 22, 4, 20, 238, 184, 123, 178, 42, 20, 162, 46,
    132, 48, 56, 46, 108, 19, 182, 139, 47, 76, 213, 99, 48, 31, 6, 3, 85, 29, 35, 4, 24, 48, 22,
    128, 20, 59, 5, 225, 225, 245, 148, 27, 34, 28, 95, 219, 76, 158, 189, 98, 82, 94, 0, 230, 111,
    48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 73, 0, 48, 70, 2, 33, 0, 217, 166, 146, 244, 4,
    55, 118, 215, 211, 58, 31, 50, 195, 32, 99, 58, 131, 126, 181, 89, 49, 199, 87, 93, 152, 11,
    61, 66, 51, 164, 56, 24, 2, 33, 0, 128, 112, 29, 10, 91, 229, 193, 149, 142, 161, 132, 20, 167,
    58, 40, 39, 54, 133, 65, 202, 22, 39, 203, 129, 97, 132, 87, 39, 37, 117, 189, 215,
];

const TEST_KEY_DER: &[u8] = &[
    48, 119, 2, 1, 1, 4, 32, 211, 199, 49, 60, 139, 104, 84, 0, 206, 225, 136, 164, 115, 232, 241,
    126, 77, 8, 150, 213, 43, 123, 158, 29, 148, 180, 145, 176, 103, 154, 192, 246, 160, 10, 6, 8,
    42, 134, 72, 206, 61, 3, 1, 7, 161, 68, 3, 66, 0, 4, 114, 186, 20, 59, 96, 97, 74, 96, 47, 91,
    178, 115, 68, 76, 209, 181, 251, 159, 80, 24, 239, 65, 221, 157, 209, 216, 18, 10, 233, 216,
    32, 117, 107, 125, 186, 113, 65, 60, 255, 180, 172, 39, 70, 93, 23, 170, 252, 180, 27, 50, 93,
    149, 161, 191, 151, 170, 89, 29, 162, 172, 167, 77, 153, 91,
];

fn temp_test_dir(prefix: &str) -> std::path::PathBuf {
    let _ = TEST_CA_DER;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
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

fn build_test_tls_server_config() -> Arc<ServerConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = CertificateDer::from(TEST_LEAF_DER.to_vec());
    let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(TEST_KEY_DER.to_vec()));
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("single cert");
    Arc::new(cfg)
}

#[test]
fn test_v1755_socks5_plain_http_port80_eof_auto_fallbacks_to_https_port443() {
    register_test_root_ca_der(TEST_CA_EXACT_DER.to_vec());
    let tls_cfg = build_test_tls_server_config();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock mihomo socks5");
    let socks_port = listener.local_addr().expect("addr").port();
    let _ = listener.set_nonblocking(true);

    let stop = Arc::new(AtomicBool::new(false));
    let port80_hits = Arc::new(AtomicUsize::new(0));
    let port443_hits = Arc::new(AtomicUsize::new(0));

    let stop_srv = Arc::clone(&stop);
    let p80_srv = Arc::clone(&port80_hits);
    let p443_srv = Arc::clone(&port443_hits);
    let srv_handle = thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let cfg = Arc::clone(&tls_cfg);
            let p80 = Arc::clone(&p80_srv);
            let p443 = Arc::clone(&p443_srv);
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                let mut greet = [0u8; 3];
                if stream.read_exact(&mut greet).is_err() || greet[0] != 0x05 {
                    return;
                }
                if stream.write_all(&[0x05, 0x00]).is_err() {
                    return;
                }
                let mut hdr = [0u8; 5];
                if stream.read_exact(&mut hdr).is_err() || hdr[1] != 0x01 || hdr[3] != 0x03 {
                    return;
                }
                let host_len = hdr[4] as usize;
                let mut host_and_port = vec![0u8; host_len + 2];
                if stream.read_exact(&mut host_and_port).is_err() {
                    return;
                }
                let target_port =
                    u16::from_be_bytes([host_and_port[host_len], host_and_port[host_len + 1]]);
                // Reply SOCKS5 0x00 immediately (just like Mihomo local `type: mixed` listener)
                if stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .is_err()
                {
                    return;
                }
                let _ = stream.flush();

                if target_port == 80 {
                    p80.fetch_add(1, Ordering::Relaxed);
                    // Simulate Hysteria2 / airport exit dropping plaintext port 80 (0 bytes EOF)
                    let mut req_buf = [0u8; 512];
                    let _ = stream.read(&mut req_buf);
                    return;
                }

                if target_port == 443 {
                    p443.fetch_add(1, Ordering::Relaxed);
                    let Ok(conn) = ServerConnection::new(cfg) else {
                        return;
                    };
                    let mut tls_stream = StreamOwned::new(conn, stream);
                    let mut req_buf = [0u8; 1024];
                    let _ = tls_stream.read(&mut req_buf);
                    let body = r#"{"ip":"192.220.45.40","country":"US"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls_stream.write_all(resp.as_bytes());
                    let _ = tls_stream.flush();
                }
            });
        }
    });

    let proxy = UpstreamProxy::parse(
        &format!("socks5://127.0.0.1:{socks_port}"),
        Some("mihomo:美国高速家宽-01 [3x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
        ]),
    )
    .expect("parse socks5 mihomo proxy");

    // Probe plain-HTTP port 80 target -> MUST automatically fallback to HTTPS :443 and succeed!
    let probe = probe_upstream_proxy(&proxy, "http://us-west-084.totallyacdn.com/?format=json", 4)
        .expect("probe");
    assert!(
        probe.ok,
        "Expected SOCKS5 port-80 EOF to auto-fallback to HTTPS :443 and pass: {probe:?}"
    );
    assert_eq!(probe.http_status, Some(200));
    assert_eq!(probe.exit_ip.as_deref(), Some("192.220.45.40"));
    assert_eq!(probe.exit_country.as_deref(), Some("US"));
    assert_eq!(port80_hits.load(Ordering::Relaxed), 1);
    assert_eq!(port443_hits.load(Ordering::Relaxed), 1);

    // Also verify `/proxies/test` resets a previously `4 Failing` Mihomo node back to `0 Healthy`!
    let dir = temp_test_dir("pg_v1755_socks5_test_recover");
    let svc = build_sqlite_service(&dir);
    let mut poisoned = proxy.clone();
    poisoned.failure_count = 4;
    poisoned.last_error = Some("Empty or malformed HTTP response over SOCKS5 proxy".to_string());
    let pid = svc.add_proxy(poisoned).expect("add poisoned mihomo");

    let test_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test",
            "body": {
                "id": pid,
                "target_url": "http://us-west-084.totallyacdn.com/?format=json",
                "timeout_secs": 4
            }
        }),
        &svc,
    );
    assert_eq!(test_resp["status"], 200);
    let test_body: Value =
        serde_json::from_str(test_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(test_body["status"], "ok");
    assert_eq!(test_body["result"]["ok"], true);
    assert_eq!(test_body["result"]["exit_ip"], "192.220.45.40");

    let refreshed = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == pid)
        .expect("find refreshed");
    assert_eq!(refreshed.failure_count, 0);
    assert!(refreshed.last_error.is_none());

    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v1755_application_workflow_reports_never_globally_kill_healthy_loopback_mihomo_or_static_nodes(
) {
    assert!(!is_proxy_transport_or_gateway_failure(
        None,
        false,
        Some("Browser returned to unauthenticated login page. Meta session was not established.")
    ));
    assert!(!is_proxy_transport_or_gateway_failure(
        None,
        false,
        Some("Meta rejected login OTP request ('We couldn't complete that request. Try again.').")
    ));
    assert!(is_proxy_transport_or_gateway_failure(
        None,
        false,
        Some("SOCKS5 upstream timeout")
    ));
    assert!(is_proxy_transport_or_gateway_failure(
        None,
        false,
        Some("Proxy health check failed: APIRequestContext.get: Client network socket disconnected before secure TLS connection was established")
    ));
    assert_eq!(
        infer_provider_from_error_message(Some(
            "Browser returned to unauthenticated login page. Meta session was not established."
        )),
        Some("muse")
    );

    let dir = temp_test_dir("pg_v1755_app_report_isolation");
    let svc = build_sqlite_service(&dir);

    let mut mihomo_us_1 = UpstreamProxy::parse(
        "socks5://127.0.0.1:27904",
        Some("mihomo:美国高速原生 01 [2x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "resi".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
            "mihomo".to_string(),
            "hysteria2".to_string(),
        ]),
    )
    .expect("parse mihomo 27904");
    mihomo_us_1.pool_name = Some("residential".to_string());
    mihomo_us_1.success_count = 17_822;

    let mut mihomo_us_2 = UpstreamProxy::parse(
        "socks5://127.0.0.1:27909",
        Some("mihomo:美国高速家宽-01 [3x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "resi".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
            "mihomo".to_string(),
            "hysteria2".to_string(),
        ]),
    )
    .expect("parse mihomo 27909");
    mihomo_us_2.pool_name = Some("residential".to_string());
    mihomo_us_2.success_count = 59_913;

    let id_27904 = svc.add_proxy(mihomo_us_1).expect("add 27904");
    let id_27909 = svc.add_proxy(mihomo_us_2).expect("add 27909");

    // 1. Local on-host automation (`automatic-register-muse`, no client_ip header!) reports 3
    //    Meta login workflow rejections on `127.0.0.1:27904`.
    for _ in 0..3 {
        let rep = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/report",
                "body": {
                    "id": id_27904,
                    "provider": "muse",
                    "success": false,
                    "error": "Browser returned to unauthenticated login page. Meta session was not established."
                }
            }),
            &svc,
        );
        assert_eq!(rep["status"], 200);
        let body: Value = serde_json::from_str(rep["body"].as_str().expect("body")).expect("json");
        assert_eq!(body["transport_failure"], false);
        assert_eq!(body["client_scoped"], true);
        assert_eq!(body["provider_scoped"], true);
    }

    // 2. Remote Tailscale/VPS worker (`140.245.103.185`) ALSO reports the same Meta login error:
    let rep_remote = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "headers": { "x-forwarded-for": "140.245.103.185" },
            "body": {
                "id": id_27904,
                "provider": "muse",
                "success": false,
                "reason": "Browser returned to unauthenticated login page. Meta session was not established."
            }
        }),
        &svc,
    );
    assert_eq!(rep_remote["status"], 200);

    // 3. `127.0.0.1:27904` MUST stay globally Healthy (`failure_count == 0`, `cooldown == None`, `last_error == None`)!
    let p_27904 = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == id_27904)
        .expect("find 27904");
    assert_eq!(
        p_27904.failure_count, 0,
        "App-level Meta login workflow rejection must NEVER increment global loopback failure_count"
    );
    assert!(
        p_27904.cooldown_until_epoch_secs.is_none(),
        "App-level Meta login workflow rejection must NEVER trip 180s global loopback circuit breaker"
    );
    assert!(p_27904.last_error.is_none());

    // 4. Meanwhile, `muse` requests automatically rotate to `127.0.0.1:27909` during the 60s provider cooldown,
    //    while a different provider (`sheerid`) can STILL lease `127.0.0.1:27904` immediately!
    let next_muse = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "body": { "pool": "bridge_resi", "country": "US", "provider": "muse" }
        }),
        &svc,
    );
    assert_eq!(next_muse["status"], 200);
    let muse_body: Value =
        serde_json::from_str(next_muse["body"].as_str().expect("body")).expect("json");
    assert_eq!(muse_body["proxy"]["id"], id_27909);

    let next_sheerid = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "body": {
                "pool": "bridge_resi",
                "country": "US",
                "provider": "sheerid",
                "preferred_id": id_27904
            }
        }),
        &svc,
    );
    assert_eq!(next_sheerid["status"], 200);
    let sheerid_body: Value =
        serde_json::from_str(next_sheerid["body"].as_str().expect("body")).expect("json");
    assert_eq!(sheerid_body["proxy"]["id"], id_27904);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v1755_expired_loopback_cooldown_enters_half_open_recovery_and_preserves_disabled_mihomo_nodes(
) {
    let dir = temp_test_dir("pg_v1755_half_open_and_sync");
    let svc = build_sqlite_service(&dir);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_798_000_000);

    // `27910` had 19 failures yesterday and its 180s cooldown has ALREADY expired (`now_secs - 60`),
    // while `27914` has `0` failures. Under round-robin, `27910` MUST NOT be permanently starved!
    let mut recovered_candidate = UpstreamProxy::parse(
        "socks5://127.0.0.1:27910",
        Some("mihomo:美国高速家宽-02 [3x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
        ]),
    )
    .expect("parse 27910");
    recovered_candidate.pool_name = Some("residential".to_string());
    recovered_candidate.failure_count = 19;
    recovered_candidate.cooldown_until_epoch_secs = Some(now_secs.saturating_sub(60));

    let mut sibling_healthy = UpstreamProxy::parse(
        "socks5://127.0.0.1:27914",
        Some("mihomo:美国原生洛杉矶 03 [1x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
        ]),
    )
    .expect("parse 27914");
    sibling_healthy.pool_name = Some("residential".to_string());

    assert!(recovered_candidate.is_healthy_or_half_open(now_secs));
    svc.add_proxy(recovered_candidate).expect("add 27910");
    svc.add_proxy(sibling_healthy).expect("add 27914");

    let mut picked = Vec::new();
    for _ in 0..4 {
        let resp = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "body": {
                    "pool": "bridge_resi",
                    "country": "US",
                    "round_robin": true
                }
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200);
        let body: Value = serde_json::from_str(resp["body"].as_str().expect("body")).expect("json");
        picked.push(body["proxy"]["id"].as_str().expect("id").to_string());
    }
    assert!(
        picked.iter().any(|id| id == "127.0.0.1:27910"),
        "Cooldown-expired loopback node must enter half-open trial rotation instead of permanent starvation, got {picked:?}"
    );

    // Also verify Mihomo pool re-sync preserves `enabled = false` on disabled nodes (`韩国 01 [1x]`)
    let nodes = vec![
        MihomoNodeInfo {
            name: "韩国 01 [1x]".to_string(),
            proxy_type: "hysteria2".to_string(),
            server: "203.0.113.50".to_string(),
            port: 443,
            country: Some("KR".to_string()),
            is_residential: false,
            traffic_multiplier: Some(1.0),
            is_duplicate_ip: false,
            local_listener_port: Some(27903),
        },
        MihomoNodeInfo {
            name: "美国高速原生 01 [2x]".to_string(),
            proxy_type: "hysteria2".to_string(),
            server: "198.51.100.51".to_string(),
            port: 443,
            country: Some("US".to_string()),
            is_residential: true,
            traffic_multiplier: Some(2.0),
            is_duplicate_ip: false,
            local_listener_port: Some(27904),
        },
    ];
    sync_mihomo_proxies_to_pool(
        &svc,
        &MihomoPoolSyncRequest {
            mode: BridgeRegisterMode::PerNode,
            mixed_port: 7890,
            nodes: &nodes,
            pool_name: "residential",
            resi_pool_name: "residential",
            protocol: "socks5",
            switch_to_round_robin: false,
        },
    )
    .expect("initial mihomo sync");

    // Operator disables `127.0.0.1:27903` (`韩国 01 [1x]`)
    let disable_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/update",
            "body": { "id": "127.0.0.1:27903", "enabled": false }
        }),
        &svc,
    );
    assert_eq!(disable_resp["status"], 200);

    // Re-syncing Mihomo MUST keep `127.0.0.1:27903` disabled!
    sync_mihomo_proxies_to_pool(
        &svc,
        &MihomoPoolSyncRequest {
            mode: BridgeRegisterMode::PerNode,
            mixed_port: 7890,
            nodes: &nodes,
            pool_name: "residential",
            resi_pool_name: "residential",
            protocol: "socks5",
            switch_to_round_robin: false,
        },
    )
    .expect("re-sync mihomo");

    let kr_after = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == "127.0.0.1:27903")
        .expect("find kr");
    assert!(
        !kr_after.enabled,
        "Mihomo re-sync must preserve operator Disabled state on unchanged node"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
