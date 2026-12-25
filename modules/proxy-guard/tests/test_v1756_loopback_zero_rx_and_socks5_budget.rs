//! Integration & Regression Suite for `proxy-guard v1.75.6`–`v1.75.7`:
//! 1. SOCKS5 port-`:80` blackhole/hang (`sleep(2200ms)` with `0` bytes — firewall `DROP`, not fast EOF)
//!    preserves the remaining timeout budget for the `https://<host>:443` fallback instead of
//!    double-subtracting `overall_started.elapsed()` down to `100ms`.
//! 2. Dead remote exit nodes behind a local Mihomo SOCKS5 listener (`127.0.0.1:27902` accepting
//!    SOCKS5 `0x00` immediately before failing Hysteria2 auth with `0` bytes on `:80` and `:443`):
//!    - `POST /proxies/test` surfaces an explicit remote-exit-node diagnostic (never `"Empty or
//!      malformed HTTP response over SOCKS5 proxy"`).
//!    - `:3128` `HTTP CONNECT` tunnels through `127.0.0.1:27902` that receive `0` upstream bytes
//!      (`total_tx > 0 && total_rx == 0`) do NOT falsely increment `success_count` or reset
//!      `failure_count` to `0`, and instead trip the 2-strike loopback circuit breaker and fail
//!      over cleanly to healthy sibling nodes.
//! 3. Dashboard HTML + client-side `DASHBOARD_JS` use per-row `data-unhealthy-threshold` (`2` for
//!    loopback bridges, `3` for remote proxies) so clicking `Test` renders `Failing` at `2` fails.
//! 4. (`v1.75.7`) Probing an intentionally `Disabled` proxy (`enabled: false`, e.g. `127.0.0.1:27903`)
//!    via `POST /proxies/test` (`record_health: true`) never mutates `failure_count`, `success_count`,
//!    or `last_error` unless `"force_record_disabled": true`, logs `[Disabled]`, preserves the UI
//!    `Disabled` badge via `isDisabledRow`, and translates Linux `SO_RCVTIMEO` `EAGAIN` (`os error 11`)
//!    during SOCKS5 TLS handshakes into a clear upstream timeout diagnostic.

use proxy_guard::domain::{ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{MetricsPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::probe::probe_upstream_proxy;
use proxy_guard::proxy_server::probe_socks5::clarify_socks5_zero_byte_error;
use proxy_guard::proxy_server::tunnel::handle_https_connect;
use proxy_guard::proxy_server::upstream_stream::register_test_root_ca_der;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use proxy_guard::ui::render_dashboard_html;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
    std::fs::create_dir_all(&p).expect("create temp test dir");
    p
}

fn build_sqlite_service(dir: &std::path::Path) -> Arc<ProxyGuardService> {
    let db_path = dir.join("gateway.db");
    let storage = Arc::new(GatewaySqliteStorage::open(&db_path, dir).expect("open sqlite"));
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

#[allow(deprecated)]
fn build_tls_server_config() -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = CertificateDer::from(TEST_LEAF_DER.to_vec());
    let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(TEST_KEY_DER.to_vec()));
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("single cert"),
    )
}

fn accept_socks5_no_auth(sock: &mut TcpStream) -> Option<u16> {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
    let mut greet = [0u8; 16];
    let n = sock.read(&mut greet).ok()?;
    if n < 3 || greet[0] != 0x05 {
        return None;
    }
    sock.write_all(&[0x05, 0x00]).ok()?;
    sock.flush().ok()?;

    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr).ok()?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        return None;
    }
    match hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            sock.read_exact(&mut ip).ok()?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).ok()?;
            let mut dom = vec![0u8; usize::from(len[0])];
            sock.read_exact(&mut dom).ok()?;
        }
        0x04 => {
            let mut ip6 = [0u8; 16];
            sock.read_exact(&mut ip6).ok()?;
        }
        _ => return None,
    }
    let mut port_buf = [0u8; 2];
    sock.read_exact(&mut port_buf).ok()?;
    let target_port = u16::from_be_bytes(port_buf);
    sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .ok()?;
    sock.flush().ok()?;
    Some(target_port)
}

fn run_single_connect_tunnel(
    svc: &Arc<ProxyGuardService>,
    query: ProxySelectionQuery,
    payload: &[u8],
) -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local connect harness");
    let addr = listener.local_addr().expect("addr");
    let svc_bg = Arc::clone(svc);
    let server_thread = thread::spawn(move || {
        let (mut accepted, _) = listener.accept().expect("accept client");
        handle_https_connect(&mut accepted, "muse.ai:443", &[], &svc_bg, &query, None);
    });

    let mut client = TcpStream::connect(addr).expect("connect harness");
    let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
    let mut hdr_buf = [0u8; 128];
    let n = client.read(&mut hdr_buf).expect("read 200 established");
    let hdr = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(hdr.contains("200 Connection Established"), "hdr={hdr}");

    if !payload.is_empty() {
        let _ = client.write_all(payload);
        let _ = client.flush();
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    if let Ok(rn) = client.read(&mut buf) {
        out.extend_from_slice(&buf[..rn]);
    }
    drop(client);
    let _ = server_thread.join();
    out
}

#[test]
fn test_socks5_port80_timeout_blackhole_still_leaves_budget_for_https_443_fallback() {
    register_test_root_ca_der(TEST_CA_EXACT_DER.to_vec());
    let tls_cfg = build_tls_server_config();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let bg = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let cfg = Arc::clone(&tls_cfg);
                    thread::spawn(move || {
                        let Some(dst_port) = accept_socks5_no_auth(&mut sock) else {
                            return;
                        };
                        if dst_port == 80 {
                            // Simulate firewall DROP / blackhole on port 80 (hangs > first_budget)!
                            let mut req = [0u8; 512];
                            let _ = sock.read(&mut req);
                            thread::sleep(Duration::from_millis(2_200));
                            return;
                        }
                        if dst_port == 443 {
                            // Simulate Hysteria2 QUIC RTT (180ms) that previously failed when
                            // double-subtracting `started.elapsed()` collapsed budget to 100ms!
                            thread::sleep(Duration::from_millis(180));
                            let Ok(conn) = ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = StreamOwned::new(conn, sock);
                            let mut req = [0u8; 1024];
                            let _ = tls.read(&mut req);
                            let body = r#"{"ip":"38.244.10.105"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.flush();
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut proxy = UpstreamProxy::parse(
        &format!("socks5://127.0.0.1:{}", addr.port()),
        Some("residential"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
        ]),
    )
    .expect("parse socks5 proxy");
    proxy.name = "mihomo:美国高速家宽-01 [3x]".to_string();

    let res = probe_upstream_proxy(
        &proxy,
        "http://us-west-084.totallyacdn.com/ip?format=json",
        4,
    )
    .expect("probe should run");
    stop.store(true, Ordering::Relaxed);
    let _ = bg.join();

    assert!(
        res.ok,
        "Port-80 hang must preserve >=2.5s budget for HTTPS :443 fallback; got: {res:?}"
    );
    assert_eq!(res.http_status, Some(200));
    assert_eq!(res.exit_ip.as_deref(), Some("38.244.10.105"));
}

#[test]
fn test_dead_mihomo_loopback_zero_rx_tunnel_never_self_heals_and_reports_clear_probe_error() {
    let dead_listener = TcpListener::bind("127.0.0.1:0").expect("bind dead mihomo");
    let dead_port = dead_listener.local_addr().expect("addr").port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_dead = Arc::clone(&stop);
    let dead_bg = thread::spawn(move || {
        let _ = dead_listener.set_nonblocking(true);
        while !stop_dead.load(Ordering::Relaxed) {
            match dead_listener.accept() {
                Ok((mut sock, _)) => {
                    thread::spawn(move || {
                        if accept_socks5_no_auth(&mut sock).is_some() {
                            let mut buf = [0u8; 512];
                            let _ = sock.read(&mut buf);
                            // Close immediately with 0 upstream bytes!
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let good_listener = TcpListener::bind("127.0.0.1:0").expect("bind good mihomo");
    let good_port = good_listener.local_addr().expect("addr").port();
    let stop_good = Arc::clone(&stop);
    let good_bg = thread::spawn(move || {
        let _ = good_listener.set_nonblocking(true);
        while !stop_good.load(Ordering::Relaxed) {
            match good_listener.accept() {
                Ok((mut sock, _)) => {
                    thread::spawn(move || {
                        if accept_socks5_no_auth(&mut sock).is_some() {
                            let mut buf = [0u8; 512];
                            if sock.read(&mut buf).unwrap_or(0) > 0 {
                                let _ = sock.write_all(b"SERVER_HELLO_OK");
                                let _ = sock.flush();
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let dir = temp_test_dir("pg_v1756_dead_mihomo_zero_rx");
    let svc = build_sqlite_service(&dir);

    let mut dead_proxy = UpstreamProxy::parse(
        &format!("socks5://127.0.0.1:{dead_port}"),
        Some("residential"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
        ]),
    )
    .expect("parse dead proxy");
    dead_proxy.name = "mihomo:美国原生洛杉矶 02 [1x]".to_string();
    dead_proxy.success_count = 47311;
    dead_proxy.failure_count = 1;
    let dead_id = svc.add_proxy(dead_proxy).expect("add dead proxy");

    let mut good_proxy = UpstreamProxy::parse(
        &format!("socks5://127.0.0.1:{good_port}"),
        Some("residential"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
        ]),
    )
    .expect("parse good proxy");
    good_proxy.name = "mihomo:美国高速原生 01 [2x]".to_string();
    let good_id = svc.add_proxy(good_proxy).expect("add good proxy");

    // 1. Verify `POST /proxies/test` against dead Mihomo returns clear remote-exit error
    let test_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test",
            "body": json!({
                "id": dead_id,
                "target_url": "http://us-west-084.totallyacdn.com/ip",
                "timeout_secs": 3,
                "record_health": false
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(test_resp["status"], 200);
    let test_body: Value =
        serde_json::from_str(test_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(test_body["result"]["ok"], false);
    let err_msg = test_body["result"]["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("Upstream exit node behind local SOCKS5 bridge"),
        "Expected clear remote-exit diagnostic, got: {err_msg}"
    );
    assert!(
        !err_msg.contains("Empty or malformed HTTP response"),
        "Must never emit misleading HTTP parser error on 0-byte dead SOCKS5 exit: {err_msg}"
    );

    // 2. Run a CONNECT tunnel pinned to `dead_id` (`preferred_id = Some(dead_id)`) sending ClientHello
    let rx_dead = run_single_connect_tunnel(
        &svc,
        ProxySelectionQuery {
            preferred_id: Some(dead_id.clone()),
            provider: Some("muse".to_string()),
            ..Default::default()
        },
        b"TLS_CLIENT_HELLO_BYTES",
    );
    assert!(rx_dead.is_empty());

    let proxies = svc.list_proxies();
    let dead_after = proxies.iter().find(|p| p.id == dead_id).expect("find dead");
    assert_eq!(
        dead_after.success_count, 47311,
        "0-byte loopback tunnel MUST NOT increment success_count!"
    );
    assert_eq!(
        dead_after.failure_count, 2,
        "0-byte loopback tunnel MUST increment failure_count (1 -> 2) and open circuit breaker!"
    );
    assert!(
        dead_after.cooldown_until_epoch_secs.is_some(),
        "2-strike loopback circuit breaker must set 180s cooldown"
    );

    // Subsequent residential US selection MUST skip `dead_id` and select `good_id`!
    for _ in 0..4 {
        let sel = svc
            .select_proxy(&ProxySelectionQuery {
                pool: Some("residential".to_string()),
                country: Some("US".to_string()),
                provider: Some("muse".to_string()),
                ..Default::default()
            })
            .expect("select healthy US sibling");
        assert_eq!(sel.id, good_id);
    }

    // 3. Healthy tunnel through `good_id` (`total_rx > 0`) DOES increment `success_count`!
    let rx_good = run_single_connect_tunnel(
        &svc,
        ProxySelectionQuery {
            preferred_id: Some(good_id.clone()),
            provider: Some("muse".to_string()),
            ..Default::default()
        },
        b"TLS_CLIENT_HELLO_BYTES",
    );
    assert_eq!(rx_good, b"SERVER_HELLO_OK");

    let good_after = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == good_id)
        .expect("find good");
    assert_eq!(good_after.success_count, 1);
    assert_eq!(good_after.failure_count, 0);

    // 4. Verify UI HTML + embedded JS threshold parity (`data-unhealthy-threshold="2"`)
    let html = render_dashboard_html(&svc);
    assert!(
        html.contains("data-unhealthy-threshold=\"2\""),
        "Loopback row must expose data-unhealthy-threshold=\"2\" to client JS"
    );
    assert!(
        html.contains("tr.dataset.unhealthyThreshold"),
        "DASHBOARD_JS testProxy() must respect per-row data-unhealthy-threshold"
    );
    assert!(
        !html.contains("nextFails >= 3"),
        "DASHBOARD_JS must not hardcode nextFails >= 3"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = dead_bg.join();
    let _ = good_bg.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_disabled_proxy_probe_preserves_disabled_state_and_clarifies_eagain_tls_timeout() {
    let hang_listener = TcpListener::bind("127.0.0.1:0").expect("bind hanging mihomo");
    let hang_port = hang_listener.local_addr().expect("addr").port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let hang_bg = thread::spawn(move || {
        let _ = hang_listener.set_nonblocking(true);
        while !stop_bg.load(Ordering::Relaxed) {
            match hang_listener.accept() {
                Ok((mut sock, _)) => {
                    thread::spawn(move || {
                        if accept_socks5_no_auth(&mut sock).is_some() {
                            let mut buf = [0u8; 512];
                            let _ = sock.read(&mut buf);
                            // Simulate Hysteria2 QUIC blackhole (115.178.34.113:443 context deadline exceeded)
                            // hanging past Linux SO_RCVTIMEO so read() yields EAGAIN (os error 11).
                            thread::sleep(Duration::from_millis(2_400));
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let dir = temp_test_dir("pg_v1757_disabled_probe_isolation");
    let svc = build_sqlite_service(&dir);

    let mut disabled_kr = UpstreamProxy::parse(
        &format!("socks5://127.0.0.1:{hang_port}"),
        Some("residential"),
        Some("KR"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
        ]),
    )
    .expect("parse disabled kr proxy");
    disabled_kr.name = "mihomo:韩国 01 [1x]".to_string();
    disabled_kr.enabled = false;
    disabled_kr.success_count = 2;
    disabled_kr.failure_count = 0;

    // 1. Direct unit check on Linux EAGAIN (`os error 11`) clarification
    let clarified = clarify_socks5_zero_byte_error(
        &disabled_kr,
        "TLS handshake over SOCKS5 tunnel failed: Resource temporarily unavailable (os error 11)",
    )
    .expect("must clarify os error 11");
    assert_eq!(
        clarified,
        "Upstream exit node behind local SOCKS5 bridge timed out during TLS handshake (remote node unreachable or dead)"
    );

    let kr_id = svc.add_proxy(disabled_kr).expect("add disabled kr proxy");

    // 2. Probing a Disabled proxy with default `record_health: true` MUST NOT mutate pool counters!
    let test_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test",
            "body": json!({
                "id": kr_id,
                "target_url": "https://us-west-084.totallyacdn.com/ip",
                "timeout_secs": 1,
                "record_health": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(test_resp["status"], 200);
    let test_body: Value =
        serde_json::from_str(test_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(test_body["result"]["ok"], false);
    let live_err = test_body["result"]["error"].as_str().unwrap_or("");
    assert!(
        live_err.contains("timed out during TLS handshake"),
        "Expected clarified TLS handshake timeout error instead of raw os error 11; got: {live_err}"
    );
    assert!(
        !live_err.contains("os error 11"),
        "Must never leak raw Linux SO_RCVTIMEO os error 11 to UI: {live_err}"
    );

    let kr_after = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == kr_id)
        .expect("find disabled kr");
    assert!(!kr_after.enabled, "Disabled proxy must remain disabled");
    assert_eq!(
        kr_after.success_count, 2,
        "Probing Disabled proxy must not mutate success_count"
    );
    assert_eq!(
        kr_after.failure_count, 0,
        "Probing Disabled proxy must not increment failure_count (prevents 2/0 Disabled -> 2/1 Recovering)"
    );
    assert_eq!(
        kr_after.last_error, None,
        "Probing Disabled proxy must not pollute persisted last_error"
    );

    let logs = svc.get_request_logs(10);
    assert!(
        logs.iter().any(|l| l.action == "Test Failed [Disabled]"),
        "Request log must record 'Test Failed [Disabled]'; logs={logs:?}"
    );

    // 3. Verify UI HTML renders `data-status="disabled"` + `Disabled` badge and JS guards `isDisabledRow`
    let html = render_dashboard_html(&svc);
    assert!(html.contains("data-status=\"disabled\""));
    assert!(html.contains("const isDisabledRow = tr.dataset.status === 'disabled';"));

    // 4. Explicit `"force_record_disabled": true` opt-in still records health when requested
    let forced_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/test",
            "body": json!({
                "id": kr_id,
                "target_url": "https://us-west-084.totallyacdn.com/ip",
                "timeout_secs": 1,
                "record_health": true,
                "force_record_disabled": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(forced_resp["status"], 200);
    let kr_forced = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == kr_id)
        .expect("find forced kr");
    assert_eq!(kr_forced.failure_count, 1);

    stop.store(true, Ordering::Relaxed);
    let _ = hang_bg.join();
    let _ = std::fs::remove_dir_all(&dir);
}
