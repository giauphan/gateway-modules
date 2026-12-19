//! Strict Unit, Validation & Live `rustls` X.509 Handshake Tests for `proxy-guard v1.72.3+` / `v1.73.1`:
//! Raw-IP `https://` Proxy TLS SNI Value Object (`TlsSniHostname`), DNS-Cert Provider Validation Guard,
//! Suggested SAN Extraction, Instant First-Failure Global Quarantine, and `:3128` Auto-Bridging.

use proxy_guard::domain::{
    extract_suggested_san_hostname_from_tls_error, format_tls_handshake_error,
    is_permanent_tls_cert_error, normalize_and_validate_tls_sni, ProxyRotationStrategy,
    ProxySelectionQuery, TlsSniHostname, UpstreamProxy, UpstreamProxyUpdate,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::mcp::handle_mcp_tool_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::upstream_pool::{
    idle_prewarmed_socket_count, prewarm_proxy_socket_now,
};
use proxy_guard::proxy_server::upstream_stream::register_test_root_ca_der;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::{FileStorageAdapter, GatewaySqliteStorage};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Static ECDSA P-256 test Root CA + Leaf certificate (`CN=us-west-084.totallyacdn.com`,
// `SAN=DNS:sea-290-ike.totallyacdn.com, DNS:us-west-084.totallyacdn.com`, NO IP SAN).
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

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "proxy_guard_v1_72_3_{tag}_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn build_sqlite_service(db_path: &std::path::Path) -> Arc<ProxyGuardService> {
    let base_dir = db_path.parent().expect("db parent dir");
    let storage =
        Arc::new(GatewaySqliteStorage::open(db_path, base_dir).expect("open sqlite storage"));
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

fn parse_body(resp: &Value) -> Value {
    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0);
    let body_str = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    let mut parsed: Value = serde_json::from_str(body_str).unwrap_or_else(|_| json!({}));
    if let Some(obj) = parsed.as_object_mut() {
        obj.insert("_http_status".to_string(), json!(status));
    }
    parsed
}

fn record_observed_sni(snis: &Mutex<Vec<Option<String>>>, conn: &ServerConnection) {
    if let Ok(mut guard) = snis.lock() {
        guard.push(conn.server_name().map(str::to_string));
    }
}

fn write_json_200(tls: &mut StreamOwned<ServerConnection, TcpStream>, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tls.write_all(resp.as_bytes());
    let _ = tls.flush();
}

fn serve_mock_tls_client(
    mut tcp: TcpStream,
    cfg: Arc<ServerConfig>,
    snis: Arc<Mutex<Vec<Option<String>>>>,
) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
    let Ok(mut conn) = ServerConnection::new(cfg) else {
        return;
    };
    while conn.is_handshaking() {
        if conn.complete_io(&mut tcp).is_err() {
            record_observed_sni(&snis, &conn);
            return;
        }
    }
    record_observed_sni(&snis, &conn);

    let mut tls = StreamOwned::new(conn, tcp);
    let mut req_buf = [0u8; 4096];
    let Ok(n) = tls.read(&mut req_buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req_str = String::from_utf8_lossy(&req_buf[..n]);
    if req_str.lines().next().unwrap_or("").starts_with("CONNECT ") {
        let _ = tls.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        let _ = tls.flush();
        let mut inner = [0u8; 2048];
        if tls.read(&mut inner).unwrap_or(0) > 0 {
            write_json_200(
                &mut tls,
                "{\"ip\":\"198.44.131.188\",\"via\":\"tls-sni-connect\"}",
            );
        }
    } else {
        write_json_200(
            &mut tls,
            "{\"ip\":\"198.44.131.188\",\"via\":\"tls-sni-http\"}",
        );
    }
}

fn run_mock_tls_accept_loop(
    listener: TcpListener,
    server_cfg: Arc<ServerConfig>,
    stop: Arc<AtomicBool>,
    observed_snis: Arc<Mutex<Vec<Option<String>>>>,
    handshake_attempts: Arc<AtomicUsize>,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((tcp, _)) => {
                handshake_attempts.fetch_add(1, Ordering::Relaxed);
                let cfg = Arc::clone(&server_cfg);
                let snis = Arc::clone(&observed_snis);
                thread::spawn(move || serve_mock_tls_client(tcp, cfg, snis));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

struct MockTlsHttpsProxy {
    port: u16,
    stop: Arc<AtomicBool>,
    observed_snis: Arc<Mutex<Vec<Option<String>>>>,
    handshake_attempts: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockTlsHttpsProxy {
    fn spawn() -> Self {
        register_test_root_ca_der(TEST_CA_DER.to_vec());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cert = CertificateDer::from(TEST_LEAF_DER.to_vec());
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(TEST_KEY_DER.to_vec()));
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("single cert"),
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock tls proxy");
        let port = listener.local_addr().expect("local addr").port();
        listener.set_nonblocking(true).expect("nonblocking");

        let stop = Arc::new(AtomicBool::new(false));
        let observed_snis = Arc::new(Mutex::new(Vec::new()));
        let handshake_attempts = Arc::new(AtomicUsize::new(0));

        let stop_clone = Arc::clone(&stop);
        let snis_clone = Arc::clone(&observed_snis);
        let attempts_clone = Arc::clone(&handshake_attempts);
        let handle = thread::spawn(move || {
            run_mock_tls_accept_loop(listener, server_cfg, stop_clone, snis_clone, attempts_clone);
        });

        Self {
            port,
            stop,
            observed_snis,
            handshake_attempts,
            handle: Some(handle),
        }
    }
}

impl Drop for MockTlsHttpsProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn test_tls_sni_url_json_update_parsing_validation_and_storage_roundtrip() {
    // 0. Domain Value Object TlsSniHostname ("Parse, Don't Validate", including serde Deserialize)
    let vo = TlsSniHostname::parse("US-West-084.TotallyACDN.com.").expect("valid TlsSniHostname");
    assert_eq!(vo.as_str(), "us-west-084.totallyacdn.com");
    assert_eq!(vo.to_string(), "us-west-084.totallyacdn.com");
    assert!(TlsSniHostname::try_from("198.54.131.211").is_err());
    let deser_vo: TlsSniHostname =
        serde_json::from_str("\"  Edge-01.TotallyACDN.com. \"").expect("deser normalized");
    assert_eq!(deser_vo.as_str(), "edge-01.totallyacdn.com");
    assert!(serde_json::from_str::<TlsSniHostname>("\"198.54.131.211\"").is_err());

    // 1. Raw-IP HTTPS proxy with ?sni= infers country ("US" / "CA") and region ("NA") automatically
    let px_us = UpstreamProxy::parse(
        "https://asffo4al-3uw2r7x:secret@198.54.131.211:443?sni=us-west-084.totallyacdn.com",
        None,
        None,
        Some(vec!["Windscribe".to_string(), "static_ip".to_string()]),
    )
    .expect("parse raw-ip https with ?sni=");
    assert_eq!(px_us.host, "198.54.131.211");
    assert_eq!(
        px_us.tls_sni.as_deref(),
        Some("us-west-084.totallyacdn.com")
    );
    assert_eq!(px_us.tls_server_name(), "us-west-084.totallyacdn.com");
    assert!(px_us.has_custom_tls_sni());
    assert_eq!(px_us.country.as_deref(), Some("US"));
    assert_eq!(
        px_us.url,
        "https://asffo4al-3uw2r7x:secret@198.54.131.211:443?sni=us-west-084.totallyacdn.com"
    );
    assert_eq!(
        px_us.masked_url(),
        "https://asffo4al-3uw2r7x:***@198.54.131.211:443?sni=us-west-084.totallyacdn.com"
    );
    assert_eq!(
        px_us.pool_line(),
        "https://asffo4al-3uw2r7x:secret@198.54.131.211:443?sni=us-west-084.totallyacdn.com#US"
    );
    px_us.validate_for_persistence().expect("valid persistence");

    // Deserializing UpstreamProxy with non-canonical whitespace/trailing-dot tls_sni normalizes cleanly
    let mut dirty_json = serde_json::to_value(&px_us).expect("to value");
    dirty_json["tls_sni"] = json!("  US-West-084.TotallyACDN.com. ");
    let restored_dirty: UpstreamProxy =
        serde_json::from_value(dirty_json).expect("deserialize dirty tls_sni");
    assert_eq!(
        restored_dirty.tls_sni.as_deref(),
        Some("us-west-084.totallyacdn.com")
    );
    assert_eq!(
        restored_dirty.tls_server_name(),
        "us-west-084.totallyacdn.com"
    );

    // Structured JSON url with ?sni=na1.px.enzonic.com overridden by "tls_sni": null clears stale SNI region
    let cleared_reg = UpstreamProxy::parse_from_json(&json!({
        "url": "https://u:p@93.184.216.34:443?sni=na1.px.enzonic.com",
        "tls_sni": null
    }))
    .expect("parse cleared sni");
    assert_eq!(cleared_reg.tls_sni, None);
    assert_eq!(cleared_reg.region, None);
    assert!(!cleared_reg.region_only);

    let reparsed =
        UpstreamProxy::parse(&px_us.pool_line(), None, None, None).expect("reparse pool_line");
    assert_eq!(reparsed.host, "198.54.131.211");
    assert_eq!(
        reparsed.tls_sni.as_deref(),
        Some("us-west-084.totallyacdn.com")
    );
    assert_eq!(reparsed.country.as_deref(), Some("US"));

    // 2. Raw-IP HTTPS proxy for DNS-certificate-only providers WITHOUT tls_sni is rejected!
    for bad_tag in [
        "Windscribe",
        "totallyacdn-and-proton",
        "Surfshark",
        "NordVPN",
        "ProtonVPN",
        "Enzonic",
        "require_tls_sni",
    ] {
        let err = UpstreamProxy::parse_from_json(&json!({
            "url": "https://asffo4al-3uw2r7x:secret@198.54.131.211:443",
            "country": "US",
            "tags": [bad_tag, "static_ip"]
        }))
        .expect_err("raw-ip DNS-cert provider without tls_sni must fail validation");
        assert!(
            err.contains("requires a hostname or explicit TLS SNI"),
            "unexpected error for tag {bad_tag}: {err}"
        );
    }

    // 3. Invalid tls_sni values (raw IP, port suffix, plain HTTP/SOCKS5) are rejected
    assert!(normalize_and_validate_tls_sni("198.54.131.211").is_err());
    assert!(normalize_and_validate_tls_sni("[2001:db8::1]").is_err());
    assert!(normalize_and_validate_tls_sni("us-west-084.totallyacdn.com:443").is_err());
    assert!(normalize_and_validate_tls_sni("singlelabel").is_err());
    assert!(UpstreamProxy::parse(
        "http://u:p@198.54.131.211:8080?sni=us-west-084.totallyacdn.com",
        None,
        None,
        None
    )
    .is_err());
    assert!(UpstreamProxy::parse(
        "socks5://u:p@198.54.131.211:1080?sni=us-west-084.totallyacdn.com",
        None,
        None,
        None
    )
    .is_err());

    // 4. SAN suggestion extraction, NotValidYet clock-skew exclusion, and 240-char long-SAN preservation
    let real_windscribe_err = "invalid peer certificate: certificate not valid for name \"198.54.131.211\"; certificate is only valid for DnsName(\"sea-290-ike.akakamaized.net\"), DnsName(\"sea-290-ike.totallyacdn.com\"), DnsName(\"us-west-084.akakamaized.net\"), DnsName(\"us-west-084.totallyacdn.com\") or DnsName(\"us-west-084.windscribe.com\")";
    assert!(is_permanent_tls_cert_error(real_windscribe_err));
    assert!(!is_permanent_tls_cert_error(
        "invalid peer certificate: CertificateNotValidYet"
    ));
    assert_eq!(
        extract_suggested_san_hostname_from_tls_error(real_windscribe_err).as_deref(),
        Some("us-west-084.totallyacdn.com")
    );
    let formatted =
        format_tls_handshake_error("198.54.131.211", "198.54.131.211", real_windscribe_err);
    assert!(formatted.contains("?sni=us-west-084.totallyacdn.com"));

    let long_san = format!(
        "{}.{}.{}.example.com",
        "a".repeat(55),
        "b".repeat(55),
        "c".repeat(55)
    );
    let long_err = format!(
        "invalid peer certificate: certificate not valid for name \"198.54.131.211\"; valid for DnsName(\"{long_san}\")"
    );
    let long_formatted = format_tls_handshake_error("198.54.131.211", "198.54.131.211", &long_err);
    let truncated_240: String = long_formatted.chars().take(240).collect();
    assert!(
        truncated_240.contains(&format!("?sni={long_san}")),
        "240-char persisted last_error must retain complete ?sni=, got: {truncated_240}"
    );

    // 5. SQLite & FileStorage persistence + UpstreamProxyUpdate with full URL & port quarantine reset
    let dir = temp_test_dir("storage_sni");
    let db_path = dir.join("gateway.db");
    let svc = build_sqlite_service(&db_path);
    let add_resp = parse_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "protocol": "https",
                "server_address": "95.173.219.1",
                "port": 443,
                "tls_sni": "ca-west-030.totallyacdn.com",
                "account": "asffo4al-3uw2r7x",
                "password": "pw",
                "tags": ["Windscribe", "static_ip"]
            }
        }),
        &svc,
    ));
    assert_eq!(add_resp["_http_status"], 200, "add_resp={add_resp}");
    let pid = add_resp["id"].as_str().expect("id").to_string();

    let svc2 = build_sqlite_service(&db_path);
    let saved = svc2
        .list_proxies()
        .into_iter()
        .find(|p| p.id == pid)
        .expect("saved proxy");
    assert_eq!(saved.country.as_deref(), Some("CA"));
    assert_eq!(
        saved.tls_sni.as_deref(),
        Some("ca-west-030.totallyacdn.com")
    );

    // Quarantine saved proxy on wrong port, then verify updating ONLY port clears quarantine
    svc2.record_proxy_auth_failure_with_reason(&pid, Some("TLS handshake failed on wrong port"));
    let port_patch = UpstreamProxyUpdate::from_json(&json!({
        "id": pid,
        "port": 8443
    }))
    .expect("port patch");
    let port_updated = svc2.update_proxy(port_patch).expect("update port");
    assert_eq!(port_updated.port, 8443);
    assert_eq!(port_updated.quarantined_until_epoch_secs, None);

    // Updating server_address with embedded scheme://host:port strips :443 cleanly and clears redundant tls_sni
    let patch = UpstreamProxyUpdate::from_json(&json!({
        "id": port_updated.id,
        "server_address": "https://ca-west-030.totallyacdn.com:443"
    }))
    .expect("patch");
    let updated = svc2.update_proxy(patch).expect("update host to fqdn");
    assert_eq!(updated.host, "ca-west-030.totallyacdn.com");
    assert_eq!(updated.port, 443);
    assert_eq!(updated.tls_sni, None);

    // /proxies/test rejects non-string tls_sni (HTTP 400) instead of silently ignoring it
    let bad_test = parse_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/test",
            "body": {
                "url": "https://u:p@93.184.216.34:443",
                "tls_sni": 12345
            }
        }),
        &svc2,
    ));
    assert_eq!(bad_test["_http_status"], 400, "bad_test={bad_test}");

    // FileStorageAdapter round-trip
    let file_dir = dir.join("file_state");
    let file_store = FileStorageAdapter::new(&file_dir);
    proxy_guard::ports::ProxyPoolStoragePort::save_proxies(&file_store, &[px_us])
        .expect("save file proxies");
    let file_loaded = proxy_guard::ports::ProxyPoolStoragePort::load_proxies(&file_store);
    assert_eq!(
        file_loaded[0].tls_sni.as_deref(),
        Some("us-west-084.totallyacdn.com")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_live_rustls_raw_ip_https_proxy_sni_override_quarantine_failover_and_bridge() {
    let mock_tls = MockTlsHttpsProxy::spawn();

    let target_listener = TcpListener::bind("127.0.0.1:0").expect("bind target");
    let target_port = target_listener.local_addr().expect("target addr").port();
    thread::spawn(move || {
        for mut s in target_listener.incoming().flatten() {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\ntarget-fallback",
            );
        }
    });

    let backup_listener = TcpListener::bind("127.0.0.1:0").expect("bind backup proxy");
    let backup_port = backup_listener.local_addr().expect("backup addr").port();
    thread::spawn(move || {
        for mut s in backup_listener.incoming().flatten() {
            let mut b = [0u8; 2048];
            let Ok(n) = s.read(&mut b) else {
                continue;
            };
            if String::from_utf8_lossy(&b[..n]).starts_with("CONNECT ") {
                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let mut inner = [0u8; 1024];
                if s.read(&mut inner).unwrap_or(0) > 0 {
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nbackup-tunnel",
                    );
                }
            } else {
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbackup-http",
                );
            }
        }
    });

    let dir = temp_test_dir("live_rustls_sni");
    let svc = build_sqlite_service(&dir.join("gateway.db"));

    let raw_broken = UpstreamProxy::parse(
        &format!("https://u1:p1@127.0.0.1:{}", mock_tls.port),
        Some("raw-no-sni"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse raw broken");
    let raw_id = svc.add_proxy(raw_broken).expect("add raw broken");

    let backup_px = UpstreamProxy::parse(
        &format!("http://u2:p2@127.0.0.1:{backup_port}"),
        Some("backup-clean"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse backup");
    let backup_id = svc.add_proxy(backup_px).expect("add backup");

    let server = ProxyServer::new(0, None, Arc::clone(&svc));
    let (_srv_handle, bound_port) = server.start_background().expect("start :3128 listener");
    let _ = svc.set_proxy_listener_port(bound_port);

    // 1. Live CONNECT request hits raw_broken FIRST, quarantines it globally on 1st failure,
    //    invalidates sticky lease, and fails over transparently to backup_px in the SAME request!
    {
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{bound_port}")).expect("connect :3128");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let auth_b64 =
            proxy_guard::proxy_server::utils::base64_encode(b"static_ip~US~sess1~muse:x");
        let req = format!(
            "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).expect("write connect");
        let mut resp = [0u8; 512];
        let n = client.read(&mut resp).expect("read connect resp");
        let head = String::from_utf8_lossy(&resp[..n]);
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "must fail over seamlessly to backup proxy, got: {head}"
        );
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .expect("write inner");
        let mut body_buf = Vec::new();
        let _ = client.read_to_end(&mut body_buf);
        assert!(
            String::from_utf8_lossy(&body_buf).contains("backup-tunnel"),
            "expected backup-tunnel response"
        );
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let after_fail = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == raw_id)
        .expect("raw_broken in pool");
    assert!(
        after_fail.is_auth_quarantined(now_secs),
        "raw-IP HTTPS proxy with invalid cert SAN must be quarantined globally on 1st failure: {after_fail:?}"
    );
    let last_err = after_fail.last_error.as_deref().unwrap_or("");
    assert!(
        last_err.contains("?sni=us-west-084.totallyacdn.com"),
        "last_error must include extracted SAN remediation hint, got: {last_err}"
    );
    let next_for_other_prov = svc
        .select_proxy(&ProxySelectionQuery {
            country: Some("US".to_string()),
            provider: Some("metaaivm".to_string()),
            ..Default::default()
        })
        .expect("select for metaaivm");
    assert_eq!(next_for_other_prov.id, backup_id);

    // 2. Remove backup_px and fix raw_broken in place by setting `tls_sni`!
    svc.remove_proxy(&backup_id).expect("remove backup");
    let upd_resp = parse_body(&handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/update",
            "body": {
                "id": raw_id,
                "tls_sni": "us-west-084.totallyacdn.com"
            }
        }),
        &svc,
    ));
    assert_eq!(upd_resp["_http_status"], 200, "upd_resp={upd_resp}");

    let fixed_px = svc
        .list_proxies()
        .into_iter()
        .find(|p| p.id == raw_id)
        .expect("fixed proxy");
    assert!(!fixed_px.is_auth_quarantined(now_secs));
    assert_eq!(
        fixed_px.tls_sni.as_deref(),
        Some("us-west-084.totallyacdn.com")
    );

    // 3. GET /proxies/next & MCP get_next_proxy auto-bridge raw-IP HTTPS+SNI proxies through `:3128`!
    let lease_http = parse_body(&handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next",
            "query": { "country": "US", "provider": "muse" }
        }),
        &svc,
    ));
    assert_eq!(lease_http["playwright_tls_sni_bridged"], true);
    assert_eq!(
        lease_http["playwright_config"]["server"],
        format!("http://127.0.0.1:{bound_port}")
    );

    let mcp_lease = handle_mcp_tool_request("get_next_proxy", &json!({ "country": "US" }), &svc);
    let mcp_payload: Value =
        serde_json::from_str(mcp_lease["content"][0]["text"].as_str().expect("mcp text"))
            .expect("mcp json");
    assert_eq!(mcp_payload["playwright_tls_sni_bridged"], true);
    assert_eq!(
        mcp_payload["playwright_config"]["server"],
        format!("http://127.0.0.1:{bound_port}")
    );

    // 4. Pre-warm 1 TLS socket (0-RTT pool) and verify BOTH HTTP forwarding and CONNECT tunneling!
    prewarm_proxy_socket_now(&fixed_px).expect("prewarm TLS socket with custom SNI");
    assert_eq!(idle_prewarmed_socket_count(&fixed_px), 1);

    {
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{bound_port}")).expect("connect :3128 http");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(
                b"GET http://93.184.216.34/ip HTTP/1.1\r\nHost: 93.184.216.34\r\nConnection: close\r\n\r\n",
            )
            .expect("write get");
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("HTTP/1.1 200 OK") && text.contains("tls-sni-http"),
            "HTTP GET over raw-IP HTTPS+SNI upstream failed: {text}"
        );
    }

    {
        let mut client =
            TcpStream::connect(format!("127.0.0.1:{bound_port}")).expect("connect :3128 connect");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(b"CONNECT 93.184.216.34:80 HTTP/1.1\r\nHost: 93.184.216.34:80\r\n\r\n")
            .expect("write connect");
        let mut head_buf = [0u8; 256];
        let n = client.read(&mut head_buf).expect("read connect 200");
        assert!(
            String::from_utf8_lossy(&head_buf[..n]).starts_with("HTTP/1.1 200"),
            "CONNECT over raw-IP HTTPS+SNI failed"
        );
        client
            .write_all(b"GET /ip HTTP/1.1\r\nHost: 93.184.216.34\r\nConnection: close\r\n\r\n")
            .expect("write tunneled get");
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out);
        assert!(
            String::from_utf8_lossy(&out).contains("tls-sni-connect"),
            "tunneled GET over raw-IP HTTPS+SNI failed"
        );
    }

    let probe_res = proxy_guard::proxy_server::probe::probe_upstream_proxy(
        &fixed_px,
        "http://93.184.216.34/ip",
        5,
    )
    .expect("probe execution");
    assert!(probe_res.ok, "probe_res={probe_res:?}");
    assert_eq!(probe_res.exit_ip.as_deref(), Some("198.44.131.188"));

    assert!(mock_tls.handshake_attempts.load(Ordering::Relaxed) >= 4);
    let snis = mock_tls.observed_snis.lock().expect("snis lock").clone();
    assert!(
        snis.contains(&None),
        "initial raw-IP attempt without tls_sni must send no DNS SNI, got: {snis:?}"
    );
    assert!(
        snis.iter()
            .filter(|s| s.as_deref() == Some("us-west-084.totallyacdn.com"))
            .count()
            >= 3,
        "subsequent attempts must send SNI 'us-west-084.totallyacdn.com', got: {snis:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
