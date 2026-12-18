//! Integration & Unit Tests for `proxy-guard v1.73.0`:
//! 1. Zero-Hardcode Mihomo (Clash Meta / Hysteria2) & Gost Local Rotating Proxy Bridges.
//! 2. Raw-IP `https://` Upstream Proxy WebPKI TLS Certificate DNS-SAN Verification & `:3128` Auto-Bridging.

use flate2::write::DeflateEncoder;
use flate2::Compression;
use proxy_guard::domain::ProxyRotationStrategy;
use proxy_guard::handlers::handle_request;
use proxy_guard::local_bridge::clash_yaml::{optimize_mihomo_yaml, MihomoYamlOptions};
use proxy_guard::local_bridge::gost_yaml::parse_and_harden_gost_yaml;
use proxy_guard::local_bridge::mask_subscription_url;
use proxy_guard::local_bridge::process::validate_executable_binary;
use proxy_guard::local_bridge::sub_fetcher::extract_mihomo_zip_archive;
use proxy_guard::ports::{
    MetricsStoragePort, ProxyPoolManagementPort, ProxyPoolStoragePort, RuleRepositoryPort,
};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::proxy_tls_verifier::extract_verifiable_dns_server_name;
use proxy_guard::proxy_server::upstream_stream::UpstreamStream;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("pg_v1730_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn make_test_service(base_dir: &Path) -> ProxyGuardService {
    let storage = Arc::new(FileStorageAdapter::new(base_dir));
    let rule_repo: Arc<dyn RuleRepositoryPort> = Arc::clone(&storage) as _;
    let metrics_repo: Arc<dyn MetricsStoragePort> = Arc::clone(&storage) as _;
    let pool_storage: Arc<dyn ProxyPoolStoragePort> = storage;
    let pool = Arc::new(ProxyPool::new(
        pool_storage,
        ProxyRotationStrategy::RoundRobin,
    ));
    let svc =
        ProxyGuardService::new(rule_repo, metrics_repo, pool, 3.5).with_bridge_state_dir(base_dir);
    svc.set_runtime_proxy_listener_port(3128);
    svc
}

fn free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local_addr")
        .port()
}

/// Builds a minimal valid PKZIP buffer containing `(entry_name, method, raw_bytes)` items.
fn build_test_zip(entries: &[(&str, u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for &(name, method, data) in entries {
        let comp: Vec<u8> = if method == 8 {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).expect("deflate write");
            enc.finish().expect("deflate finish")
        } else {
            data.to_vec()
        };
        let lfh_offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&comp);

        cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn test_v1730_zero_hardcode_clash_yaml_optimizer_round_robin_dedup_and_country_inference() {
    let raw_yaml = r#"
"mixed-port": 7899
"allow-lan": true
"mode": "rule"
"dns":
  "enable": true
  "listen": "0.0.0.0:53"
"proxies":
  - "name": "美国原生洛杉矶 02 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.11"
    "port": 443
    "password": "synthetic_test_token"
  - "name": "日本-东京 01 [1x]"
    "type": "hysteria2"
    "server": "203.0.113.21"
    "port": 443
    "password": "synthetic_test_token"
  - "name": "日本-东京 02 [1x]"
    "type": "hysteria2"
    "server": "203.0.113.21"
    "port": 443
    "password": "synthetic_test_token"
  - "name": "新加坡-西北区 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.31"
    "port": 443
    "password": "synthetic_test_token"
  - "name": "韩国 01 [1x]"
    "type": "hysteria2"
    "server": "203.0.113.41"
    "port": 443
    "password": "synthetic_test_token"
  - "name": "韩国 02 [1x]"
    "type": "hysteria2"
    "server": "203.0.113.41"
    "port": 443
    "password": "synthetic_test_token"
  - "name": "英国-伦敦 01 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.51"
    "port": 443
  - "name": "德国 01 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.61"
    "port": 443
  - "name": "法国 01 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.71"
    "port": 443
  - "name": "法国 02 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.71"
    "port": 443
  - "name": "中国香港 [1x]"
    "type": "hysteria2"
    "server": "203.0.113.81"
    "port": 443
"proxy-groups":
  - "name": "节点选择"
    "type": "select"
    "proxies":
      - "美国原生洛杉矶 02 [1x]"
      - "日本-东京 01 [1x]"
      - "日本-东京 02 [1x]"
      - "新加坡-西北区 [1x]"
      - "韩国 01 [1x]"
      - "韩国 02 [1x]"
      - "英国-伦敦 01 [1x]"
      - "德国 01 [1x]"
      - "法国 01 [1x]"
      - "法国 02 [1x]"
      - "中国香港 [1x]"
"#;

    let mut reserved = HashSet::new();
    reserved.insert(27902);
    let opts = MihomoYamlOptions {
        mixed_port: 7890,
        deduplicate_by_ip: true,
        round_robin_group: true,
        target_group_name: None,
        per_node_base_port: Some(27901),
        reserved_ports: reserved,
    };

    let rep = optimize_mihomo_yaml(raw_yaml, &opts).expect("optimize_mihomo_yaml");
    assert_eq!(rep.total_nodes_parsed, 11);
    assert_eq!(rep.unique_nodes_count, 8);
    assert_eq!(rep.duplicate_nodes_removed.len(), 3);
    assert_eq!(rep.primary_group_converted.as_deref(), Some("节点选择"));
    assert!(rep.optimized_yaml.contains("\"mixed-port\": 7890"));
    assert!(rep.optimized_yaml.contains("\"allow-lan\": false"));
    assert!(rep
        .optimized_yaml
        .contains("\"bind-address\": \"127.0.0.1\""));
    assert!(rep
        .optimized_yaml
        .contains("\"listen\": \"127.0.0.1:1053\""));
    assert!(rep.optimized_yaml.contains("\"type\": \"load-balance\""));
    assert!(rep.optimized_yaml.contains("\"strategy\": \"round-robin\""));
    assert!(!rep.optimized_yaml.contains("- \"日本-东京 02 [1x]\""));
    assert!(!rep.optimized_yaml.contains("- \"韩国 02 [1x]\""));
    assert!(!rep.optimized_yaml.contains("- \"法国 02 [1x]\""));

    let countries: Vec<Option<&str>> = rep
        .nodes
        .iter()
        .filter(|n| !n.is_duplicate_ip)
        .map(|n| n.country.as_deref())
        .collect();
    assert_eq!(
        countries,
        vec![
            Some("US"),
            Some("JP"),
            Some("SG"),
            Some("KR"),
            Some("GB"),
            Some("DE"),
            Some("FR"),
            Some("HK"),
        ]
    );

    let assigned_ports: Vec<u16> = rep
        .nodes
        .iter()
        .filter_map(|n| n.local_listener_port)
        .collect();
    assert_eq!(assigned_ports.len(), 8);
    assert!(!assigned_ports.contains(&27902));
    assert_eq!(assigned_ports[0], 27901);
    assert_eq!(assigned_ports[1], 27903);

    let rep2 = optimize_mihomo_yaml(&rep.optimized_yaml, &opts).expect("re-optimize idempotent");
    assert_eq!(rep2.unique_nodes_count, 8);
    assert_eq!(
        rep2.optimized_yaml.matches("listeners:").count(),
        1,
        "Managed listeners block must remain single & idempotent"
    );

    let (hardened_gost, gsum) = parse_and_harden_gost_yaml(
        "services:\n  - name: s0\n    addr: \":1080\"\nchains:\n  - name: c0\n    hops:\n      - name: h0\n        nodes:\n          - name: n1\n            addr: 198.51.100.1:443\n          - name: n2\n            addr: 198.51.100.2:443\n",
        None,
    )
    .expect("harden gost");
    assert!(hardened_gost.contains("addr: \"127.0.0.1:1080\""));
    assert_eq!(gsum.listen_port, 1080);
    assert_eq!(gsum.upstream_nodes_count, 2);
    assert_eq!(
        mask_subscription_url("https://www.lmjg.cc/sub/secret-token-xyz?clash=1"),
        "https://www.lmjg.cc/***?clash=1"
    );
}

#[test]
fn test_v1730_zip_extractor_unpacks_rules_skips_binaries_and_blocks_zip_slip() {
    let dir = temp_test_dir("zip");
    let cfg_bytes =
        b"proxies:\n  - { name: 'US-01', type: hysteria2, server: 198.51.100.9, port: 443 }\n";
    let zip_bytes = build_test_zip(&[
        ("mihomo/config.yaml", 8, cfg_bytes),
        (
            "mihomo/clash-rules/direct.txt",
            8,
            b"payload:\n  - '+.google.com'\n",
        ),
        ("mihomo/mihomo", 0, b"\x7fELF_UNTRUSTED_BINARY"),
        ("mihomo/../../evil_escape.txt", 0, b"pwned"),
    ]);

    let dest = dir.join("extracted");
    let extracted_cfg = extract_mihomo_zip_archive(&zip_bytes, &dest)
        .expect("extract zip")
        .expect("config.yaml present");
    assert!(extracted_cfg.contains("US-01"));
    assert!(dest.join("clash-rules").join("direct.txt").is_file());
    assert!(
        !dest.join("mihomo").exists(),
        "Untrusted binary inside zip must never be extracted"
    );
    assert!(
        !dir.join("evil_escape.txt").exists(),
        "Zip-Slip parent traversal entry must be blocked"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1730_elf_architecture_validator_rejects_foreign_arch_binary() {
    let dir = temp_test_dir("elf");
    let bad_bin = dir.join("mihomo_wrong_arch");
    let foreign_machine: u16 = if cfg!(target_arch = "aarch64") {
        62 // x86_64 ELF on aarch64 host
    } else {
        183 // aarch64 ELF on x86_64 host
    };
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2;
    elf[5] = 1;
    elf[18..20].copy_from_slice(&foreign_machine.to_le_bytes());
    fs::write(&bad_bin, &elf).expect("write fake elf");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let err = validate_executable_binary(&bad_bin).expect_err("must reject wrong-arch ELF");
    assert!(
        err.contains("incompatible with host architecture"),
        "Unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1730_http_and_mcp_mihomo_gost_daemon_lifecycle_pool_sync_and_3x_rotation() {
    let dir = temp_test_dir("e2e");
    let service = make_test_service(&dir);

    let seed_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": {
                "url": "http://u_seed:p_seed@pr.oxylabs.io:7777",
                "pool_name": "residential",
                "country": "US",
                "tags": ["residential"]
            }
        }),
        &service,
    );
    assert_eq!(seed_resp["status"], 200);

    let loop_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/bridges/mihomo/apply",
            "body": {
                "external_only": true,
                "mixed_port": 3128
            }
        }),
        &service,
    );
    assert_eq!(loop_resp["status"], 400);
    assert!(loop_resp["body"]
        .as_str()
        .unwrap_or("")
        .contains("self-loop"));

    let mock_mihomo = dir.join("mock_mihomo.py");
    let script = r#"#!/usr/bin/env python3
import re, socket, sys, threading

cfg_path = sys.argv[sys.argv.index("-f") + 1]
txt = open(cfg_path, "r", encoding="utf-8").read()
m = re.search(r'"?mixed-port"?:\s*(\d+)', txt)
port = int(m.group(1)) if m else 17890
ips = ["217.217.88.46", "38.189.48.78", "115.178.34.113"]
counter = [0]
lock = threading.Lock()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(32)

def handle(conn):
    try:
        greeting = conn.recv(64)
        if not greeting:
            return
        conn.sendall(b"\x05\x00")
        req = conn.recv(256)
        if not req:
            return
        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        _ = conn.recv(1024)
        with lock:
            ip = ips[counter[0] % len(ips)]
            counter[0] += 1
        body = (ip + "\n").encode()
        resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
        conn.sendall(resp)
    finally:
        conn.close()

while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"#;
    fs::write(&mock_mihomo, script).expect("write mock_mihomo.py");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mock_mihomo, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let mixed_port = free_loopback_port();
    let base_port = free_loopback_port();
    let sample_yaml = r#"
"mixed-port": 7890
"proxies":
  - "name": "美国原生洛杉矶 02 [1x]"
    "type": "hysteria2"
    "server": "38.189.48.78"
    "port": 443
    "password": "test_placeholder"
  - "name": "日本-东京 01 [1x]"
    "type": "hysteria2"
    "server": "217.217.88.46"
    "port": 443
    "password": "test_placeholder"
  - "name": "日本-东京 02 [1x]"
    "type": "hysteria2"
    "server": "217.217.88.46"
    "port": 443
    "password": "test_placeholder"
  - "name": "韩国 01 [1x]"
    "type": "hysteria2"
    "server": "115.178.34.113"
    "port": 443
    "password": "test_placeholder"
"proxy-groups":
  - "name": "节点选择"
    "type": "select"
    "proxies":
      - "美国原生洛杉矶 02 [1x]"
      - "日本-东京 01 [1x]"
      - "日本-东京 02 [1x]"
      - "韩国 01 [1x]"
"#;
    let zip_bytes = build_test_zip(&[("mihomo/config.yaml", 8, sample_yaml.as_bytes())]);
    let zip_b64 = proxy_guard::proxy_server::utils::base64_encode(&zip_bytes);

    let apply_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/bridges/mihomo/apply",
            "body": {
                "zip_base64": zip_b64,
                "work_dir": dir.join("mihomo_rt").to_string_lossy(),
                "bin_path": mock_mihomo.to_string_lossy(),
                "mixed_port": mixed_port,
                "per_node_base_port": base_port,
                "register_mode": "both",
                "pool_name": "static_ip",
                "start_daemon": true
            }
        }),
        &service,
    );
    assert_eq!(
        apply_resp["status"], 200,
        "apply failed: {}",
        apply_resp["body"]
    );
    let apply_body: Value = serde_json::from_str(apply_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(apply_body["port_listening"], true);
    assert_eq!(apply_body["yaml_optimization"]["unique_nodes_count"], 3);
    assert_eq!(
        apply_body["pool_sync"]["added_or_updated_ids"]
            .as_array()
            .unwrap()
            .len(),
        4,
        "3 unique country nodes + 1 rotating mixed-port"
    );

    let mcp_rot = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__manage_local_bridge",
                "arguments": {
                    "action": "test_rotation",
                    "bridge": "mihomo",
                    "port": mixed_port,
                    "samples": 3,
                    "target_url": "http://93.184.216.34/checkip"
                }
            }
        }),
        &service,
    );
    assert_eq!(mcp_rot["status"], 200);
    let mcp_outer: Value = serde_json::from_str(mcp_rot["body"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_outer["isError"], false, "MCP error: {mcp_outer}");
    let mcp_inner: Value =
        serde_json::from_str(mcp_outer["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_inner["report"]["rotating_confirmed"], true);
    assert_eq!(
        mcp_inner["report"]["unique_exit_ips"],
        json!(["217.217.88.46", "38.189.48.78", "115.178.34.113"])
    );

    let ui_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/ui" }),
        &service,
    );
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap();
    assert!(html.contains("Mihomo (Clash Meta / Hysteria2) &amp; Gost Local Rotating Bridges"));
    assert!(html.contains(&format!("Running (:{mixed_port})")));

    let gost_port = free_loopback_port();
    let gost_apply = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/bridges/gost/apply",
            "body": { "external_only": true, "port": gost_port }
        }),
        &service,
    );
    assert_eq!(gost_apply["status"], 200);
    assert_eq!(service.list_proxies().len(), 6);

    let stop_gost = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/bridges/gost/stop",
            "body": { "remove_from_pool": true }
        }),
        &service,
    );
    assert_eq!(stop_gost["status"], 200);

    let stop_mihomo = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/bridges/mihomo/stop",
            "body": { "remove_from_pool": true }
        }),
        &service,
    );
    assert_eq!(stop_mihomo["status"], 200);
    let remaining = service.list_proxies();
    assert_eq!(
        remaining.len(),
        1,
        "Unrelated residential proxy must remain untouched"
    );
    assert_eq!(remaining[0].host, "pr.oxylabs.io");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1730_raw_ip_https_proxy_tls_verifier_dns_san_parser() {
    assert_eq!(
        extract_verifiable_dns_server_name("DnsName(\"us-west-084.windscribe.com\")"),
        Some(ServerName::try_from("us-west-084.windscribe.com".to_string()).unwrap())
    );
    assert_eq!(
        extract_verifiable_dns_server_name("DnsName(\"*.totallyacdn.com\")"),
        Some(ServerName::try_from("proxy.totallyacdn.com".to_string()).unwrap())
    );
    assert_eq!(
        extract_verifiable_dns_server_name("WildcardDnsName(\"*.windscribe.com\")"),
        Some(ServerName::try_from("proxy.windscribe.com".to_string()).unwrap())
    );
    assert_eq!(
        extract_verifiable_dns_server_name("IpAddress(198.54.131.211)"),
        None
    );
    assert_eq!(extract_verifiable_dns_server_name("198.54.131.211"), None);
    assert_eq!(extract_verifiable_dns_server_name(""), None);
}

fn run_openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawn openssl");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn spawn_single_shot_tls_echo_server(
    cert_der: Vec<u8>,
    key_pkcs8_der: Vec<u8>,
    expected_handshakes: usize,
) -> (u16, thread::JoinHandle<()>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("server protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der)),
        )
        .expect("server single cert");
    let server_cfg = Arc::new(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls server");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = thread::spawn(move || {
        for _ in 0..expected_handshakes {
            let Ok((tcp, _)) = listener.accept() else {
                break;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let Ok(conn) = ServerConnection::new(Arc::clone(&server_cfg)) else {
                continue;
            };
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 64];
            if let Ok(n) = tls.read(&mut buf) {
                if n > 0 && &buf[..n] == b"PING" {
                    let _ = tls.write_all(b"PONG");
                    let _ = tls.flush();
                }
            }
        }
    });
    (port, handle)
}

#[test]
fn test_v1730_raw_ip_https_proxy_loopback_tls13_accepts_trusted_dns_san_and_rejects_untrusted_or_wrong_dns(
) {
    let dir = temp_test_dir("tls");
    fs::write(
        dir.join("san.cnf"),
        "subjectAltName=DNS:us-west-084.windscribe.com,DNS:*.totallyacdn.com\n",
    )
    .expect("write san.cnf");

    run_openssl(
        &dir,
        &[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            "ca.key.pem",
        ],
    );
    run_openssl(
        &dir,
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "ca.key.pem",
            "-subj",
            "/CN=ProxyGuardTestRootCA",
            "-days",
            "7",
            "-out",
            "ca.pem",
        ],
    );
    run_openssl(
        &dir,
        &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
    );

    run_openssl(
        &dir,
        &[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            "leaf.ec.pem",
        ],
    );
    run_openssl(
        &dir,
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "leaf.ec.pem",
            "-outform",
            "DER",
            "-out",
            "leaf.key.der",
        ],
    );
    run_openssl(
        &dir,
        &[
            "req",
            "-new",
            "-key",
            "leaf.ec.pem",
            "-subj",
            "/CN=us-west-084.windscribe.com",
            "-out",
            "leaf.csr",
        ],
    );
    run_openssl(
        &dir,
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key.pem",
            "-CAcreateserial",
            "-days",
            "7",
            "-extfile",
            "san.cnf",
            "-outform",
            "DER",
            "-out",
            "leaf.der",
        ],
    );

    run_openssl(
        &dir,
        &[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            "untrusted.ec.pem",
        ],
    );
    run_openssl(
        &dir,
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "untrusted.ec.pem",
            "-outform",
            "DER",
            "-out",
            "untrusted.key.der",
        ],
    );
    run_openssl(
        &dir,
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "untrusted.ec.pem",
            "-subj",
            "/CN=us-west-084.windscribe.com",
            "-days",
            "7",
            "-outform",
            "DER",
            "-out",
            "untrusted.der",
        ],
    );

    let ca_der = fs::read(dir.join("ca.der")).expect("read ca.der");
    let leaf_der = fs::read(dir.join("leaf.der")).expect("read leaf.der");
    let leaf_key = fs::read(dir.join("leaf.key.der")).expect("read leaf.key.der");
    let untrusted_der = fs::read(dir.join("untrusted.der")).expect("read untrusted.der");
    let untrusted_key = fs::read(dir.join("untrusted.key.der")).expect("read untrusted.key.der");

    let mut root_store = RootCertStore::empty();
    root_store
        .add(CertificateDer::from(ca_der))
        .expect("add trusted test root CA");
    let roots = Arc::new(root_store);

    let (trusted_port, trusted_srv) = spawn_single_shot_tls_echo_server(leaf_der, leaf_key, 2);

    // 1. Raw-IP connection (127.0.0.1) to CA-trusted DNS-only SAN cert MUST succeed.
    let tcp_ok = TcpStream::connect(("127.0.0.1", trusted_port)).expect("connect trusted");
    let mut proxy_tls =
        UpstreamStream::connect_proxy_tls_with_roots(tcp_ok, "127.0.0.1", Arc::clone(&roots))
            .expect("raw-IP HTTPS proxy with CA-trusted DNS SAN must pass TLS handshake");
    proxy_tls.write_all(b"PING").expect("write PING");
    proxy_tls.flush().expect("flush PING");
    let mut pong = [0u8; 4];
    proxy_tls.read_exact(&mut pong).expect("read PONG");
    assert_eq!(&pong, b"PONG");

    // 2. Wrong DNS hostname connection to the same cert MUST still fail strict RFC 6125 matching.
    let tcp_wrong_dns = TcpStream::connect(("127.0.0.1", trusted_port)).expect("connect wrong dns");
    let wrong_dns_err = match UpstreamStream::connect_proxy_tls_with_roots(
        tcp_wrong_dns,
        "wrong-host.example.com",
        Arc::clone(&roots),
    ) {
        Ok(_) => panic!("mismatched DNS hostname must still be rejected"),
        Err(e) => e,
    };
    assert!(
        wrong_dns_err.contains("not valid for name"),
        "Expected hostname mismatch error, got: {wrong_dns_err}"
    );
    let _ = trusted_srv.join();

    // 3. Untrusted self-signed cert on raw-IP (127.0.0.1) MUST fail Root CA verification.
    let (untrusted_port, untrusted_srv) =
        spawn_single_shot_tls_echo_server(untrusted_der, untrusted_key, 1);
    let tcp_untrusted =
        TcpStream::connect(("127.0.0.1", untrusted_port)).expect("connect untrusted");
    let untrusted_err = match UpstreamStream::connect_proxy_tls_with_roots(
        tcp_untrusted,
        "127.0.0.1",
        Arc::clone(&roots),
    ) {
        Ok(_) => panic!("untrusted self-signed cert on raw-IP must be rejected"),
        Err(e) => e,
    };
    assert!(
        untrusted_err.contains("invalid peer certificate"),
        "Expected Root CA rejection, got: {untrusted_err}"
    );
    let _ = untrusted_srv.join();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1730_proxies_next_and_mcp_auto_bridge_raw_ip_https_proxy_to_http_interceptor() {
    let dir = temp_test_dir("https_ip_bridge");
    let service = make_test_service(&dir);

    let add_raw_ip = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": {
                "url": "https://u_ws:p_ws@198.54.131.211:443",
                "pool_name": "static_ip",
                "country": "US",
                "tags": ["Windscribe", "static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(add_raw_ip["status"], 200);

    let add_dns_https = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": {
                "url": "https://u_ws:p_ws@us-west-084.totallyacdn.com:443",
                "pool_name": "static_ip",
                "country": "CA",
                "tags": ["Windscribe", "static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(add_dns_https["status"], 200);

    let next_us = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/proxies/next",
            "query": { "country": "US" }
        }),
        &service,
    );
    assert_eq!(next_us["status"], 200);
    let us_body: Value = serde_json::from_str(next_us["body"].as_str().unwrap()).unwrap();
    assert_eq!(us_body["playwright_https_ip_bridged"], true);
    assert_eq!(
        us_body["playwright_config"]["server"],
        "http://127.0.0.1:3128"
    );

    let mcp_us = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__get_next_proxy",
                "arguments": { "country": "US" }
            }
        }),
        &service,
    );
    assert_eq!(mcp_us["status"], 200);
    let mcp_us_outer: Value = serde_json::from_str(mcp_us["body"].as_str().unwrap()).unwrap();
    let mcp_us_inner: Value =
        serde_json::from_str(mcp_us_outer["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_us_inner["playwright_https_ip_bridged"], true);
    assert_eq!(
        mcp_us_inner["playwright_config"]["server"],
        "http://127.0.0.1:3128"
    );
    assert!(mcp_us_inner["curl_arg"]
        .as_str()
        .unwrap()
        .starts_with("--proxy-insecure -x https://"));

    // DNS-named HTTPS proxy stays direct (not bridged unless explicitly requested).
    let next_ca = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/proxies/next",
            "query": { "country": "CA" }
        }),
        &service,
    );
    assert_eq!(next_ca["status"], 200);
    let ca_body: Value = serde_json::from_str(next_ca["body"].as_str().unwrap()).unwrap();
    assert_eq!(ca_body["playwright_https_ip_bridged"], false);
    assert_eq!(
        ca_body["playwright_config"]["server"],
        "https://us-west-084.totallyacdn.com:443"
    );

    let _ = fs::remove_dir_all(&dir);
}
