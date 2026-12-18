//! Integration & Unit Tests for `proxy-guard v1.73.2`:
//! 1. Strict Country-Accurate Selection Across `/proxies/next`, MCP `get_next_proxy`, and `:3128`
//!    (excluding multi-country `:7890` / `:1080` rotating ports, blocking fake `adapt_country` on
//!    static/bridge nodes, preserving country scope across `:3128` `id-...` credentials & Happy Eyeballs,
//!    and parsing `<user>-cc-<CC>`, `country:<CC>`, `<pool>:<CC>`, `Japan`/`UK`/`USA`, `["JP","KR"]`).
//! 2. Zero-Hardcode Mihomo Residential (`家宽` / `RESI`) & `[3x]` Multiplier Detection, Pool Split
//!    (`14 static_ip` + `2 residential`), and `:7890` Load-Balance RESI Bandwidth Protection.

use proxy_guard::domain::{ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::local_bridge::clash_yaml::{
    infer_residential_from_node_label, optimize_mihomo_yaml,
    parse_traffic_multiplier_from_node_label, MihomoYamlOptions,
};
use proxy_guard::local_bridge::pool_sync::{
    sync_gost_proxy_to_pool, sync_mihomo_proxies_to_pool, verify_mihomo_node_countries,
    MihomoPoolSyncRequest,
};
use proxy_guard::local_bridge::BridgeRegisterMode;
use proxy_guard::ports::{
    MetricsStoragePort, ProxyPoolManagementPort, ProxyPoolStoragePort, RuleRepositoryPort,
};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::auth_routing::{
    extract_proxy_query_from_headers, extract_proxy_query_from_socks5_username,
};
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("pg_v1732_{tag}_{}_{nanos}", std::process::id()));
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

const SAMPLE_19_NODE_MIHOMO_YAML: &str = r#"
"mixed-port": 7890
"allow-lan": false
"mode": "rule"
"proxies":
  - "name": "日本-东京 01 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.1"
    "port": 443
  - "name": "日本-东京 02 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.1"
    "port": 443
  - "name": "美国原生洛杉矶 02 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.2"
    "port": 443
  - "name": "韩国 01 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.3"
    "port": 443
  - "name": "韩国 02 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.3"
    "port": 443
  - "name": "美国高速原生 01 [2x]"
    "type": "hysteria2"
    "server": "198.51.100.4"
    "port": 443
  - "name": "新加坡-西北区 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.5"
    "port": 443
  - "name": "英国-伦敦 01 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.6"
    "port": 443
  - "name": "德国 01 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.7"
    "port": 443
  - "name": "法国 01 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.8"
    "port": 443
  - "name": "法国 02 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.8"
    "port": 443
  - "name": "美国高速家宽-01 [3x]"
    "type": "hysteria2"
    "server": "192.0.2.40"
    "port": 443
  - "name": "美国高速家宽-02 [3x]"
    "type": "hysteria2"
    "server": "192.0.2.176"
    "port": 443
  - "name": "美国高速原生 02 [2x]"
    "type": "hysteria2"
    "server": "198.51.100.11"
    "port": 443
  - "name": "中国香港 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.12"
    "port": 443
  - "name": "新加坡 02 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.13"
    "port": 443
  - "name": "美国原生洛杉矶 03 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.14"
    "port": 443
  - "name": "日本东京低速云 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.15"
    "port": 443
  - "name": "日本-东京 03 [1x]"
    "type": "hysteria2"
    "server": "198.51.100.16"
    "port": 443
"proxy-groups":
  - "name": "节点选择"
    "type": "select"
    "proxies":
      - "日本-东京 01 [1x]"
      - "日本-东京 02 [1x]"
      - "美国原生洛杉矶 02 [1x]"
      - "韩国 01 [1x]"
      - "韩国 02 [1x]"
      - "美国高速原生 01 [2x]"
      - "新加坡-西北区 [1x]"
      - "英国-伦敦 01 [1x]"
      - "德国 01 [1x]"
      - "法国 01 [1x]"
      - "法国 02 [1x]"
      - "美国高速家宽-01 [3x]"
      - "美国高速家宽-02 [3x]"
      - "美国高速原生 02 [2x]"
      - "中国香港 [1x]"
      - "新加坡 02 [1x]"
      - "美国原生洛杉矶 03 [1x]"
      - "日本东京低速云 [1x]"
      - "日本-东京 03 [1x]"
"#;

#[test]
fn test_v1732_mihomo_detects_2_resi_nodes_splits_pools_and_protects_rotating_group() {
    assert!(infer_residential_from_node_label("美国高速家宽-01 [3x]"));
    assert!(infer_residential_from_node_label("香港住宅宽带 01"));
    assert!(infer_residential_from_node_label("US-LA-RESI-02"));
    assert!(!infer_residential_from_node_label("美国高速原生 01 [2x]"));
    assert!(!infer_residential_from_node_label("日本东京低速云 [1x]"));
    assert_eq!(
        parse_traffic_multiplier_from_node_label("美国高速家宽-01 [3x]"),
        Some(3.0)
    );
    assert_eq!(
        parse_traffic_multiplier_from_node_label("美国高速原生 01 [2x]"),
        Some(2.0)
    );

    let opts = MihomoYamlOptions {
        per_node_base_port: Some(27901),
        ..MihomoYamlOptions::default()
    };
    let rep = optimize_mihomo_yaml(SAMPLE_19_NODE_MIHOMO_YAML, &opts).expect("optimize");
    assert_eq!(rep.total_nodes_parsed, 19);
    assert_eq!(rep.unique_nodes_count, 16);
    assert_eq!(rep.residential_nodes_count, 2);
    assert_eq!(
        rep.resi_nodes_excluded_from_rotating_group,
        vec![
            "美国高速家宽-01 [3x]".to_string(),
            "美国高速家宽-02 [3x]".to_string()
        ]
    );
    // Excluded from :7890 load-balance group, but STILL present in proxies: and per-node listeners:!
    assert!(rep
        .optimized_yaml
        .contains("proxy: \"美国高速家宽-01 [3x]\""));
    assert!(rep
        .optimized_yaml
        .contains("proxy: \"美国高速家宽-02 [3x]\""));

    let dir = temp_test_dir("resi_split");
    let service = make_test_service(&dir);
    service.set_runtime_resi_allowed_providers(vec!["muse".to_string()]);

    let summary = sync_mihomo_proxies_to_pool(
        &service,
        &MihomoPoolSyncRequest {
            mode: BridgeRegisterMode::Both,
            mixed_port: 7890,
            nodes: &rep.nodes,
            pool_name: "static_ip",
            resi_pool_name: "residential",
            protocol: "socks5",
            switch_to_round_robin: true,
        },
    )
    .expect("sync mihomo");
    assert_eq!(summary.static_nodes_synced, 14);
    assert_eq!(summary.residential_nodes_synced, 2);
    assert_eq!(summary.added_or_updated_ids.len(), 17);

    // Also register Gost rotating port :1080 to confirm neither :7890 nor :1080 ever leaks into country queries.
    sync_gost_proxy_to_pool(&service, 1080, "static_ip", "socks5", false).expect("sync gost");

    // 1. Non-allowed provider querying country=US must ONLY get the 4 static_ip US nodes, NEVER the 2 RESI nodes or :7890/:1080!
    for _ in 0..12 {
        let resp = handle_request(
            json!({
                "method": "GET",
                "path": "/custom/proxy-guard/proxies/next?country=US&round_robin=true"
            }),
            &service,
        );
        assert_eq!(resp["status"], 200);
        let body: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
        let px = &body["proxy"];
        assert_eq!(px["country"], "US");
        assert_eq!(px["pool_name"], "static_ip");
        let port = px["port"].as_u64().unwrap();
        assert!(
            port != 7890 && port != 1080 && port != 27909 && port != 27910,
            "Unexpected port {port} for non-RESI US query: {px}"
        );
    }

    // 2. Allowed provider querying pool=residential&country=US gets strictly the 2 家宽 RESI nodes (:27909 & :27910)!
    let mut seen_resi_ports = Vec::new();
    for _ in 0..4 {
        let resp = handle_request(
            json!({
                "method": "GET",
                "path": "/custom/proxy-guard/proxies/next?pool=residential&country=US&provider=muse&round_robin=true"
            }),
            &service,
        );
        assert_eq!(resp["status"], 200);
        let body: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
        let px = &body["proxy"];
        assert_eq!(px["country"], "US");
        assert_eq!(px["pool_name"], "residential");
        let p = px["port"].as_u64().unwrap();
        assert!(p == 27909 || p == 27910, "Expected RESI port, got {p}");
        if !seen_resi_ports.contains(&p) {
            seen_resi_ports.push(p);
        }
    }
    assert_eq!(seen_resi_ports.len(), 2);

    // 3. Querying every country (including aliases Japan, UK, Korea, Germany, France, Hong Kong, Singapore) returns exact matching country and NEVER :7890 or :1080!
    for (query_cc, expected_iso) in [
        ("JP", "JP"),
        ("Japan", "JP"),
        ("KR", "KR"),
        ("Korea", "KR"),
        ("SG", "SG"),
        ("UK", "GB"),
        ("GB", "GB"),
        ("DE", "DE"),
        ("FR", "FR"),
        ("HK", "HK"),
    ] {
        for _ in 0..5 {
            let sel = service
                .select_proxy(&ProxySelectionQuery {
                    country: Some(query_cc.to_string()),
                    round_robin: true,
                    ..Default::default()
                })
                .unwrap_or_else(|| panic!("Expected proxy for {query_cc}"));
            assert_eq!(sel.country.as_deref(), Some(expected_iso));
            assert!(sel.port != 7890 && sel.port != 1080);
            assert!(!sel.is_multi_country_rotating());
        }
    }

    // 4. Querying an unavailable country (e.g. VN or BR when only static/bridge nodes exist) fails closed (404) instead of returning a wrong country or :7890!
    let miss = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/proxies/next?country=BR"
        }),
        &service,
    );
    assert_eq!(miss["status"], 404);

    // 5. Remote client querying country=JP gets loopback_bridged=true through interceptor_server with id-127.0.0.1:<port>!
    service.set_detected_public_ip("203.0.113.50".to_string());
    let remote_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "headers": { "x-forwarded-for": "171.243.48.66" },
            "body": { "cc": "JP" }
        }),
        &service,
    );
    assert_eq!(remote_resp["status"], 200);
    let remote_body: Value = serde_json::from_str(remote_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(remote_body["proxy"]["country"], "JP");
    assert_eq!(remote_body["loopback_bridged"], true);
    assert_eq!(
        remote_body["playwright_config"]["server"],
        "http://203.0.113.50:3128"
    );
    let bridged_user = remote_body["playwright_config"]["username"]
        .as_str()
        .unwrap();
    assert!(
        bridged_user.starts_with("id-127.0.0.1:"),
        "Expected id-127.0.0.1:<port> bridged account, got {bridged_user}"
    );
    // Even if that pinned JP node ID is excluded/down during :3128 failover, preferred_id country pinning MUST select another JP sibling, NEVER US or :7890!
    let pinned_id = remote_body["proxy"]["id"].as_str().unwrap().to_string();
    let failover_px = service
        .select_proxy(&ProxySelectionQuery {
            preferred_id: Some(pinned_id.clone()),
            exclude_ids: vec![pinned_id],
            ..Default::default()
        })
        .expect("JP sibling failover");
    assert_eq!(failover_px.country.as_deref(), Some("JP"));
    assert!(failover_px.port != 7890 && failover_px.port != 1080);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1732_inbound_3128_auth_routing_preserves_country_across_all_client_syntaxes() {
    // 1. id-<proxy_id>~pool-static_ip~cc-JP~prov-muse
    let q_id_cc = extract_proxy_query_from_socks5_username(
        "id-127.0.0.1:27901~pool-static_ip~cc-JP~prov-muse",
    );
    assert_eq!(q_id_cc.preferred_id.as_deref(), Some("127.0.0.1:27901"));
    assert_eq!(q_id_cc.pool.as_deref(), Some("static_ip"));
    assert_eq!(q_id_cc.country.as_deref(), Some("JP"));
    assert_eq!(q_id_cc.provider.as_deref(), Some("muse"));

    // 2. Inline -cc-<CC> and -country-<CC> usernames
    let q_inline1 = extract_proxy_query_from_socks5_username("worker1-cc-kr");
    assert_eq!(q_inline1.country.as_deref(), Some("KR"));
    assert_eq!(q_inline1.session_id.as_deref(), Some("worker1"));

    let q_inline2 = extract_proxy_query_from_socks5_username("static_ip-country-de");
    assert_eq!(q_inline2.pool.as_deref(), Some("static_ip"));
    assert_eq!(q_inline2.country.as_deref(), Some("DE"));

    // 3. Multi-country tilde routing (~JP,KR~)
    let q_multi = extract_proxy_query_from_socks5_username("static_ip~JP,KR~sess9");
    assert_eq!(q_multi.pool.as_deref(), Some("static_ip"));
    assert_eq!(q_multi.normalized_countries(), vec!["JP", "KR"]);
    assert_eq!(q_multi.session_id.as_deref(), Some("sess9"));

    // 4. Colon country & pool:country forms in Proxy-Authorization header
    for (raw_creds, exp_pool, exp_cc) in [
        ("country:JP:secret", None, "JP"),
        ("cc:kr:secret", None, "KR"),
        ("static_ip:DE:secret", Some("static_ip"), "DE"),
        ("residential:US:secret", Some("residential"), "US"),
    ] {
        let b64 = base64_encode(raw_creds.as_bytes());
        let hdr = format!(
            "CONNECT checkip.windscribe.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64}\r\n\r\n"
        );
        let q = extract_proxy_query_from_headers(&hdr);
        assert_eq!(q.pool.as_deref(), exp_pool, "failed for {raw_creds}");
        assert_eq!(q.country.as_deref(), Some(exp_cc), "failed for {raw_creds}");
    }

    // 5. Static IP proxy with -cc-us in username must NEVER adapt_country to JP!
    let static_px = UpstreamProxy::parse(
        "http://myuser-cc-us:pw@198.54.131.211:8080",
        Some("fixed-us-static"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse static");
    assert!(
        static_px.adapt_country("JP").is_none(),
        "Fixed static_ip proxy must never fabricate adapted country"
    );
}

#[test]
fn test_v1732_live_geoip_node_country_verification_overrides_mislabeled_node() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let lport = listener.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut buf = [0u8; 256];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(&[0x05, 0x00]);
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
            let _ = conn.read(&mut buf);
            let body = "{\"ip\":\"199.30.91.45\",\"country\":\"KR\"}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes());
            let _ = conn.flush();
        }
    });

    let opts = MihomoYamlOptions {
        per_node_base_port: Some(lport),
        ..MihomoYamlOptions::default()
    };
    let mut rep = optimize_mihomo_yaml(
        "proxies:\n  - { name: '日本-东京 01 [1x]', type: hysteria2, server: 199.30.91.45, port: 443 }\n",
        &opts,
    )
    .expect("optimize");
    assert_eq!(rep.nodes[0].country.as_deref(), Some("JP"));

    let updated = verify_mihomo_node_countries(
        &mut rep.nodes,
        "socks5",
        Some("http://93.184.216.34/geo"),
        3,
    );
    let _ = handle.join();
    assert_eq!(updated, 1);
    assert_eq!(rep.nodes[0].country.as_deref(), Some("KR"));
}
