//! Strict Regression & E2E Tests for `proxy-guard v1.72.0`.

use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::mcp::handle_mcp_tool_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;

fn build_sqlite_service(label: &str) -> (std::path::PathBuf, Arc<ProxyGuardService>) {
    let dir = std::env::temp_dir().join(format!("pg_v1_72_0_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("gateway.db");
    let storage = Arc::new(GatewaySqliteStorage::open(&db_path, &dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::CostBandit,
    ));
    let svc = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));
    (dir, svc)
}

#[test]
fn test_multi_country_us_ca_clean_band_rotates_all_14_static_nodes_with_zero_resi() {
    let (dir, svc) = build_sqlite_service("clean_band_14");

    let ca_hosts = [
        ("ca-038.totallyacdn.com", 396_u64),
        ("ca-059.totallyacdn.com", 410),
        ("ca-067.totallyacdn.com", 223),
        ("ca-west-030.totallyacdn.com", 372),
    ];
    let us_hosts = [
        ("us-central-152.totallyacdn.com", 50_u64),
        ("us-central-153.totallyacdn.com", 469),
        ("us-central-154.totallyacdn.com", 64),
        ("us-central-159.totallyacdn.com", 59),
        ("us-central-160.totallyacdn.com", 78),
        ("us-central-161.totallyacdn.com", 148),
        ("us-east-155.totallyacdn.com", 7),
        ("us-east-158.totallyacdn.com", 16),
        ("us-east-162.totallyacdn.com", 4),
        ("us-east-189.totallyacdn.com", 104),
    ];

    for (host, succ_runs) in ca_hosts {
        let mut p = UpstreamProxy::parse(
            &format!("https://u:p@{host}:443"),
            Some(host),
            Some("CA"),
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse ca static");
        p.pool_name = Some("static_ip".to_string());
        p.success_count = succ_runs;
        let id = svc.add_proxy(p).expect("add ca");
        for _ in 0..(succ_runs.min(5)) {
            svc.record_provider_proxy_outcome(&id, "muse", true);
        }
    }

    for (host, succ_runs) in us_hosts {
        let mut p = UpstreamProxy::parse(
            &format!("https://u:p@{host}:443"),
            Some(host),
            Some("US"),
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse us static");
        p.pool_name = Some("static_ip".to_string());
        p.success_count = succ_runs;
        let id = svc.add_proxy(p).expect("add us");
        for _ in 0..(succ_runs.min(5)) {
            svc.record_provider_proxy_outcome(&id, "muse", true);
        }
    }

    let mut resi = UpstreamProxy::parse(
        "socks5://resi.eco_4a51f9c944-country-us-session-757775c1-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost RESI US"),
        Some("US"),
        Some(vec!["bifrostnetwork".to_string(), "residential".to_string()]),
    )
    .expect("parse resi");
    resi.pool_name = Some("residential".to_string());
    svc.add_proxy(resi).expect("add resi");

    let mut leased_hosts = HashSet::new();
    for idx in 0..14 {
        let resp = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/next",
                "body": {
                    "country": "US,CA",
                    "strategy": "static_then_resi",
                    "dynamic_clean": true,
                    "provider": "muse",
                    "session_id": format!("acct-{idx}-login"),
                    "mode": "intercept"
                }
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200);
        let body: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
        assert_eq!(body["selection_tier"], "clean_static");
        assert_eq!(body["resi_avoided"], true);
        assert_eq!(body["clean_static_available"], 14);
        let host = body["proxy"]["host"].as_str().unwrap().to_string();
        assert_ne!(host, "gw-us.bifrostnetwork.cc");
        leased_hosts.insert(host);
    }
    assert_eq!(
        leased_hosts.len(),
        14,
        "Expected Clean-Band LRU to distribute across all 14 clean US+CA static nodes, got {leased_hosts:?}"
    );

    let analytics_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/providers/analytics?provider=muse&country=US,CA&limit=15"
        }),
        &svc,
    );
    assert_eq!(analytics_resp["status"], 200);
    let analytics: Value = serde_json::from_str(analytics_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(analytics["providers_count"], 1);
    let muse_report = &analytics["providers"][0];
    assert_eq!(muse_report["provider"], "muse");
    assert_eq!(muse_report["static_leases"], 14);
    assert_eq!(muse_report["residential_leases"], 0);
    assert_eq!(muse_report["static_offload_pct"], 100.0);
    assert_eq!(muse_report["tier_counts"]["clean_static"], 14);
    assert_eq!(muse_report["clean_static_by_country"]["US"], 10);
    assert_eq!(muse_report["clean_static_by_country"]["CA"], 4);
    assert_eq!(
        analytics["recent_dispatch_decisions"]
            .as_array()
            .unwrap()
            .len(),
        14
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_per_provider_quarantine_isolates_muse_without_penalizing_metaaivm_and_overflows_to_resi() {
    let (dir, svc) = build_sqlite_service("provider_isolation");

    let mut s_us = UpstreamProxy::parse(
        "https://u:p@us-east-188.totallyacdn.com:443",
        Some("US East 188"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse us-east-188");
    s_us.pool_name = Some("static_ip".to_string());
    let s_us_id = svc.add_proxy(s_us).expect("add us-east-188");

    let mut resi = UpstreamProxy::parse(
        "socks5://resi.eco_4a51f9c944-country-us-session-757775c1-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost RESI US"),
        Some("US"),
        Some(vec!["bifrostnetwork".to_string(), "residential".to_string()]),
    )
    .expect("parse resi");
    resi.pool_name = Some("residential".to_string());
    let resi_id = svc.add_proxy(resi).expect("add resi");

    for _ in 0..3 {
        let rep = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/report",
                "body": {
                    "id": s_us_id,
                    "provider": "muse",
                    "success": false,
                    "rate_limited": true,
                    "error": "Confirm that you're human (UFACIntroState)"
                }
            }),
            &svc,
        );
        assert_eq!(rep["status"], 200);
    }
    svc.record_provider_proxy_outcome(&s_us_id, "muse", true);

    let muse_next = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "body": {
                "country": "US,CA",
                "strategy": "static_then_resi",
                "dynamic_clean": true,
                "provider": "muse",
                "session_id": "muse-fallback-1"
            }
        }),
        &svc,
    );
    assert_eq!(muse_next["status"], 200);
    let muse_body: Value = serde_json::from_str(muse_next["body"].as_str().unwrap()).unwrap();
    assert_eq!(muse_body["selection_tier"], "residential_fallback");
    assert_eq!(muse_body["resi_avoided"], false);
    assert!(muse_body["proxy"]["id"]
        .as_str()
        .unwrap()
        .starts_with("gw-us.bifrostnetwork.cc:9521:"));
    let _ = resi_id;

    let meta_next = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "body": {
                "country": "US",
                "strategy": "static_then_resi",
                "dynamic_clean": true,
                "provider": "metaaivm",
                "session_id": "meta-clean-1"
            }
        }),
        &svc,
    );
    assert_eq!(meta_next["status"], 200);
    let meta_body: Value = serde_json::from_str(meta_next["body"].as_str().unwrap()).unwrap();
    assert_eq!(meta_body["proxy"]["id"], s_us_id);
    assert_eq!(meta_body["selection_tier"], "clean_static");
    assert_eq!(meta_body["resi_avoided"], true);

    let mcp_res = handle_mcp_tool_request("proxy-guard__provider_analytics", &json!({}), &svc);
    assert_eq!(mcp_res["isError"], false);
    let mcp_text = mcp_res["content"][0]["text"].as_str().unwrap();
    let mcp_json: Value = serde_json::from_str(mcp_text).unwrap();
    let providers = mcp_json["providers"].as_array().unwrap();
    let muse_p = providers
        .iter()
        .find(|p| p["provider"] == "muse")
        .expect("muse entry");
    let meta_p = providers
        .iter()
        .find(|p| p["provider"] == "metaaivm")
        .expect("metaaivm entry");
    assert_eq!(muse_p["tier_counts"]["quarantined_static"], 1);
    assert_eq!(muse_p["tier_counts"]["clean_static"], 0);
    assert_eq!(meta_p["tier_counts"]["clean_static"], 1);
    assert_eq!(meta_p["tier_counts"]["quarantined_static"], 0);

    let _ = std::fs::remove_dir_all(&dir);
}
