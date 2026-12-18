//! Strict Regression & E2E Tests for `proxy-guard v1.72.1`:
//! 1. Wildcard-country preferred country prioritization (`client_preferred_countries` for
//!    registration worker `171.243.48.66` and `provider_preferred_countries` for `muse` -> `CA`),
//!    preserving explicit `country` overrides, non-`muse` US+CA pools, and automatic fallback
//!    to `US` `static_ip` if all `CA` nodes become unavailable.
//! 2. Domain split-routing (`hatch.metaaivm.com`, `metaaivm.com`, `*.metaaivm.com` -> `static_ip`)
//!    ahead of `whitelist: ["muse.ai", "metaaivm.com"]` with `0 B` metered RESI consumption and
//!    cross-process SQLite `gateway.db` synchronization.

use proxy_guard::domain::{ProxyRotationStrategy, RuleAction, UpstreamProxy, UpstreamProxyUpdate};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{
    FlowOptimizerPort, MetricsStoragePort, ProxyPoolManagementPort, ProxyPoolStoragePort,
    RuleRepositoryPort,
};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "proxy_guard_v1_72_1_{tag}_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn build_sqlite_service(db_path: &Path, base_dir: &Path) -> Arc<ProxyGuardService> {
    let sqlite = Arc::new(GatewaySqliteStorage::open(db_path, base_dir).expect("open gateway.db"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite) as Arc<dyn ProxyPoolStoragePort>,
        ProxyRotationStrategy::CostBandit,
    ));
    Arc::new(ProxyGuardService::new(
        Arc::clone(&sqlite) as Arc<dyn RuleRepositoryPort>,
        sqlite as Arc<dyn MetricsStoragePort>,
        pool,
        3.5,
    ))
}

fn seed_sandbox_video_topology(service: &ProxyGuardService) {
    let ca_hosts = ["ca-038", "ca-059", "ca-067", "ca-west-030"];
    let us_hosts = [
        "us-central-152",
        "us-central-153",
        "us-central-154",
        "us-central-159",
        "us-central-160",
        "us-central-161",
        "us-east-155",
        "us-east-158",
        "us-east-162",
        "us-east-189",
    ];

    let mut batch = Vec::new();
    for h in ca_hosts {
        let mut px = UpstreamProxy::parse(
            &format!("https://asffo4al-3uw2r7x:secret@{h}.totallyacdn.com:443"),
            Some(h),
            Some("CA"),
            Some(vec!["static_ip".to_string(), "clean".to_string()]),
        )
        .expect("parse CA static proxy");
        px.pool_name = Some("static_ip".to_string());
        batch.push(px);
    }
    for h in us_hosts {
        let mut px = UpstreamProxy::parse(
            &format!("https://asffo4al-3uw2r7x:secret@{h}.totallyacdn.com:443"),
            Some(h),
            Some("US"),
            Some(vec!["static_ip".to_string(), "clean".to_string()]),
        )
        .expect("parse US static proxy");
        px.pool_name = Some("static_ip".to_string());
        batch.push(px);
    }
    let mut resi = UpstreamProxy::parse(
        "http://resi.eco_4a51f9c944-country-us-session-757775c1-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost RESI"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse residential proxy");
    resi.pool_name = Some("residential".to_string());
    batch.push(resi);

    service.add_proxies_batch(batch).expect("seed 15 proxies");
    service
        .set_resi_allowed_providers(vec![
            "muse".to_string(),
            "metaaivm".to_string(),
            "sheerid".to_string(),
        ])
        .expect("set resi_allowed_providers");
}

fn parse_resp_body(resp: &Value) -> Value {
    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0);
    let raw = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    assert_eq!(status, 200, "Expected HTTP 200, got {status}: {raw}");
    serde_json::from_str(raw).expect("valid JSON response body")
}

#[test]
fn test_wildcard_country_prioritizes_ca_for_worker_171_243_48_66_and_muse_provider() {
    let dir = unique_temp_dir("ca_priority");
    let db_path = dir.join("gateway.db");
    let service = build_sqlite_service(&db_path, &dir);
    seed_sandbox_video_topology(&service);

    // Configure preferred countries via POST /custom/proxy-guard/rules
    let update_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/rules",
            "body": json!({
                "client_preferred_countries": { "171.243.48.66": "CA" },
                "provider_preferred_countries": { "muse": "CA" }
            }).to_string()
        }),
        &service,
    );
    let update_body = parse_resp_body(&update_resp);
    assert_eq!(
        update_body["client_preferred_countries"]["171.243.48.66"],
        "CA"
    );
    assert_eq!(update_body["provider_preferred_countries"]["muse"], "CA");

    // Simulate 8 consecutive wildcard-country signup leases from worker 171.243.48.66
    let mut leased_hosts = BTreeSet::new();
    for idx in 0..8 {
        let lease_resp = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/next",
                "headers": {
                    "cf-connecting-ip": "171.243.48.66"
                },
                "body": json!({
                    "provider": "muse",
                    "strategy": "round_robin",
                    "round_robin": true,
                    "session_id": format!("worker_signup_{idx}@nghiengacha247.com")
                }).to_string()
            }),
            &service,
        );
        let body = parse_resp_body(&lease_resp);
        assert_eq!(body["proxy"]["country"], "CA", "Lease #{idx} must be CA");
        assert_eq!(
            body["proxy"]["pool_name"], "static_ip",
            "Lease #{idx} must stay on unmetered static_ip"
        );
        assert_eq!(body["resi_avoided"], true);
        leased_hosts.insert(
            body["proxy"]["host"]
                .as_str()
                .expect("proxy host")
                .to_string(),
        );
    }
    assert_eq!(
        leased_hosts.len(),
        4,
        "All 4 CA static hosts must participate in round-robin rotation"
    );

    // Explicit country="US" from 171.243.48.66 or muse-acc-1..5 must NOT be overridden
    let explicit_us_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "headers": { "cf-connecting-ip": "171.243.48.66" },
            "body": json!({
                "provider": "muse",
                "pool": "static_ip",
                "country": "US",
                "round_robin": true
            }).to_string()
        }),
        &service,
    );
    let explicit_us = parse_resp_body(&explicit_us_resp);
    assert_eq!(explicit_us["proxy"]["country"], "US");

    // Non-muse providers (e.g. google_play) from other IPs still access full US+CA static pool
    let mut non_muse_countries = BTreeSet::new();
    for idx in 0..14 {
        let gp_resp = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/next",
                "headers": { "cf-connecting-ip": "203.0.113.50" },
                "body": json!({
                    "provider": "google_play",
                    "round_robin": true,
                    "session_id": format!("gp_{idx}")
                }).to_string()
            }),
            &service,
        );
        let gp_body = parse_resp_body(&gp_resp);
        non_muse_countries.insert(
            gp_body["proxy"]["country"]
                .as_str()
                .expect("country")
                .to_string(),
        );
    }
    assert!(
        non_muse_countries.contains("US") && non_muse_countries.contains("CA"),
        "Non-muse providers must rotate across both US and CA static nodes: {non_muse_countries:?}"
    );

    // Analytics decision log records '*->CA' for wildcard preferred-country leases
    let analytics_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/providers/analytics?provider=muse&limit=10"
        }),
        &service,
    );
    let analytics = parse_resp_body(&analytics_resp);
    assert_eq!(
        analytics["client_preferred_countries"]["171.243.48.66"],
        "CA"
    );
    let decisions = analytics["recent_dispatch_decisions"]
        .as_array()
        .expect("decisions array");
    assert!(
        decisions
            .iter()
            .any(|d| d["requested_country"] == "*->CA" && d["selected_country"] == "CA"),
        "Expected '*->CA' decision entry in analytics: {decisions:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_preferred_country_falls_back_to_us_static_when_all_ca_nodes_disabled() {
    let dir = unique_temp_dir("ca_fallback");
    let db_path = dir.join("gateway.db");
    let service = build_sqlite_service(&db_path, &dir);
    seed_sandbox_video_topology(&service);

    let _ = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/rules",
            "body": json!({
                "client_preferred_countries": { "171.243.48.66": "CA" },
                "provider_preferred_countries": { "muse": "CA" }
            }).to_string()
        }),
        &service,
    );

    let ca_ids: Vec<String> = service
        .list_proxies()
        .into_iter()
        .filter(|p| p.country.as_deref() == Some("CA"))
        .map(|p| p.id)
        .collect();
    assert_eq!(ca_ids.len(), 4);
    let disable_patch = UpstreamProxyUpdate {
        enabled: Some(false),
        ..Default::default()
    };
    service
        .update_proxies_batch(&ca_ids, &disable_patch)
        .expect("disable CA proxies");

    let fallback_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "headers": { "cf-connecting-ip": "171.243.48.66" },
            "body": json!({
                "provider": "muse",
                "dynamic_clean": true,
                "session_id": "fallback_user@genrostore.com"
            }).to_string()
        }),
        &service,
    );
    let body = parse_resp_body(&fallback_resp);
    assert_eq!(body["proxy"]["country"], "US");
    assert_eq!(body["proxy"]["pool_name"], "static_ip");
    assert_eq!(body["resi_avoided"], true);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cross_process_sqlite_sync_for_preferred_countries_and_metaaivm_split_route() {
    let dir = unique_temp_dir("sqlite_sync_split");
    let db_path = dir.join("gateway.db");
    let worker_a = build_sqlite_service(&db_path, &dir);
    let worker_b = build_sqlite_service(&db_path, &dir);
    seed_sandbox_video_topology(&worker_a);

    // Worker A configures whitelist + metaaivm.com split-route to static_ip + 171.243.48.66 CA priority
    let cfg_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/rules",
            "body": json!({
                "block_media": true,
                "add_whitelist_domains": ["muse.ai", "metaaivm.com"],
                "add_pool_routes": [
                    { "domain": "hatch.metaaivm.com", "pool": "static_ip", "name": "Muse Hatch Static Offload" },
                    { "domain": "metaaivm.com", "pool": "static_ip", "name": "Muse Root Static Offload" },
                    { "domain": "*.metaaivm.com", "pool": "static_ip", "name": "Muse Subdomain CVM Static Offload" }
                ],
                "client_preferred_countries": { "171.243.48.66": "CA" },
                "provider_preferred_countries": { "muse": "CA" }
            }).to_string()
        }),
        &worker_a,
    );
    let _ = parse_resp_body(&cfg_resp);

    // Worker B reloads live state from gateway.db and verifies split-routes & CA preference
    worker_b.reload_live_state();

    let hatch_mp4 = worker_b.evaluate_url(
        "https://hatch.metaaivm.com/api/v1/render/output_60s.mp4",
        "GET",
        Some("media"),
    );
    assert_eq!(
        hatch_mp4.action,
        RuleAction::RoutePool("static_ip".to_string()),
        "hatch.metaaivm.com MP4 download must split-route to static_ip (0 B RESI) without being blocked"
    );

    let cvm_ws = worker_b.evaluate_url(
        "https://d4d0bcd9-125e-452d-97c1-ac40a8011a6b.metaaivm.com/ws",
        "CONNECT",
        None,
    );
    assert_eq!(
        cvm_ws.action,
        RuleAction::RoutePool("static_ip".to_string()),
        "UUID CVM subdomain must split-route to static_ip"
    );

    let muse_main = worker_b.evaluate_url("https://muse.ai/", "CONNECT", None);
    assert_eq!(
        muse_main.action,
        RuleAction::ForwardUpstream,
        "muse.ai login/chat route must remain untouched on ForwardUpstream"
    );

    let b_lease = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "headers": { "cf-connecting-ip": "171.243.48.66" },
            "body": json!({
                "provider": "muse",
                "round_robin": true,
                "session_id": "synced_worker@genrostore.com"
            }).to_string()
        }),
        &worker_b,
    );
    let b_body = parse_resp_body(&b_lease);
    assert_eq!(b_body["proxy"]["country"], "CA");
    assert_eq!(b_body["proxy"]["pool_name"], "static_ip");

    let _ = std::fs::remove_dir_all(&dir);
}
