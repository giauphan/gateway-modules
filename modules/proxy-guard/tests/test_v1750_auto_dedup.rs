//! Integration & Domain Tests for Duplicate Proxy Validation & Auto-Removal (`v1.75.0`).

use proxy_guard::domain::{
    validate_and_deduplicate_proxies, DuplicateReason, ProxyRotationStrategy, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{
    MetricsStoragePort, ProxyPoolManagementPort, ProxyPoolStoragePort, RuleRepositoryPort,
};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

fn make_temp_service(tag: &str) -> ProxyGuardService {
    let dir = std::env::temp_dir().join(format!(
        "proxy_guard_dedup_test_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::create_dir_all(&dir);
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<dyn ProxyPoolStoragePort>,
        ProxyRotationStrategy::RoundRobin,
    ));
    ProxyGuardService::new(
        Arc::clone(&storage) as Arc<dyn RuleRepositoryPort>,
        storage as Arc<dyn MetricsStoragePort>,
        pool,
        3.5,
    )
}

fn parse_resp_body(resp: &Value) -> Value {
    resp.get("body")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or_else(|| json!({}))
}

#[test]
fn test_domain_dedup_prefers_enabled_and_healthier_keeper() {
    let mut disabled = UpstreamProxy::parse(
        "https://user_old:pass1@zx-tv-nl-ams-pr-p-5.prod.aura-servers.com:443",
        None,
        Some("NL"),
        None,
    )
    .expect("parse disabled");
    disabled.enabled = false;
    disabled.success_count = 100;

    let mut healthy = UpstreamProxy::parse(
        "https://user_new:pass2@zx-tv-nl-ams-pr-p-5.prod.aura-servers.com:443",
        None,
        Some("NL"),
        None,
    )
    .expect("parse healthy");
    healthy.enabled = true;
    healthy.success_count = 5;

    let outcome = validate_and_deduplicate_proxies(&[disabled, healthy], &BTreeMap::new());
    assert_eq!(outcome.kept.len(), 1);
    assert!(outcome.kept[0].id.ends_with("user_new"));
    assert_eq!(outcome.removed_ids.len(), 1);
    assert_eq!(outcome.duplicates[0].reason, DuplicateReason::SameEndpoint);
}

#[test]
fn test_domain_dedup_preserves_distinct_residential_accounts_and_loopback_ports() {
    let resi_us = UpstreamProxy::parse(
        "socks5://customer-a-country-us:secret@gw-us.bifrostnetwork.cc:9521",
        None,
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi us");
    let resi_jp = UpstreamProxy::parse(
        "socks5://customer-a-country-jp:secret@gw-us.bifrostnetwork.cc:9521",
        None,
        Some("JP"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi jp");
    let local_1 = UpstreamProxy::parse(
        "http://127.0.0.1:27901",
        None,
        Some("JP"),
        Some(vec!["bridge:mihomo".to_string()]),
    )
    .expect("parse local 1");
    let local_2 = UpstreamProxy::parse(
        "http://127.0.0.1:27902",
        None,
        Some("US"),
        Some(vec!["bridge:mihomo".to_string()]),
    )
    .expect("parse local 2");

    let mut ips = BTreeMap::new();
    ips.insert(resi_us.id.clone(), "203.0.113.10".to_string());
    ips.insert(resi_jp.id.clone(), "203.0.113.10".to_string());

    let outcome = validate_and_deduplicate_proxies(&[resi_us, resi_jp, local_1, local_2], &ips);
    assert_eq!(outcome.kept.len(), 4);
    assert!(outcome.removed_ids.is_empty());
}

#[test]
fn test_domain_dedup_removes_same_exit_ip_for_static_proxies() {
    let p1 = UpstreamProxy::parse(
        "https://u1:p1@node-a.prod.aura-servers.com:443",
        None,
        Some("US"),
        Some(vec!["pango".to_string(), "static_ip".to_string()]),
    )
    .expect("parse p1");
    let p2 = UpstreamProxy::parse(
        "https://u2:p2@node-b.prod.aura-servers.com:443",
        None,
        Some("US"),
        Some(vec!["pango".to_string(), "static_ip".to_string()]),
    )
    .expect("parse p2");

    let mut exit_ips = BTreeMap::new();
    exit_ips.insert(p1.id.clone(), "198.51.100.42".to_string());
    exit_ips.insert(p2.id.clone(), "198.51.100.42".to_string());

    let outcome = validate_and_deduplicate_proxies(&[p1.clone(), p2.clone()], &exit_ips);
    assert_eq!(outcome.kept.len(), 1);
    assert_eq!(outcome.kept[0].id, p1.id);
    assert_eq!(outcome.removed_ids, vec![p2.id]);
    assert_eq!(outcome.duplicates[0].reason, DuplicateReason::SameExitIp);
    assert_eq!(
        outcome.duplicates[0].exit_ip.as_deref(),
        Some("198.51.100.42")
    );
}

#[test]
fn test_add_proxy_and_batch_auto_remove_duplicates_by_default() {
    let service = make_temp_service("add_auto_dedup");

    // First single add succeeds
    let resp1 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": {
                "url": "https://user1:pass1@ln-tv-us-njs-pr-p-1.prod.aura-servers.com:443",
                "country": "US",
                "pool_name": "static_ip",
                "tags": ["pango", "static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(resp1["status"], 200);
    assert_eq!(service.list_proxies().len(), 1);

    // Second add with different credentials on same static host:port is auto-removed/skipped
    let resp2 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": {
                "url": "https://user2:pass2@ln-tv-us-njs-pr-p-1.prod.aura-servers.com:443",
                "country": "US",
                "pool_name": "static_ip",
                "tags": ["pango", "static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(resp2["status"], 200);
    let b2 = parse_resp_body(&resp2);
    assert_eq!(b2["duplicate_removed"], true);
    assert_eq!(b2["removed_duplicate_count"], 1);
    assert_eq!(service.list_proxies().len(), 1);
    assert!(service.list_proxies()[0].id.ends_with("user1"));

    // Batch containing internal duplicates keeps only 1 per static host:port
    let resp3 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": {
                "proxies": [
                    {
                        "url": "https://batch1:pass@dp-tv-sg-sin-pr-p-1.prod.aura-servers.com:443",
                        "country": "SG",
                        "pool_name": "static_ip",
                        "tags": ["pango", "static_ip"]
                    },
                    {
                        "url": "https://batch2:pass@dp-tv-sg-sin-pr-p-1.prod.aura-servers.com:443",
                        "country": "SG",
                        "pool_name": "static_ip",
                        "tags": ["pango", "static_ip"]
                    },
                    {
                        "url": "https://user3:pass3@ln-tv-us-njs-pr-p-1.prod.aura-servers.com:443",
                        "country": "US",
                        "pool_name": "static_ip",
                        "tags": ["pango", "static_ip"]
                    }
                ]
            }
        }),
        &service,
    );
    assert_eq!(resp3["status"], 200);
    let b3 = parse_resp_body(&resp3);
    assert_eq!(b3["added_count"], 1);
    assert_eq!(b3["removed_duplicate_count"], 2);
    assert_eq!(service.list_proxies().len(), 2);

    // Explicit allow_duplicates=true still permits adding a second credential for same host:port
    let resp4 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": {
                "allow_duplicates": true,
                "url": "https://user_override:pass@ln-tv-us-njs-pr-p-1.prod.aura-servers.com:443",
                "country": "US",
                "pool_name": "static_ip",
                "tags": ["pango", "static_ip"]
            }
        }),
        &service,
    );
    assert_eq!(resp4["status"], 200);
    assert_eq!(service.list_proxies().len(), 3);

    // POST /proxies/deduplicate dry_run reports the duplicate without deleting
    let dry_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/deduplicate",
            "body": { "dry_run": true }
        }),
        &service,
    );
    assert_eq!(dry_resp["status"], 200);
    let dry_body = parse_resp_body(&dry_resp);
    assert_eq!(dry_body["removed_count"], 1);
    assert_eq!(service.list_proxies().len(), 3);

    // MCP deduplicate_proxies actually removes the duplicate
    let mcp_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/mcp",
            "body": {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "deduplicate_proxies",
                    "arguments": {}
                }
            }
        }),
        &service,
    );
    assert_eq!(mcp_resp["status"], 200);
    assert_eq!(service.list_proxies().len(), 2);
}
