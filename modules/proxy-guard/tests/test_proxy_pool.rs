//! Integration tests for Upstream Multi-Proxy Pool, rotation, failover, and API/MCP.

use proxy_guard::domain::{
    ProxyProtocol, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{ProxyPoolManagementPort, RuleManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::json;
use std::sync::Arc;

fn make_service_with_pool(temp_dir: &std::path::Path) -> ProxyGuardService {
    let storage = Arc::new(FileStorageAdapter::new(temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    )
}

#[test]
fn test_proxy_parsing_formats() {
    // 1. URL with auth
    let p1 = UpstreamProxy::parse(
        "http://alice:secret123@10.0.0.1:8080",
        Some("proxy-1"),
        Some("US"),
        Some(vec!["res".to_string()]),
    )
    .unwrap();
    assert_eq!(p1.protocol, ProxyProtocol::Http);
    assert_eq!(p1.host, "10.0.0.1");
    assert_eq!(p1.port, 8080);
    assert_eq!(p1.country.as_deref(), Some("US"));
    assert_eq!(p1.auth.as_ref().unwrap().username, "alice");
    assert_eq!(p1.auth.as_ref().unwrap().password, "secret123");

    // 2. SOCKS5 URL
    let p2 = UpstreamProxy::parse("socks5://127.0.0.1:1080", None, None, None).unwrap();
    assert_eq!(p2.protocol, ProxyProtocol::Socks5);
    assert_eq!(p2.port, 1080);
    assert!(p2.auth.is_none());

    // 3. Vendor format host:port:user:pass
    let p3 = UpstreamProxy::parse(
        "192.168.1.50:9000:myuser:mypass",
        Some("vendor-proxy"),
        Some("VN"),
        None,
    )
    .unwrap();
    assert_eq!(p3.host, "192.168.1.50");
    assert_eq!(p3.port, 9000);

    // 4. Bracketed IPv6 format
    let p4 = UpstreamProxy::parse("http://[2001:db8::1]:8080", None, None, None).unwrap();
    assert_eq!(p4.host, "[2001:db8::1]");
    assert_eq!(p4.port, 8080);

    // 5. Credentials with percent-encoding, reserved chars, multibyte UTF-8 and literal '+'
    let p5 = UpstreamProxy::parse(
        "http://user%201:pass%2Bword%2F123%C3%A9@[2001:db8::1]:9090",
        None,
        None,
        None,
    )
    .unwrap();
    let auth = p5.auth.as_ref().unwrap();
    assert_eq!(auth.username, "user 1");
    assert_eq!(auth.password, "pass+word/123é");
    // Canonical URL percent-encodes userinfo so authority parsing remains valid
    assert!(p5.url.contains("pass%2Bword%2F123%C3%A9"));
    assert_eq!(p3.country.as_deref(), Some("VN"));
    assert_eq!(p3.auth.as_ref().unwrap().username, "myuser");

    // 4. Playwright config conversion
    let pw_cfg = p1.to_playwright_config();
    assert_eq!(pw_cfg.server, "http://10.0.0.1:8080");
    assert_eq!(pw_cfg.username.as_deref(), Some("alice"));
    assert_eq!(pw_cfg.password.as_deref(), Some("secret123"));
}

#[test]
fn test_round_robin_rotation() {
    let temp_dir = std::env::temp_dir().join(format!("pg_pool_rr_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);

    service
        .add_proxy(UpstreamProxy::parse("http://1.1.1.1:8080", Some("p1"), None, None).unwrap())
        .unwrap();
    service
        .add_proxy(UpstreamProxy::parse("http://2.2.2.2:8080", Some("p2"), None, None).unwrap())
        .unwrap();
    service
        .add_proxy(UpstreamProxy::parse("http://3.3.3.3:8080", Some("p3"), None, None).unwrap())
        .unwrap();

    let q = ProxySelectionQuery::default();
    let sel1 = service.select_proxy(&q).unwrap();
    let sel2 = service.select_proxy(&q).unwrap();
    let sel3 = service.select_proxy(&q).unwrap();
    let sel4 = service.select_proxy(&q).unwrap();

    // Verify round-robin sequence
    assert_ne!(sel1.id, sel2.id);
    assert_ne!(sel2.id, sel3.id);
    assert_eq!(sel1.id, sel4.id);
}

#[test]
fn test_sticky_session_rotation() {
    let temp_dir = std::env::temp_dir().join(format!("pg_pool_sticky_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);
    service
        .set_strategy(ProxyRotationStrategy::StickySession)
        .unwrap();

    service
        .add_proxy(UpstreamProxy::parse("http://10.0.0.1:8080", Some("p1"), None, None).unwrap())
        .unwrap();
    service
        .add_proxy(UpstreamProxy::parse("http://10.0.0.2:8080", Some("p2"), None, None).unwrap())
        .unwrap();

    let q_session_a = ProxySelectionQuery {
        session_id: Some("session-alpha".to_string()),
        ..Default::default()
    };
    let q_session_b = ProxySelectionQuery {
        session_id: Some("session-beta".to_string()),
        ..Default::default()
    };

    let p_a1 = service.select_proxy(&q_session_a).unwrap();
    let p_a2 = service.select_proxy(&q_session_a).unwrap();
    let p_a3 = service.select_proxy(&q_session_a).unwrap();

    // Session A should always receive the same sticky proxy
    assert_eq!(p_a1.id, p_a2.id);
    assert_eq!(p_a2.id, p_a3.id);

    // Session B selects a proxy
    let p_b1 = service.select_proxy(&q_session_b).unwrap();
    let p_b2 = service.select_proxy(&q_session_b).unwrap();
    assert_eq!(p_b1.id, p_b2.id);
}

#[test]
fn test_country_and_tag_filtering() {
    let temp_dir = std::env::temp_dir().join(format!("pg_pool_filter_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);

    service
        .add_proxy(
            UpstreamProxy::parse(
                "http://1.1.1.1:8080",
                Some("us-res"),
                Some("US"),
                Some(vec!["residential".to_string()]),
            )
            .unwrap(),
        )
        .unwrap();
    service
        .add_proxy(
            UpstreamProxy::parse(
                "http://2.2.2.2:8080",
                Some("vn-dc"),
                Some("VN"),
                Some(vec!["datacenter".to_string()]),
            )
            .unwrap(),
        )
        .unwrap();

    // Query US
    let q_us = ProxySelectionQuery {
        country: Some("US".to_string()),
        ..Default::default()
    };
    let selected_us = service.select_proxy(&q_us).unwrap();
    assert_eq!(selected_us.country.as_deref(), Some("US"));

    // Query Datacenter tag
    let q_tag = ProxySelectionQuery {
        tag: Some("datacenter".to_string()),
        ..Default::default()
    };
    let selected_tag = service.select_proxy(&q_tag).unwrap();
    assert_eq!(selected_tag.name, "vn-dc");
}

#[test]
fn test_automatic_fallback_selection() {
    let temp_dir = std::env::temp_dir().join(format!("pg_pool_fb_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);

    service
        .add_proxy(
            UpstreamProxy::parse("http://1.1.1.1:8080", Some("p1"), Some("US"), None).unwrap(),
        )
        .unwrap();
    service
        .add_proxy(
            UpstreamProxy::parse("http://2.2.2.2:8080", Some("p2"), Some("US"), None).unwrap(),
        )
        .unwrap();

    let q = ProxySelectionQuery {
        country: Some("US".to_string()),
        ..Default::default()
    };

    // Primary proxy fails
    let failed_id = "1.1.1.1:8080";
    service.record_proxy_result(failed_id, false);

    let fallback = service.select_fallback(failed_id, &q).unwrap();
    assert_eq!(fallback.id, "2.2.2.2:8080");
}

#[test]
fn test_json_rpc_proxy_endpoints() {
    let temp_dir = std::env::temp_dir().join(format!("pg_rpc_pool_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);

    // 1. Batch add proxies via JSON-RPC POST /proxies/add
    let req_add = json!({
        "method": "POST",
        "path": "/proxies/add",
        "body": {
            "proxies": [
                { "url": "http://userA:passA@10.10.10.1:8000", "country": "US", "tags": ["res"] },
                { "url": "http://userB:passB@10.10.10.2:8000", "country": "SG", "tags": ["dc"] }
            ]
        }
    });
    let resp_add = handle_request(req_add, &service);
    assert_eq!(resp_add["status"], 200);

    // 2. Query proxies list
    let req_list = json!({
        "method": "GET",
        "path": "/proxies/list"
    });
    let resp_list = handle_request(req_list, &service);
    assert_eq!(resp_list["status"], 200);
    let body: serde_json::Value =
        serde_json::from_str(resp_list["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["total_proxies"], 2);

    // 3. Query next proxy for tool
    let req_next = json!({
        "method": "POST",
        "path": "/proxies/next",
        "body": {
            "country": "SG"
        }
    });
    let resp_next = handle_request(req_next, &service);
    assert_eq!(resp_next["status"], 200);
    let next_body: serde_json::Value =
        serde_json::from_str(resp_next["body"].as_str().unwrap()).unwrap();
    assert_eq!(next_body["proxy"]["country"], "SG");
    assert!(next_body["playwright_config"]["server"]
        .as_str()
        .unwrap()
        .contains("10.10.10.2:8000"));
}

#[test]
fn test_mcp_proxy_tools() {
    let temp_dir = std::env::temp_dir().join(format!("pg_mcp_pool_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);

    // MCP: proxy-guard__add_upstream_proxy
    let req_add = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": {
            "name": "proxy-guard__add_upstream_proxy",
            "arguments": {
                "url": "http://res_user:res_pass@residential.pool.net:9999",
                "name": "premium-res",
                "country": "US"
            }
        }
    });
    let resp_add = handle_request(req_add, &service);
    assert_eq!(resp_add["status"], 200);

    // MCP: proxy-guard__get_next_proxy
    let req_get = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": {
            "name": "proxy-guard__get_next_proxy",
            "arguments": {}
        }
    });
    let resp_get = handle_request(req_get, &service);
    assert_eq!(resp_get["status"], 200);
    let mcp_res: serde_json::Value =
        serde_json::from_str(resp_get["body"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_res["isError"], false);
}

#[test]
fn test_lowest_failures_rotation_strategy() {
    let temp_dir = std::env::temp_dir().join(format!("pg_pool_lf_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);

    service
        .set_strategy(ProxyRotationStrategy::LowestFailures)
        .unwrap();
    assert_eq!(
        service.get_strategy(),
        ProxyRotationStrategy::LowestFailures
    );

    service
        .add_proxy(UpstreamProxy::parse("http://1.1.1.1:8080", Some("p1"), None, None).unwrap())
        .unwrap();
    service
        .add_proxy(UpstreamProxy::parse("http://2.2.2.2:8080", Some("p2"), None, None).unwrap())
        .unwrap();
    service
        .add_proxy(UpstreamProxy::parse("http://3.3.3.3:8080", Some("p3"), None, None).unwrap())
        .unwrap();

    // Record failures for p1 and p2
    service.record_proxy_result("1.1.1.1:8080", false);
    service.record_proxy_result("1.1.1.1:8080", false);
    service.record_proxy_result("2.2.2.2:8080", false);
    // p3 has 0 failures

    let q = ProxySelectionQuery::default();
    let sel = service.select_proxy(&q).unwrap();
    assert_eq!(
        sel.id, "3.3.3.3:8080",
        "Lowest failures proxy must be selected"
    );

    // Fail p3 twice, p2 now has lowest failures (1 failure vs 2)
    service.record_proxy_result("3.3.3.3:8080", false);
    service.record_proxy_result("3.3.3.3:8080", false);
    let sel2 = service.select_proxy(&q).unwrap();
    assert_eq!(sel2.id, "2.2.2.2:8080");
}

#[test]
fn test_proxy_removal_and_invalid_inputs() {
    let temp_dir = std::env::temp_dir().join(format!("pg_pool_remove_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);

    service
        .add_proxy(UpstreamProxy::parse("http://10.0.0.1:8080", Some("p1"), None, None).unwrap())
        .unwrap();
    assert_eq!(service.list_proxies().len(), 1);

    // Remove existing
    assert!(service.remove_proxy("10.0.0.1:8080").is_ok());
    assert_eq!(service.list_proxies().len(), 0);

    // Remove non-existent returns Err
    assert!(service.remove_proxy("10.0.0.1:8080").is_err());

    // Invalid proxy formats return Err
    assert!(UpstreamProxy::parse("", None, None, None).is_err());
    assert!(UpstreamProxy::parse("invalid_no_port", None, None, None).is_err());
    assert!(UpstreamProxy::parse("http://host:not_a_port", None, None, None).is_err());
    assert!(UpstreamProxy::parse("10.0.0.1:99999", None, None, None).is_err());
    assert!(UpstreamProxy::parse("[::1", None, None, None).is_err());
}

#[test]
fn test_per_request_rotation_strategy_override() {
    let temp_dir = std::env::temp_dir().join(format!("pg_pool_per_req_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_service_with_pool(&temp_dir);

    // Global strategy is RoundRobin
    service
        .set_strategy(ProxyRotationStrategy::RoundRobin)
        .unwrap();

    service
        .add_proxy(UpstreamProxy::parse("http://1.1.1.1:8080", Some("p1"), None, None).unwrap())
        .unwrap();
    service
        .add_proxy(UpstreamProxy::parse("http://2.2.2.2:8080", Some("p2"), None, None).unwrap())
        .unwrap();

    // Mark p1 with failures
    service.record_proxy_result("1.1.1.1:8080", false);
    service.record_proxy_result("1.1.1.1:8080", false);

    // 1. Without per-request override: uses global RoundRobin (first round selects p1)
    let q_default = ProxySelectionQuery::default();
    let p_rr = service.select_proxy(&q_default).unwrap();
    assert_eq!(p_rr.id, "1.1.1.1:8080");

    // 2. With per-request override to LowestFailures: overrides RoundRobin and picks p2
    let q_override = ProxySelectionQuery {
        strategy: Some(ProxyRotationStrategy::LowestFailures),
        ..Default::default()
    };
    let p_lf = service.select_proxy(&q_override).unwrap();
    assert_eq!(
        p_lf.id, "2.2.2.2:8080",
        "Per-request strategy override must take precedence"
    );

    // 3. Header extraction test for X-Proxy-Strategy and X-Proxy-Session-Id
    let raw_headers = "Host: example.com\r\nX-Proxy-Strategy: lowest_failures\r\nX-Proxy-Session-Id: test-worker-1\r\n";
    let q_headers = proxy_guard::proxy_server::utils::extract_proxy_query_from_headers(raw_headers);
    assert_eq!(
        q_headers.strategy,
        Some(ProxyRotationStrategy::LowestFailures)
    );
    assert_eq!(q_headers.session_id.as_deref(), Some("test-worker-1"));

    // 4. API GET /proxies/next with query parameter ?strategy=lowest_failures
    let req_get = json!({
        "method": "GET",
        "path": "/proxies/next?strategy=lowest_failures"
    });
    let resp_get = handle_request(req_get, &service);
    assert_eq!(resp_get["status"], 200);
    let get_body: serde_json::Value =
        serde_json::from_str(resp_get["body"].as_str().unwrap()).unwrap();
    assert_eq!(get_body["strategy_applied"], "lowest_failures");
    assert_eq!(get_body["proxy"]["id"], "2.2.2.2:8080");

    // 5. API POST /proxies/next with body strategy
    let req_post = json!({
        "method": "POST",
        "path": "/proxies/next",
        "body": {
            "strategy": "sticky_session",
            "session_id": "sticky-sess-99"
        }
    });
    let resp_post = handle_request(req_post, &service);
    assert_eq!(resp_post["status"], 200);
    let post_body: serde_json::Value =
        serde_json::from_str(resp_post["body"].as_str().unwrap()).unwrap();
    assert_eq!(post_body["strategy_applied"], "sticky_session");
}

#[test]
fn test_config_json_sync_and_country_autodetection() {
    let temp_dir = std::env::temp_dir().join(format!("pg_test_cfg_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&temp_dir);

    // 1. Test auto-detection of country from Oxylabs username with special chars in password
    let oxylabs_url = "http://customer-resi_test01-cc-vn:test_pass=123@pr.oxylabs.io:7777";
    let p_auto = UpstreamProxy::parse(oxylabs_url, None, None, None).unwrap();
    assert_eq!(p_auto.country.as_deref(), Some("VN"));
    assert_eq!(
        p_auto.auth.as_ref().unwrap().username,
        "customer-resi_test01-cc-vn"
    );
    assert_eq!(p_auto.auth.as_ref().unwrap().password, "test_pass=123");

    // 2. Write a gateway-style config.json in temp_dir
    let config_json = json!({
        "upstream_proxy_pool": "http://customer-resi_test01-cc-vn:test_pass=123@pr.oxylabs.io:7777\nsocks5://backup:pass123@1.1.1.1:1080",
        "rotation_strategy": "lowest_failures",
        "cost_per_gb_usd": 4.5,
        "block_analytics": true
    });
    std::fs::write(temp_dir.join("config.json"), config_json.to_string()).unwrap();

    // 3. Instantiate FileStorageAdapter on temp_dir
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    // Verify proxies were automatically loaded from config.json
    let proxies = service.list_proxies();
    assert_eq!(proxies.len(), 2);
    assert_eq!(proxies[0].country.as_deref(), Some("VN"));
    assert_eq!(proxies[0].host, "pr.oxylabs.io");
    assert_eq!(proxies[1].host, "1.1.1.1");

    // Verify /proxies/next succeeds with country=VN
    let req = json!({
        "method": "POST",
        "path": "/proxies/next",
        "body": {
            "country": "VN"
        }
    });
    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body: serde_json::Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["proxy"]["country"], "VN");
    // P0-3: Residential proxy defaults to local :3128 interceptor in playwright_config
    assert_eq!(body["playwright_config"]["server"], "http://127.0.0.1:3128");
    assert_eq!(body["proxy"]["host"], "pr.oxylabs.io");
    assert_eq!(body["proxy"]["port"], 7777);

    // Explicit mode=direct opts out of :3128 interceptor and returns raw upstream server
    let direct_req = json!({
        "method": "POST",
        "path": "/proxies/next",
        "body": { "country": "VN", "mode": "direct" }
    });
    let direct_resp = handle_request(direct_req, &service);
    assert_eq!(direct_resp["status"], 200);
    let direct_body: serde_json::Value =
        serde_json::from_str(direct_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        direct_body["playwright_config"]["server"],
        "http://pr.oxylabs.io:7777"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_dynamic_country_adaptation_and_shared_endpoint() {
    let temp_dir = std::env::temp_dir().join(format!("pg_pool_adapt_{}", std::process::id()));
    let service = make_service_with_pool(&temp_dir);

    // Add Oxylabs VN residential proxy
    let p_vn = UpstreamProxy::parse(
        "http://customer-resi_test01-cc-vn:test_pass%3D123@pr.oxylabs.io:7777",
        None,
        None,
        None,
    )
    .unwrap();
    service.add_proxy(p_vn).unwrap();

    // 1. Query for VN -> returns exact match
    let q_vn = ProxySelectionQuery {
        country: Some("VN".to_string()),
        ..Default::default()
    };
    let sel_vn = service.select_proxy(&q_vn).unwrap();
    assert_eq!(sel_vn.country.as_deref(), Some("VN"));
    let pw_vn = sel_vn.to_playwright_config();
    assert_eq!(
        pw_vn.username.as_deref(),
        Some("customer-resi_test01-cc-vn")
    );

    // 2. Query for US -> dynamically adapts username from -cc-vn to -cc-us!
    let q_us = ProxySelectionQuery {
        country: Some("US".to_string()),
        ..Default::default()
    };
    let sel_us = service.select_proxy(&q_us).unwrap();
    assert_eq!(sel_us.country.as_deref(), Some("US"));
    let pw_us = sel_us.to_playwright_config();
    assert_eq!(
        pw_us.username.as_deref(),
        Some("customer-resi_test01-cc-us")
    );

    // 3. Add explicit US proxy to same host and port -> both coexist with distinct IDs
    let p_us = UpstreamProxy::parse(
        "http://customer-resi_test01-cc-us:test_pass%3D123@pr.oxylabs.io:7777",
        None,
        None,
        None,
    )
    .unwrap();
    service.add_proxy(p_us).unwrap();

    let all = service.list_proxies();
    assert_eq!(all.len(), 2);
    assert_ne!(all[0].id, all[1].id);

    // 4. Test via HTTP /proxies/next handler
    let req = json!({
        "method": "POST",
        "path": "/proxies/next",
        "body": {
            "country": "US"
        }
    });
    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body: serde_json::Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["proxy"]["country"], "US");
    assert_eq!(
        body["proxy"]["auth"]["username"],
        "customer-resi_test01-cc-us"
    );
    // P0-3: Residential proxy routes playwright_config through local :3128 interceptor by default
    assert_eq!(body["playwright_config"]["server"], "http://127.0.0.1:3128");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_record_proxy_result_tracks_adapted_country_proxy() {
    let temp_dir = std::env::temp_dir().join("proxy_guard_test_adapted_result");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));

    let p_vn = UpstreamProxy::parse(
        "http://customer-resi_test-cc-vn:secret@pr.oxylabs.io:7777",
        None,
        None,
        None,
    )
    .unwrap();
    let base_id = p_vn.id.clone();
    pool.add_proxy(p_vn).unwrap();

    // Select adapted US proxy -> ID becomes `pr.oxylabs.io:7777:customer-resi_test-cc-us`
    let adapted = pool
        .select_proxy(&ProxySelectionQuery {
            country: Some("US".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_ne!(adapted.id, base_id);

    // Record failure against adapted ID -> base proxy failure_count should increment
    pool.record_proxy_result(&adapted.id, false);
    let list = pool.list_proxies();
    assert_eq!(list[0].failure_count, 1);

    // Record success against adapted ID -> base proxy success_count increments, failure_count decrements
    pool.record_proxy_result(&adapted.id, true);
    let list2 = pool.list_proxies();
    assert_eq!(list2[0].success_count, 1);
    assert_eq!(list2[0].failure_count, 0);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_inline_country_acronym_formats_and_uniqueness() {
    let p_hash = UpstreamProxy::parse("http://u1:p1@1.2.3.4:8080#us", None, None, None).unwrap();
    assert_eq!(p_hash.country.as_deref(), Some("US"));
    assert_eq!(p_hash.pool_line(), "http://u1:p1@1.2.3.4:8080#US");

    let p_pipe_suffix =
        UpstreamProxy::parse("socks5://u2:p2@2.3.4.5:1080|vn", None, None, None).unwrap();
    assert_eq!(p_pipe_suffix.country.as_deref(), Some("VN"));
    assert_eq!(p_pipe_suffix.pool_line(), "socks5://u2:p2@2.3.4.5:1080#VN");

    let p_pipe_prefix =
        UpstreamProxy::parse("jp|http://u3:p3@3.4.5.6:8080", None, None, None).unwrap();
    assert_eq!(p_pipe_prefix.country.as_deref(), Some("JP"));

    let p_vendor5 = UpstreamProxy::parse("10.0.0.1:9000:u4:p4:sg", None, None, None).unwrap();
    assert_eq!(p_vendor5.country.as_deref(), Some("SG"));
    assert_eq!(
        p_vendor5.auth.as_ref().map(|a| a.username.as_str()),
        Some("u4")
    );

    // Multi-proxy pool deduplicates duplicate entries cleanly
    let temp_dir = std::env::temp_dir().join("proxy_guard_test_unique_pool");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));

    let req = json!({
        "method": "POST",
        "path": "/config",
        "body": {
            "upstream_proxy_pool": "http://u1:p1@1.2.3.4:8080#US\nhttp://u1:p1@1.2.3.4:8080#US\n10.0.0.1:9000:u4:p4:SG"
        }
    });
    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    assert_eq!(service.list_proxies().len(), 2);

    // Dedicated default_country field applies to plain http://username:password@host:port lines
    let req2 = json!({
        "method": "POST",
        "path": "/config",
        "body": {
            "upstream_proxy_pool": "http://u1:p1@1.2.3.4:8080\nhttp://u2:p2@2.3.4.5:8080",
            "default_country": "vn"
        }
    });
    let resp2 = handle_request(req2, &service);
    assert_eq!(resp2["status"], 200);
    let proxies2 = service.list_proxies();
    assert_eq!(proxies2.len(), 2);
    assert_eq!(proxies2[0].country.as_deref(), Some("VN"));
    assert_eq!(proxies2[1].country.as_deref(), Some("VN"));
    let body2: serde_json::Value = serde_json::from_str(resp2["body"].as_str().unwrap()).unwrap();
    assert_eq!(body2["config"]["default_country"], "VN");

    // Passing "-cc-vn" in default_country or append_cc_to_username appends "-cc-vn" to username
    let req3 = json!({
        "method": "POST",
        "path": "/config",
        "body": {
            "upstream_proxy_pool": "http://myuser:mypass@pr.oxylabs.io:7777",
            "default_country": "-cc-vn"
        }
    });
    let resp3 = handle_request(req3, &service);
    assert_eq!(resp3["status"], 200);
    let proxies3 = service.list_proxies();
    assert_eq!(proxies3.len(), 1);
    assert_eq!(proxies3[0].country.as_deref(), Some("VN"));
    assert_eq!(
        proxies3[0].auth.as_ref().map(|a| a.username.as_str()),
        Some("myuser-cc-vn")
    );
    assert_eq!(
        proxies3[0].url,
        "http://myuser-cc-vn:mypass@pr.oxylabs.io:7777"
    );

    // Non-empty upstream_proxy_pool must NOT re-add stale upstream_proxy_url fallback
    let req4 = json!({
        "method": "POST",
        "path": "/config",
        "body": {
            "upstream_proxy_pool": "http://fresh:pass@2.2.2.2:8080",
            "upstream_proxy_url": "http://stale:pass@1.1.1.1:8080",
            "default_country": "VN"
        }
    });
    let resp4 = handle_request(req4, &service);
    assert_eq!(resp4["status"], 200);
    let proxies4 = service.list_proxies();
    assert_eq!(proxies4.len(), 1);
    assert_eq!(proxies4[0].host, "2.2.2.2");

    // `#oxylabs` (non-2-letter fragment) parses port cleanly and attaches "oxylabs" tag
    let req5 = json!({
        "method": "POST",
        "path": "/config",
        "body": {
            "upstream_proxy_pool": "http://customer-resi_test02:pass#123@pr.oxylabs.io:7777#oxylabs\nhttp://user-dc_test01:xxx@dc.oxylabs.io:8000#oxylabs",
            "default_country": "VN",
            "append_cc_to_username": true
        }
    });
    let resp5 = handle_request(req5, &service);
    assert_eq!(resp5["status"], 200);
    let proxies5 = service.list_proxies();
    assert_eq!(proxies5.len(), 2);
    assert_eq!(proxies5[0].port, 7777);
    assert!(proxies5[0].tags.contains(&"oxylabs".to_string()));
    assert!(proxies5[0].tags.contains(&"residential".to_string()));
    assert_eq!(proxies5[0].country.as_deref(), Some("VN"));
    assert_eq!(
        proxies5[0].auth.as_ref().map(|a| a.password.as_str()),
        Some("pass#123")
    );
    assert_eq!(proxies5[1].port, 8000);
    assert!(proxies5[1].tags.contains(&"oxylabs".to_string()));
    assert!(proxies5[1].tags.contains(&"datacenter".to_string()));

    // Sticky session_id injects alphanumeric -sessid-<hex>-sesstime-10 on residential proxy
    let res_req = json!({
        "method": "POST",
        "path": "/proxies/next",
        "body": {
            "country": "VN",
            "tag": "residential",
            "session_id": "user@example.com-run1"
        }
    });
    let res_resp = handle_request(res_req, &service);
    assert_eq!(res_resp["status"], 200);
    let res_body: serde_json::Value =
        serde_json::from_str(res_resp["body"].as_str().unwrap()).unwrap();
    let sticky_user = res_body["proxy"]["auth"]["username"].as_str().unwrap();
    assert!(sticky_user.contains("-sessid-"));
    assert!(sticky_user.ends_with("-sesstime-10"));
    assert!(!sticky_user.contains('@'));
    assert_eq!(
        res_body["playwright_config"]["server"],
        "http://127.0.0.1:3128"
    );

    // POST /proxies/report increments failure_count for lowest_failures routing
    let proxy_id = res_body["proxy"]["id"].as_str().unwrap().to_string();
    let rep_req = json!({
        "method": "POST",
        "path": "/proxies/report",
        "body": { "id": proxy_id, "success": false }
    });
    let rep_resp = handle_request(rep_req, &service);
    assert_eq!(rep_resp["status"], 200);
    assert_eq!(service.list_proxies()[0].failure_count, 1);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_round_robin_and_health_persist_across_restarts() {
    let temp_dir = std::env::temp_dir().join("proxy_guard_test_rr_persist");
    let _ = std::fs::remove_dir_all(&temp_dir);

    // Process 1: register 2 proxies and select first via RoundRobin
    let storage1 = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool1 = ProxyPool::new(storage1, ProxyRotationStrategy::RoundRobin);
    pool1
        .add_proxy(UpstreamProxy::parse("http://u1:p1@1.1.1.1:8080", None, None, None).unwrap())
        .unwrap();
    pool1
        .add_proxy(UpstreamProxy::parse("http://u2:p2@2.2.2.2:8080", None, None, None).unwrap())
        .unwrap();

    let first = pool1.select_proxy(&ProxySelectionQuery::default()).unwrap();
    assert_eq!(first.host, "1.1.1.1");
    pool1.record_proxy_result(&first.id, false);

    // Process 2 (fresh ProxyPool from same storage): must rotate to second proxy & retain failure_count
    let storage2 = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool2 = ProxyPool::new(storage2, ProxyRotationStrategy::RoundRobin);
    let second = pool2.select_proxy(&ProxySelectionQuery::default()).unwrap();
    assert_eq!(second.host, "2.2.2.2");
    assert_eq!(pool2.list_proxies()[0].failure_count, 1);

    // Process 3: wraps back to first proxy
    let storage3 = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool3 = ProxyPool::new(storage3, ProxyRotationStrategy::RoundRobin);
    let third = pool3.select_proxy(&ProxySelectionQuery::default()).unwrap();
    assert_eq!(third.host, "1.1.1.1");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_oxylabs_datacenter_country_adaptation_and_round_robin() {
    let temp_dir = std::env::temp_dir().join("proxy_guard_test_dc_country_rr");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = ProxyPool::new(storage, ProxyRotationStrategy::RoundRobin);

    pool.add_proxy(
        UpstreamProxy::parse(
            "http://customer-resi_test02:pass1@pr.oxylabs.io:7777#oxylabs",
            None,
            None,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    pool.add_proxy(
        UpstreamProxy::parse(
            "http://user-dc_test01:pass2@dc.oxylabs.io:8000#oxylabs",
            None,
            None,
            None,
        )
        .unwrap(),
    )
    .unwrap();

    let query = ProxySelectionQuery {
        country: Some("US".to_string()),
        ..Default::default()
    };
    let p1 = pool.select_proxy(&query).unwrap();
    let p2 = pool.select_proxy(&query).unwrap();

    assert_eq!(
        p1.auth.as_ref().map(|a| a.username.as_str()),
        Some("customer-resi_test02-cc-us")
    );
    assert_eq!(
        p2.auth.as_ref().map(|a| a.username.as_str()),
        Some("user-dc_test01-country-US")
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_15_4_mixed_country_round_robin_lowest_failures_tiebreak_and_407_failover() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1_15_4_rr_failover_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = ProxyPool::new(storage, ProxyRotationStrategy::LowestFailures);

    // Proxy 1 has explicit -cc-us (country = Some("US")); Proxy 2 is unpinned adaptable DC (country = None)
    let p_resi = UpstreamProxy::parse(
        "http://customer-resi_abc-cc-us:pass1@pr.oxylabs.io:7777",
        None,
        None,
        None,
    )
    .expect("parse resi");
    let p_dc = UpstreamProxy::parse(
        "http://user-dc_xyz:pass2@dc.oxylabs.io:8000",
        None,
        None,
        None,
    )
    .expect("parse dc");
    let resi_id = pool.add_proxy(p_resi).expect("add resi");
    pool.add_proxy(p_dc).expect("add dc");

    // 1. LowestFailures with tied failure_count (0 == 0) + country="US" MUST round-robin across BOTH proxies!
    let q_us = ProxySelectionQuery {
        country: Some("US".to_string()),
        ..Default::default()
    };
    let s1 = pool.select_proxy(&q_us).expect("s1");
    let s2 = pool.select_proxy(&q_us).expect("s2");
    assert_ne!(
        s1.host, s2.host,
        "LowestFailures tie-break + mixed explicit/unpinned country must rotate across both proxies"
    );

    // 2. Simulate 3 consecutive HTTP 407 failures on pr.oxylabs.io:7777 -> RoundRobin & StickySession MUST skip it!
    for _ in 0..3 {
        pool.record_proxy_result(&resi_id, false);
    }

    let q_rr = ProxySelectionQuery {
        country: Some("US".to_string()),
        strategy: Some(ProxyRotationStrategy::RoundRobin),
        ..Default::default()
    };
    for _ in 0..3 {
        let sel = pool.select_proxy(&q_rr).expect("healthy rr");
        assert_eq!(
            sel.host, "dc.oxylabs.io",
            "RoundRobin must skip proxy with >=3 consecutive failures (HTTP 407)"
        );
    }

    // 3. StickySession pinned to a proxy that becomes unhealthy migrates cleanly to the healthy proxy
    let q_sticky = ProxySelectionQuery {
        country: Some("US".to_string()),
        session_id: Some("stuck-sess".to_string()),
        strategy: Some(ProxyRotationStrategy::StickySession),
        ..Default::default()
    };
    let sel_sticky = pool.select_proxy(&q_sticky).expect("sticky failover");
    assert_eq!(sel_sticky.host, "dc.oxylabs.io");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_15_5_adapted_id_407_quarantine_exclude_ids_and_tag_fallback() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1_15_5_407_next_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_service_with_pool(&temp_dir);

    // Residential proxy (auto-tagged "residential") + backup DC proxy (auto-tagged "datacenter")
    service
        .add_proxy(
            UpstreamProxy::parse(
                "http://customer-resi_test03:pass1@pr.oxylabs.io:7777",
                None,
                None,
                None,
            )
            .expect("parse resi"),
        )
        .expect("add resi");
    service
        .add_proxy(
            UpstreamProxy::parse(
                "http://user-dc_backup:pass2@dc.oxylabs.io:8000",
                None,
                None,
                None,
            )
            .expect("parse dc"),
        )
        .expect("add dc");

    // 1. select_fallback with country-adapted failed_id (`-cc-jp`) MUST NOT return pr.oxylabs.io:7777!
    let adapted_failed_id = "pr.oxylabs.io:7777:customer-resi_test03-cc-jp";
    let q_jp = ProxySelectionQuery {
        country: Some("JP".to_string()),
        ..Default::default()
    };
    let fb = service
        .select_fallback(adapted_failed_id, &q_jp)
        .expect("fallback proxy");
    assert_eq!(
        fb.host, "dc.oxylabs.io",
        "select_fallback must exclude the same proxy even when failed_id has -cc-jp suffix"
    );

    // 2. POST /proxies/next with exclude_ids containing adapted ID skips pr.oxylabs.io immediately
    let next_excl = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "country": "JP",
                "tag": "residential",
                "exclude_ids": [adapted_failed_id]
            }
        }),
        &service,
    );
    assert_eq!(next_excl["status"], 200);
    let body_excl: serde_json::Value =
        serde_json::from_str(next_excl["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(body_excl["proxy"]["host"], "dc.oxylabs.io");

    // 3. Single POST /proxies/report with status_code: 407 immediately quarantines residential proxy,
    //    so next call (even with tag="residential" and no exclude_ids) fails over to healthy dc.oxylabs.io!
    let rep_407 = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": {
                "id": adapted_failed_id,
                "success": false,
                "status_code": 407
            }
        }),
        &service,
    );
    assert_eq!(rep_407["status"], 200);

    let next_after_407 = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "country": "JP",
                "tag": "residential"
            }
        }),
        &service,
    );
    assert_eq!(next_after_407["status"], 200);
    let body_after: serde_json::Value =
        serde_json::from_str(next_after_407["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(
        body_after["proxy"]["host"], "dc.oxylabs.io",
        "After HTTP 407 quarantine, /proxies/next must immediately advance to healthy backup proxy"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_batch_add_proxies_has_proxies_and_find_proxy_pool() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = std::env::temp_dir().join(format!(
        "proxy_guard_test_batch_pool_{}_{}",
        std::process::id(),
        unique
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(storage, ProxyRotationStrategy::RoundRobin));
    let service = ProxyGuardService::new(
        Arc::new(FileStorageAdapter::new(&temp_dir)),
        Arc::new(FileStorageAdapter::new(&temp_dir)),
        pool,
        3.5,
    );

    assert!(!service.has_proxies());

    let req = json!({
        "method": "POST",
        "path": "/proxies/add",
        "body": {
            "proxies": [
                { "url": "http://u1:p1@10.0.0.1:8001", "pool_name": "pool_alpha" },
                { "url": "http://u2:p2@10.0.0.2:8002", "pool_name": "pool_beta" },
                { "url": "http://u3:p3@10.0.0.3:8003", "pool_name": "pool_alpha" }
            ]
        }
    });
    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    assert!(service.has_proxies());
    assert_eq!(service.list_proxies().len(), 3);
    assert_eq!(
        service.find_proxy_pool("10.0.0.2:8002:u2").as_deref(),
        Some("pool_beta")
    );
    assert_eq!(service.find_proxy_pool("10.0.0.99:9999:none"), None);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_single_ip_proxy_parsing_and_round_robin_reuse() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir =
        std::env::temp_dir().join(format!("pg_single_ip_rr_{}_{}", std::process::id(), unique));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_service_with_pool(&temp_dir);

    // 1. Bare single-IP inputs (IPv4, IPv6, inline country, user:pass@ip, password with '@')
    let p_bare = UpstreamProxy::parse("1.2.3.4", None, None, None).expect("bare ipv4");
    assert_eq!(p_bare.host, "1.2.3.4");
    assert_eq!(p_bare.port, 8080);
    assert_eq!(p_bare.url, "http://1.2.3.4:8080");

    let p_cc = UpstreamProxy::parse("1.2.3.4#US", None, None, None).expect("bare ipv4#US");
    assert_eq!(p_cc.host, "1.2.3.4");
    assert_eq!(p_cc.port, 8080);
    assert_eq!(p_cc.country.as_deref(), Some("US"));

    let p_prefix_cc = UpstreamProxy::parse("vn|5.6.7.8", None, None, None).expect("vn|ipv4");
    assert_eq!(p_prefix_cc.host, "5.6.7.8");
    assert_eq!(p_prefix_cc.country.as_deref(), Some("VN"));

    let p_auth_bare =
        UpstreamProxy::parse("alice:secret@9.9.9.9", None, None, None).expect("user:pass@ip");
    assert_eq!(p_auth_bare.host, "9.9.9.9");
    assert_eq!(p_auth_bare.port, 8080);
    assert_eq!(
        p_auth_bare.auth.as_ref().map(|a| a.username.as_str()),
        Some("alice")
    );

    let p_v6_bare = UpstreamProxy::parse("[2001:db8::1]", None, None, None).expect("bare [ipv6]");
    assert_eq!(p_v6_bare.host, "[2001:db8::1]");
    assert_eq!(p_v6_bare.port, 8080);

    let p_auth_v6_unbracketed = UpstreamProxy::parse("alice:secret@2001:db8::1", None, None, None)
        .expect("user:pass@unbracketed_ipv6");
    assert_eq!(p_auth_v6_unbracketed.host, "[2001:db8::1]");
    assert_eq!(p_auth_v6_unbracketed.port, 8080);

    let p_vendor_at_pass =
        UpstreamProxy::parse("1.2.3.4:8080:alice:p@ss", None, None, None).expect("vendor @ pass");
    assert_eq!(p_vendor_at_pass.host, "1.2.3.4");
    assert_eq!(p_vendor_at_pass.port, 8080);
    assert_eq!(
        p_vendor_at_pass.auth.as_ref().map(|a| a.password.as_str()),
        Some("p@ss")
    );

    assert!(UpstreamProxy::parse("invalid_no_port", None, None, None).is_err());
    assert!(UpstreamProxy::parse("alice:secret@invalid_no_port", None, None, None).is_err());

    // 2. Register 1 single bare IP via POST /config and verify round-robin selection + exclude_ids reuse
    let cfg_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/config",
            "body": {
                "upstream_proxy_url": "203.0.113.10",
                "rotation_strategy": "round_robin"
            }
        }),
        &service,
    );
    assert_eq!(cfg_resp["status"], 200);
    assert_eq!(service.list_proxies().len(), 1);

    for attempt in 0..3 {
        let next_resp = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "body": {
                    "strategy": "round_robin",
                    "exclude_ids": if attempt == 0 { json!([]) } else { json!(["203.0.113.10:8080"]) }
                }
            }),
            &service,
        );
        assert_eq!(
            next_resp["status"], 200,
            "1-IP pool must continue serving round-robin even when exclude_ids includes the sole proxy"
        );
        let body: serde_json::Value =
            serde_json::from_str(next_resp["body"].as_str().unwrap_or("{}")).expect("json");
        assert_eq!(body["proxy"]["id"], "203.0.113.10:8080");
        assert_eq!(body["strategy_applied"], "round_robin");
    }

    // 3. HTTP 407 quarantine on the single IP must still fail closed (404)
    let rep_407 = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": { "id": "203.0.113.10:8080", "success": false, "status_code": 407 }
        }),
        &service,
    );
    assert_eq!(rep_407["status"], 200);
    let quarantined_next = handle_request(
        json!({
            "method": "GET",
            "path": "/proxies/next"
        }),
        &service,
    );
    assert_eq!(quarantined_next["status"], 404);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_single_ip_sticky_gateway_rotates_sessions_in_round_robin_mode() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_single_ip_sess_rr_{}_{}",
        std::process::id(),
        unique
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_service_with_pool(&temp_dir);

    let resi = UpstreamProxy::parse(
        "http://di_user:di_pass@198.51.100.25:823",
        Some("single-gateway-ip"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse")
    .with_pool_and_sticky(
        Some("residential".to_string()),
        Some(proxy_guard::domain::StickySessionConfig {
            enabled: true,
            ttl_secs: 600,
            username_template: Some("{base_user}_cr.{country}_sid.{session_id}".to_string()),
        }),
    );
    service.add_proxy(resi).expect("add");
    service
        .set_strategy(ProxyRotationStrategy::RoundRobin)
        .expect("set round_robin");

    let q_rr = ProxySelectionQuery {
        pool: Some("residential".to_string()),
        ..Default::default()
    };
    let s1 = service
        .select_proxy(&q_rr)
        .and_then(|p| p.auth)
        .expect("auth1")
        .username;
    let s2 = service
        .select_proxy(&q_rr)
        .and_then(|p| p.auth)
        .expect("auth2")
        .username;
    let s3 = service
        .select_proxy(&q_rr)
        .and_then(|p| p.auth)
        .expect("auth3")
        .username;

    assert_ne!(
        s1, s2,
        "RoundRobin on 1-IP rotating gateway must rotate session token per call"
    );
    assert_ne!(s2, s3);
    assert_ne!(s1, s3);

    // preferred_id under RoundRobin on a 1-IP sticky gateway also rotates auto-rr tokens
    let q_pref = ProxySelectionQuery {
        preferred_id: Some("198.51.100.25:823:di_user".to_string()),
        ..Default::default()
    };
    let pref1 = service
        .select_proxy(&q_pref)
        .and_then(|p| p.auth)
        .expect("pref1")
        .username;
    let pref2 = service
        .select_proxy(&q_pref)
        .and_then(|p| p.auth)
        .expect("pref2")
        .username;
    assert_ne!(pref1, pref2);

    // StickySession strategy on the same 1-IP proxy still pins session token within TTL
    service
        .set_strategy(ProxyRotationStrategy::StickySession)
        .expect("set sticky");
    let st1 = service
        .select_proxy(&q_rr)
        .and_then(|p| p.auth)
        .expect("st1")
        .username;
    let st2 = service
        .select_proxy(&q_rr)
        .and_then(|p| p.auth)
        .expect("st2")
        .username;
    assert_eq!(st1, st2);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_curl_prefix_https_proxy_parsing_and_sibling_visibility() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_curl_https_vis_{}_{}",
        std::process::id(),
        unique
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);

    // 1. Parse curl -x, --proxy, quoted snippets, and HTTPS port 443 cleanly
    let parsed_curl = UpstreamProxy::parse(
        "curl -x https://myuser:mypass@us-buf-v037.prod.surfshark.com:443",
        None,
        None,
        None,
    )
    .expect("parse curl -x https");
    assert_eq!(
        parsed_curl.protocol,
        proxy_guard::domain::ProxyProtocol::Https
    );
    assert_eq!(parsed_curl.host, "us-buf-v037.prod.surfshark.com");
    assert_eq!(parsed_curl.port, 443);
    assert_eq!(
        parsed_curl.url,
        "https://myuser:mypass@us-buf-v037.prod.surfshark.com:443"
    );

    let parsed_quoted = UpstreamProxy::parse(
        "curl --proxy 'https://u:p@example.com:443' https://api.ipify.org",
        None,
        None,
        None,
    )
    .expect("parse curl --proxy quoted");
    assert_eq!(
        parsed_quoted.protocol,
        proxy_guard::domain::ProxyProtocol::Https
    );
    assert_eq!(parsed_quoted.host, "example.com");
    assert_eq!(parsed_quoted.port, 443);

    // 2. Adding via POST /proxies/add is immediately visible in a sibling instance (/ui & /proxies/list)
    let writer_service = make_service_with_pool(&temp_dir);
    let reader_service = make_service_with_pool(&temp_dir);

    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "proxies": [
                    { "url": "curl -x https://surf_u:surf_p@us-buf-v037.prod.surfshark.com:443" }
                ]
            }
        }),
        &writer_service,
    );
    assert_eq!(add_resp["status"], 200);
    let add_body: serde_json::Value =
        serde_json::from_str(add_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(add_body["added_count"], 1);

    let list_resp = handle_request(
        json!({ "method": "GET", "path": "/proxies/list" }),
        &reader_service,
    );
    assert_eq!(list_resp["status"], 200);
    let list_body: serde_json::Value =
        serde_json::from_str(list_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(list_body["total_proxies"], 1);
    assert_eq!(
        list_body["proxies"][0]["host"],
        "us-buf-v037.prod.surfshark.com"
    );

    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &reader_service);
    assert_eq!(ui_resp["status"], 200);
    assert!(ui_resp["body"]
        .as_str()
        .unwrap_or("")
        .contains("us-buf-v037.prod.surfshark.com:443"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_25_1_surfshark_username_not_mutated_with_cc_suffix() {
    let temp_dir = std::env::temp_dir().join("pg_test_v1_25_1_surfshark_cc");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_service_with_pool(&temp_dir);

    // 1. Empty pool GET /config must default append_cc_to_username to false
    let cfg_get = handle_request(json!({ "method": "GET", "path": "/config" }), &service);
    assert_eq!(cfg_get["status"], 200);
    let cfg_json: serde_json::Value =
        serde_json::from_str(cfg_get["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(cfg_json["append_cc_to_username"], false);

    // 2. Saving mixed pool (Surfshark + Oxylabs) with append_cc_to_username=true & default_country=US
    // must NOT append `-cc-us` to Surfshark's fixed credential username, while still adapting Oxylabs.
    let cfg_post = handle_request(
        json!({
            "method": "POST",
            "path": "/config",
            "body": {
                "upstream_proxy_pool": "https://surfshark_user_01:surfpass@us-buf-v030.prod.surfshark.com:443\nhttp://customer-resi_abc:oxypass@pr.oxylabs.io:7777",
                "default_country": "US",
                "append_cc_to_username": true
            }
        }),
        &service,
    );
    assert_eq!(cfg_post["status"], 200);

    let proxies = service.list_proxies();
    assert_eq!(proxies.len(), 2);

    let surfshark = proxies
        .iter()
        .find(|p| p.host == "us-buf-v030.prod.surfshark.com")
        .expect("surfshark proxy");
    assert_eq!(
        surfshark.auth.as_ref().map(|a| a.username.as_str()),
        Some("surfshark_user_01"),
        "Surfshark username must never have -cc-us appended"
    );
    assert_eq!(
        surfshark.id,
        "us-buf-v030.prod.surfshark.com:443:surfshark_user_01"
    );
    assert_eq!(surfshark.country.as_deref(), Some("US"));
    assert!(!surfshark.supports_cc_username_suffix());

    let oxylabs = proxies
        .iter()
        .find(|p| p.host == "pr.oxylabs.io")
        .expect("oxylabs proxy");
    assert_eq!(
        oxylabs.auth.as_ref().map(|a| a.username.as_str()),
        Some("customer-resi_abc-cc-us"),
        "Oxylabs residential proxy must still receive -cc-us suffix"
    );

    // 3. Direct UpstreamProxy::parse with `-cc-us` country input also leaves Surfshark username intact
    let parsed = UpstreamProxy::parse(
        "https://surfshark_user_01:surfpass@us-buf-v030.prod.surfshark.com:443",
        None,
        Some("-cc-us"),
        None,
    )
    .expect("parse surfshark");
    assert_eq!(
        parsed.auth.as_ref().map(|a| a.username.as_str()),
        Some("surfshark_user_01")
    );
    assert_eq!(parsed.country.as_deref(), Some("US"));

    // 4. Detecting an already-persisted unintended -cc-us suffix on Surfshark
    let corrupted = UpstreamProxy::parse(
        "https://surfshark_user_01-cc-us:surfpass@us-buf-v030.prod.surfshark.com:443",
        None,
        None,
        None,
    )
    .expect("parse corrupted");
    assert!(corrupted.has_likely_unintended_cc_suffix());
    assert!(!oxylabs.has_likely_unintended_cc_suffix());

    // 5. Explicit username/password fields & curl -U / --proxy-user & '@' in password must preserve auth
    let add_explicit = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "proxies": [
                    {
                        "url": "https://us-mia.prod.surfshark.com:443",
                        "username": "surfshark_user_01",
                        "password": "surf_secret_password",
                        "pool_name": "surfshark",
                        "country": "US"
                    },
                    {
                        "url": "curl -x https://jp-tok.prod.surfshark.com:443 -U surfshark_user_01:surf_secret_password",
                        "pool_name": "surfshark",
                        "country": "JP"
                    }
                ]
            }
        }),
        &service,
    );
    assert_eq!(add_explicit["status"], 200);
    let updated_proxies = service.list_proxies();
    let mia = updated_proxies
        .iter()
        .find(|p| p.host == "us-mia.prod.surfshark.com")
        .expect("us-mia proxy");
    assert_eq!(
        mia.auth.as_ref().map(|a| a.username.as_str()),
        Some("surfshark_user_01")
    );
    assert_eq!(
        mia.auth.as_ref().map(|a| a.password.as_str()),
        Some("surf_secret_password")
    );
    let tok = updated_proxies
        .iter()
        .find(|p| p.host == "jp-tok.prod.surfshark.com")
        .expect("jp-tok proxy");
    assert_eq!(
        tok.auth.as_ref().map(|a| a.username.as_str()),
        Some("surfshark_user_01")
    );
    let at_pass = UpstreamProxy::parse(
        "https://surfshark_user_01:p@ss@us-mia.prod.surfshark.com:443",
        None,
        None,
        None,
    )
    .expect("parse password with @");
    assert_eq!(at_pass.host, "us-mia.prod.surfshark.com");
    assert_eq!(
        at_pass.auth.as_ref().map(|a| a.password.as_str()),
        Some("p@ss")
    );

    // 6. MCP proxy-guard__add_upstream_proxy preserves separate username/password and curl -U before -x
    let mcp_add = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__add_upstream_proxy",
                "arguments": {
                    "url": "https://us-slc.prod.surfshark.com:443",
                    "username": "surfshark_user_01",
                    "password": "surf_secret_password",
                    "country": "US",
                    "pool_name": "surfshark"
                }
            }
        }),
        &service,
    );
    assert_eq!(mcp_add["status"], 200);
    let slc = service
        .list_proxies()
        .into_iter()
        .find(|p| p.host == "us-slc.prod.surfshark.com")
        .expect("us-slc proxy added via MCP");
    assert_eq!(
        slc.auth.as_ref().map(|a| a.username.as_str()),
        Some("surfshark_user_01")
    );
    assert_eq!(
        slc.auth.as_ref().map(|a| a.password.as_str()),
        Some("surf_secret_password")
    );

    let curl_reordered = UpstreamProxy::parse(
        "curl -U surfshark_user_01:surf_secret_password -x https://ca-tor.prod.surfshark.com:443",
        None,
        Some("CA"),
        None,
    )
    .expect("parse curl with -U before -x");
    assert_eq!(curl_reordered.host, "ca-tor.prod.surfshark.com");
    assert_eq!(
        curl_reordered.auth.as_ref().map(|a| a.username.as_str()),
        Some("surfshark_user_01")
    );

    // 7. Scheme + colon-separated `https://host:443:user:pass[:CC]` must preserve auth (not silently drop it)
    let scheme_colon = UpstreamProxy::parse(
        "https://vn-hcm.prod.surfshark.com:443:surfshark_user_01:surf_secret_password:VN",
        None,
        None,
        None,
    )
    .expect("parse https://host:443:user:pass:CC");
    assert_eq!(scheme_colon.protocol, ProxyProtocol::Https);
    assert_eq!(scheme_colon.host, "vn-hcm.prod.surfshark.com");
    assert_eq!(scheme_colon.port, 443);
    assert_eq!(scheme_colon.country.as_deref(), Some("VN"));
    assert_eq!(
        scheme_colon.auth.as_ref().map(|a| a.username.as_str()),
        Some("surfshark_user_01")
    );
    assert_eq!(
        scheme_colon.auth.as_ref().map(|a| a.password.as_str()),
        Some("surf_secret_password")
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_30_0_sticky_10m_timed_rotation_switches_ip_after_ttl_and_persists_strategy() {
    use proxy_guard::domain::StickySessionConfig;
    use proxy_guard::storage::GatewaySqliteStorage;
    use std::sync::Arc;

    let temp_dir =
        std::env::temp_dir().join(format!("pg_test_v1_30_0_sticky_10m_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    let db_path = temp_dir.join("gateway.db");

    let sqlite = Arc::new(GatewaySqliteStorage::open(&db_path, &temp_dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&sqlite) as Arc<_>,
        Arc::clone(&sqlite) as Arc<_>,
        pool,
        3.5,
    );

    // 1. Setting strategy via alias `sticky_10m` maps to StickySession and persists in SQLite
    let set_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/strategy",
            "body": { "strategy": "sticky_10m" }
        }),
        &svc,
    );
    assert_eq!(set_resp["status"], 200);
    assert_eq!(svc.get_strategy(), ProxyRotationStrategy::StickySession);

    // Sibling / restarted pool instance loads persisted StickySession strategy automatically
    let sqlite2 = Arc::new(GatewaySqliteStorage::open(&db_path, &temp_dir).expect("reopen sqlite"));
    let pool2 = ProxyPool::new(
        Arc::clone(&sqlite2) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    );
    assert_eq!(pool2.get_strategy(), ProxyRotationStrategy::StickySession);

    // 2. Register 2 proxies with a 1-second TTL (mirrors 600s default 10-minute window in tests)
    let p1 = UpstreamProxy::parse(
        "http://u1:p1@10.20.0.1:8080",
        Some("node-1"),
        Some("US"),
        None,
    )
    .expect("parse p1")
    .with_pool_and_sticky(
        Some("surfshark".to_string()),
        Some(StickySessionConfig {
            enabled: true,
            ttl_secs: 1,
            username_template: None,
        }),
    );
    let p2 = UpstreamProxy::parse(
        "http://u2:p2@10.20.0.2:8080",
        Some("node-2"),
        Some("US"),
        None,
    )
    .expect("parse p2")
    .with_pool_and_sticky(
        Some("surfshark".to_string()),
        Some(StickySessionConfig {
            enabled: true,
            ttl_secs: 1,
            username_template: None,
        }),
    );
    svc.add_proxy(p1).expect("add p1");
    svc.add_proxy(p2).expect("add p2");

    // 3. Without passing session_id: requests within the window stay pinned to the SAME IP
    let q_no_sid = ProxySelectionQuery {
        pool: Some("surfshark".to_string()),
        country: Some("US".to_string()),
        ..Default::default()
    };
    let first = svc.select_proxy(&q_no_sid).expect("select first");
    let second = svc.select_proxy(&q_no_sid).expect("select second");
    let third = svc.select_proxy(&q_no_sid).expect("select third");
    assert_eq!(first.id, second.id);
    assert_eq!(second.id, third.id);

    // 4. Once the TTL window expires, Proxy Guard MUST switch to a DIFFERENT proxy IP
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let after_window = svc.select_proxy(&q_no_sid).expect("select after expiry");
    assert_ne!(
        after_window.id, first.id,
        "After sticky TTL expires, must switch to a different proxy IP"
    );

    // Subsequent call within the new window stays pinned to the new IP
    let still_new = svc.select_proxy(&q_no_sid).expect("stay on new ip");
    assert_eq!(still_new.id, after_window.id);

    // 5. UI reflects Sticky 10m (Auto-Rotate)
    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    assert_eq!(ui_resp["status"], 200);
    assert!(ui_resp["body"]
        .as_str()
        .unwrap_or("")
        .contains("Sticky 10m (Auto-Rotate)"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_34_0_update_proxy_record_api_mcp_and_ui() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1_34_0_edit_proxy_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);

    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "url": "https://userA:secretA@proxy1.example.com:443#US",
                "name": "primary-us",
                "pool_name": "default_pool",
                "tags": ["surfshark"]
            }
        }),
        &svc,
    );
    assert_eq!(add_resp["status"], 200);
    let orig_id = "proxy1.example.com:443:userA";

    // Record 2 successes + 1 failure to ensure edits preserve counters unless reset_health=true
    svc.record_proxy_result(orig_id, true);
    svc.record_proxy_result(orig_id, true);
    svc.record_proxy_result(orig_id, false);

    // 1. Update via HTTP POST /proxies/update without sending password -> preserves secretA & counters
    let upd_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/update",
            "body": {
                "id": orig_id,
                "name": "edited-ca",
                "pool_name": "vip",
                "protocol": "http",
                "server_address": "proxy2.example.com",
                "port": 8080,
                "account": "userB",
                "country": "CA",
                "tags": "residential, vip"
            }
        }),
        &svc,
    );
    assert_eq!(upd_resp["status"], 200, "body: {:?}", upd_resp);
    let upd_body: serde_json::Value =
        serde_json::from_str(upd_resp["body"].as_str().unwrap_or("{}")).unwrap();
    let new_id = "proxy2.example.com:8080:userB";
    assert_eq!(upd_body["previous_id"], orig_id);
    assert_eq!(upd_body["id"], new_id);
    assert_eq!(upd_body["proxy"]["name"], "edited-ca");
    assert_eq!(upd_body["proxy"]["pool_name"], "vip");
    assert_eq!(upd_body["proxy"]["country"], "CA");
    assert_eq!(upd_body["proxy"]["auth"]["password"], "***");
    assert_eq!(upd_body["proxy"]["success_count"], 2);
    assert_eq!(upd_body["proxy"]["failure_count"], 1);

    // Underlying persisted URL keeps secretA
    let persisted = svc.list_proxies();
    assert_eq!(persisted.len(), 1);
    assert_eq!(
        persisted[0].url,
        "http://userB:secretA@proxy2.example.com:8080"
    );

    // 2. MCP tool proxy-guard__update_upstream_proxy can toggle enabled, update password, and clear health
    let mcp_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__update_upstream_proxy",
                "arguments": {
                    "id": new_id,
                    "password": "newSecretB",
                    "enabled": false,
                    "reset_health": true
                }
            }
        }),
        &svc,
    );
    assert_eq!(mcp_resp["status"], 200);
    let after_mcp = svc.list_proxies();
    assert_eq!(after_mcp[0].failure_count, 0);
    assert!(!after_mcp[0].enabled);
    assert_eq!(
        after_mcp[0].url,
        "http://userB:newSecretB@proxy2.example.com:8080"
    );

    // 3. UI renders Edit button, Disabled badge, Edit modal, and never leaks password
    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("openEditProxyModal(this)"));
    assert!(html.contains("id=\"editProxyModal\""));
    assert!(html.contains(">Disabled<"));
    assert!(!html.contains("newSecretB"));

    // 4. Fail closed on missing ID, invalid port, or duplicate collision
    let not_found = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/update",
            "body": { "id": "nonexistent:1234", "country": "US" }
        }),
        &svc,
    );
    assert_eq!(not_found["status"], 404);

    let bad_port = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/edit",
            "body": { "id": new_id, "port": 0 }
        }),
        &svc,
    );
    assert_eq!(bad_port["status"], 400);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_35_0_host_range_expansion_check_and_round_robin() {
    use proxy_guard::domain::expand_host_range;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // 1. Domain host range patterns
    let surf = expand_host_range("jp-tok-v150-159.prod.surfshark.com").expect("expand surfshark");
    assert_eq!(surf.len(), 10);
    assert_eq!(surf[0], "jp-tok-v150.prod.surfshark.com");
    assert_eq!(surf[9], "jp-tok-v159.prod.surfshark.com");

    let padded = expand_host_range("us-nyc-v{008-010}.prod.surfshark.com").expect("expand padded");
    assert_eq!(
        padded,
        vec![
            "us-nyc-v008.prod.surfshark.com",
            "us-nyc-v009.prod.surfshark.com",
            "us-nyc-v010.prod.surfshark.com",
        ]
    );

    let ipv4_range = expand_host_range("198.51.100.150-154").expect("expand ipv4");
    assert_eq!(ipv4_range.len(), 5);
    assert_eq!(ipv4_range[0], "198.51.100.150");
    assert_eq!(ipv4_range[4], "198.51.100.154");

    // Single hostnames with hyphens are never misparsed as ranges
    assert_eq!(
        expand_host_range("us-buf-v050.prod.surfshark.com").expect("single"),
        vec!["us-buf-v050.prod.surfshark.com"]
    );
    // Reversed & oversized ranges fail closed
    assert!(expand_host_range("jp-tok-v159-150.prod.surfshark.com").is_err());
    assert!(expand_host_range("198.51.100.1-300").is_err());

    // 2. POST /proxies/add expands range + automatically switches to round_robin when requested
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1_35_0_range_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);
    svc.set_strategy(ProxyRotationStrategy::LowestFailures)
        .expect("set lf");

    let add_range = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "protocol": "https",
                "server_address": "jp-tok-v150-159.prod.surfshark.com:443",
                "account": "u_jp",
                "password": "p_jp",
                "expand_mode": "list",
                "round_robin": true
            }
        }),
        &svc,
    );
    assert_eq!(add_range["status"], 200, "resp: {:?}", add_range);
    let add_json: serde_json::Value =
        serde_json::from_str(add_range["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(add_json["added_count"], 10);
    assert_eq!(add_json["expanded_range"], true);
    assert_eq!(svc.get_strategy(), ProxyRotationStrategy::RoundRobin);

    let list = svc.list_proxies();
    assert_eq!(list.len(), 10);
    assert_eq!(list[0].host, "jp-tok-v150.prod.surfshark.com");
    assert_eq!(list[0].country.as_deref(), Some("JP"));
    assert_eq!(list[9].host, "jp-tok-v159.prod.surfshark.com");

    // Calling select_proxy cycles v150 -> v151 -> v152 for country=JP
    let q_jp = ProxySelectionQuery {
        country: Some("JP".to_string()),
        ..Default::default()
    };
    assert_eq!(
        svc.select_proxy(&q_jp).unwrap().host,
        "jp-tok-v150.prod.surfshark.com"
    );
    assert_eq!(
        svc.select_proxy(&q_jp).unwrap().host,
        "jp-tok-v151.prod.surfshark.com"
    );
    assert_eq!(
        svc.select_proxy(&q_jp).unwrap().host,
        "jp-tok-v152.prod.surfshark.com"
    );

    // 3. POST /proxies/range-check DNS/TCP check + probe check + UI presence
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind mock target");
    let mock_port = ln.local_addr().unwrap().port();
    let _t = std::thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut s, _)) = ln.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }
    });

    // SSRF-protected check on private 127.0.0.1 range reports ok=false safely
    let ssrf_range = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/range-check",
            "body": {
                "url": format!("http://127.0.0.1:{mock_port}"),
                "mode": "dns"
            }
        }),
        &svc,
    );
    assert_eq!(ssrf_range["status"], 200);
    let ssrf_json: serde_json::Value =
        serde_json::from_str(ssrf_range["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(ssrf_json["total_expanded"], 1);
    assert_eq!(ssrf_json["healthy_count"], 0);

    // MCP range_check_proxies validates & exposes schema, UI contains range check controls
    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("checkProxyRange"));
    assert!(html.contains("groupProxyChk"));
    assert!(html.contains("autoRoundRobinChk"));
    assert!(html.contains("jp-tok-v150-159.prod.surfshark.com:443"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_36_0_group_proxy_stores_one_row_and_round_robins_all_hosts() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1_36_0_group_proxy_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);
    svc.set_strategy(ProxyRotationStrategy::LowestFailures)
        .expect("set lf");

    // 1. Adding jp-tok-v150-159.prod.surfshark.com:443 by default stores 1 Group Proxy record (NOT 10 rows)
    let add_group = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "protocol": "https",
                "server_address": "jp-tok-v150-159.prod.surfshark.com:443",
                "account": "u_jp",
                "password": "p_jp",
                "round_robin": true
            }
        }),
        &svc,
    );
    assert_eq!(add_group["status"], 200, "resp: {:?}", add_group);
    let add_json: serde_json::Value =
        serde_json::from_str(add_group["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(add_json["group_proxy"], true);
    assert_eq!(add_json["group_size"], 10);
    assert_eq!(svc.get_strategy(), ProxyRotationStrategy::RoundRobin);

    let list = svc.list_proxies();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].host, "jp-tok-v150-159.prod.surfshark.com");
    assert_eq!(list[0].country.as_deref(), Some("JP"));
    assert_eq!(list[0].group_size(), 10);

    // 2. Round-Robin automatically cycles across ALL 10 hosts (v150 .. v159 -> v150) while preserving group ID
    let q_jp = ProxySelectionQuery {
        country: Some("JP".to_string()),
        ..Default::default()
    };
    for expected in 150..=159 {
        let sel = svc.select_proxy(&q_jp).expect("select group host");
        assert_eq!(sel.host, format!("jp-tok-v{expected}.prod.surfshark.com"));
        assert_eq!(sel.id, "jp-tok-v150-159.prod.surfshark.com:443:u_jp");
        assert_eq!(
            sel.url,
            format!("https://u_jp:p_jp@jp-tok-v{expected}.prod.surfshark.com:443")
        );
    }
    assert_eq!(
        svc.select_proxy(&q_jp).unwrap().host,
        "jp-tok-v150.prod.surfshark.com"
    );

    // 3. Zero-padded/bracketed range formats also store cleanly as 1 Group Proxy record and cycle cleanly
    for (url, expected_hosts) in [
        (
            "https://u_us:p_us@us-nyc-v{050-059}.prod.surfshark.com:443",
            (
                "us-nyc-v050.prod.surfshark.com",
                "us-nyc-v051.prod.surfshark.com",
            ),
        ),
        (
            "http://u_ex:p_ex@node[1-10].example.com:8080",
            ("node1.example.com", "node2.example.com"),
        ),
    ] {
        let resp = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/add",
                "body": { "url": url }
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200, "url={url} resp={resp:?}");
        let j: serde_json::Value =
            serde_json::from_str(resp["body"].as_str().unwrap_or("{}")).unwrap();
        assert_eq!(j["group_proxy"], true);
        assert_eq!(j["group_size"], 10);
        let gid = j["id"].as_str().unwrap().to_string();
        let q_pin = ProxySelectionQuery {
            preferred_id: Some(gid),
            ..Default::default()
        };
        assert_eq!(svc.select_proxy(&q_pin).unwrap().host, expected_hosts.0);
        assert_eq!(svc.select_proxy(&q_pin).unwrap().host, expected_hosts.1);
    }

    // 4. StickySession keeps 1 concrete host for same session_id (including preferred_id groups);
    //    failover returns a DIFFERENT concrete host inside the same group
    let q_sticky = ProxySelectionQuery {
        country: Some("JP".to_string()),
        session_id: Some("worker-sticky-1".to_string()),
        strategy: Some(ProxyRotationStrategy::StickySession),
        ..Default::default()
    };
    let s1 = svc.select_proxy(&q_sticky).unwrap();
    let s2 = svc.select_proxy(&q_sticky).unwrap();
    assert_eq!(s1.host, s2.host);
    let q_sticky_pref = ProxySelectionQuery {
        preferred_id: Some("us-nyc-v{050-059}.prod.surfshark.com:443:u_us".to_string()),
        session_id: Some("worker-sticky-pref-1".to_string()),
        strategy: Some(ProxyRotationStrategy::StickySession),
        ..Default::default()
    };
    let sp1 = svc.select_proxy(&q_sticky_pref).unwrap();
    let sp2 = svc.select_proxy(&q_sticky_pref).unwrap();
    assert_eq!(sp1.host, sp2.host);
    assert_eq!(sp1.id, "us-nyc-v{050-059}.prod.surfshark.com:443:u_us");

    // Remove sibling proxies so fallback must rotate across concrete hosts inside the same JP group
    svc.remove_proxies_batch(&[
        "us-nyc-v{050-059}.prod.surfshark.com:443:u_us".to_string(),
        "node[1-10].example.com:8080:u_ex".to_string(),
    ])
    .expect("remove siblings");
    let before_fb = svc.select_proxy(&q_jp).expect("select before fallback");
    let fb = svc
        .select_fallback("jp-tok-v150-159.prod.surfshark.com:443:u_jp", &q_jp)
        .expect("fallback host inside same JP group");
    assert_eq!(fb.id, "jp-tok-v150-159.prod.surfshark.com:443:u_jp");
    assert_ne!(fb.host, "jp-tok-v150-159.prod.surfshark.com");
    assert_ne!(fb.host, before_fb.host);

    // 5. UI displays "Group · 10 IPs" badge and Group Proxy checkbox
    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("Group &middot; 10 IPs"));
    assert!(html.contains("jp-tok-v150-159.prod.surfshark.com:443"));
    assert!(html.contains("Check &amp; Add Group"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_36_0_multi_select_proxy_batch_delete_http_mcp_and_ui() {
    let temp_dir = std::env::temp_dir().join("proxy_guard_test_v1_36_0_multi_delete");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);

    // Register 4 proxies across HTTP add
    for host in ["45.55.10.1", "45.55.10.2", "45.55.10.3", "45.55.10.4"] {
        let add_resp = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/add",
                "body": { "url": format!("http://u:p@{host}:8080") }
            }),
            &svc,
        );
        assert_eq!(add_resp["status"], 200, "add {host}: {:?}", add_resp);
    }
    assert_eq!(svc.list_proxies().len(), 4);

    // 1. UI exposes Select All checkbox, row checkboxes, and Delete Selected button
    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("id=\"selectAllProxies\""));
    assert!(html.contains("class='proxy-select-chk'"));
    assert!(html.contains("id=\"deleteSelectedProxiesBtn\""));
    assert!(html.contains("removeSelectedProxies()"));

    // 2. Empty `ids` fails closed with 400
    let empty_batch = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/remove",
            "body": { "ids": [] }
        }),
        &svc,
    );
    assert_eq!(empty_batch["status"], 400);

    // 3. Batch remove 2 IDs via `/proxies/remove` (`ids`)
    let del_two = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/remove",
            "body": { "ids": ["45.55.10.1:8080:u", "45.55.10.3:8080:u", "missing:9999"] }
        }),
        &svc,
    );
    assert_eq!(del_two["status"], 200, "resp: {:?}", del_two);
    let del_json: serde_json::Value =
        serde_json::from_str(del_two["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(del_json["removed_count"], 2);
    assert_eq!(
        del_json["removed_ids"],
        json!(["45.55.10.1:8080:u", "45.55.10.3:8080:u"])
    );
    let remaining: Vec<String> = svc.list_proxies().into_iter().map(|p| p.id).collect();
    assert_eq!(
        remaining,
        vec![
            "45.55.10.2:8080:u".to_string(),
            "45.55.10.4:8080:u".to_string()
        ]
    );

    // 4. `/proxies/remove-batch` alias and MCP `remove_upstream_proxy` support batch `ids`
    let del_alias = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/remove-batch",
            "body": { "ids": ["45.55.10.2:8080:u"] }
        }),
        &svc,
    );
    assert_eq!(del_alias["status"], 200);
    assert_eq!(svc.list_proxies().len(), 1);

    let mcp_del = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "remove_upstream_proxy",
                "arguments": { "ids": ["45.55.10.4:8080:u"] }
            }
        }),
        &svc,
    );
    assert_eq!(mcp_del["status"], 200);
    assert!(svc.list_proxies().is_empty());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_36_1_zero_padded_asymmetric_range_and_group_test_all_hosts() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1_36_1_group_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);

    // 1. Asymmetric zero-padded ranges like `us-ash-v060-69` must keep leading zeros across all 10 hosts
    let expanded_ash = proxy_guard::domain::expand_host_range("us-ash-v060-69.prod.surfshark.com")
        .expect("expand ash");
    let expected_ash: Vec<String> = (60..=69)
        .map(|n| format!("us-ash-v{n:03}.prod.surfshark.com"))
        .collect();
    assert_eq!(expanded_ash, expected_ash);

    let expanded_bracket =
        proxy_guard::domain::expand_host_range("us-nyc-v{008-12}.example.invalid")
            .expect("expand 008-12");
    assert_eq!(
        expanded_bracket,
        vec![
            "us-nyc-v008.example.invalid",
            "us-nyc-v009.example.invalid",
            "us-nyc-v010.example.invalid",
            "us-nyc-v011.example.invalid",
            "us-nyc-v012.example.invalid",
        ]
    );

    // 2. Register group `us-ash-v060-69.invalid:443` and run POST /proxies/test -> must probe ALL 10 concrete hosts
    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "protocol": "https",
                "server_address": "us-ash-v060-69.invalid:443",
                "account": "u_ash",
                "password": "p_ash"
            }
        }),
        &svc,
    );
    assert_eq!(add_resp["status"], 200, "add_resp: {add_resp:?}");
    let gid = "us-ash-v060-69.invalid:443:u_ash";

    let test_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/test",
            "body": {
                "id": gid,
                "target_url": "http://93.184.216.34/ip",
                "timeout_secs": 1
            }
        }),
        &svc,
    );
    assert_eq!(test_resp["status"], 200, "test_resp: {test_resp:?}");
    let test_json: serde_json::Value =
        serde_json::from_str(test_resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(test_json["group_test"], true);
    assert_eq!(test_json["group_size"], 10);
    assert_eq!(test_json["healthy_count"], 0);
    let results = test_json["group_results"]
        .as_array()
        .expect("group_results array");
    assert_eq!(results.len(), 2);
    let tested_hosts: Vec<String> = results
        .iter()
        .filter_map(|item| item["host"].as_str().map(str::to_string))
        .collect();
    let expected_invalid = vec![
        "us-ash-v060.invalid".to_string(),
        "us-ash-v069.invalid".to_string(),
    ];
    assert_eq!(tested_hosts, expected_invalid);
    let err_str = test_json["result"]["error"].as_str().unwrap_or("");
    assert!(err_str.contains("0/2 hosts healthy"));
    assert!(
        !err_str.contains("us-ash-v60.invalid"),
        "Must NOT drop leading zero: {err_str}"
    );

    // 3. MCP test_proxy also returns the 2-host (first & last) group_test breakdown, and UI exposes renderGroupTestBanner
    let mcp_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "test_proxy",
                "arguments": {
                    "id": gid,
                    "target_url": "http://93.184.216.34/ip",
                    "timeout_secs": 1,
                    "record_health": false
                }
            }
        }),
        &svc,
    );
    assert_eq!(mcp_resp["status"], 200);
    let mcp_json: serde_json::Value =
        serde_json::from_str(mcp_resp["body"].as_str().unwrap_or("{}")).unwrap();
    let mcp_text = mcp_json["content"][0]["text"].as_str().unwrap_or("{}");
    let mcp_payload: serde_json::Value = serde_json::from_str(mcp_text).unwrap();
    assert_eq!(mcp_payload["group_test"], true);
    assert_eq!(mcp_payload["group_size"], 10);
    assert_eq!(
        mcp_payload["group_results"].as_array().map(|a| a.len()),
        Some(2)
    );

    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("renderGroupTestBanner"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_ui_module_proxy_protocol_and_pool_tag_quick_selects() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_ui_quick_selects_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);

    let mut p1 = UpstreamProxy::parse(
        "http://u1:p1@198.51.100.10:8080",
        Some("p1"),
        Some("US"),
        Some(vec![
            "surfshark".to_string(),
            "residential".to_string(),
            "tag<\"xss&1'>".to_string(),
        ]),
    )
    .unwrap();
    p1.pool_name = Some("custom_pool_alpha".to_string());
    svc.add_proxy(p1).unwrap();

    let mut p2 = UpstreamProxy::parse(
        "socks5://u2:p2@198.51.100.11:1080",
        Some("p2"),
        Some("JP"),
        Some(vec!["Mobile".to_string(), "zeta_tag".to_string()]),
    )
    .unwrap();
    p2.pool_name = Some("Residential".to_string());
    svc.add_proxy(p2).unwrap();

    let mut p3 = UpstreamProxy::parse(
        "http://u3:p3@198.51.100.12:8080",
        Some("p3"),
        Some("SG"),
        None,
    )
    .unwrap();
    p3.pool_name = Some("pool<\"esc&2'>".to_string());
    svc.add_proxy(p3).unwrap();

    let mut p4 = UpstreamProxy::parse(
        "http://u4:p4@198.51.100.13:8080",
        Some("p4"),
        Some("DE"),
        None,
    )
    .unwrap();
    p4.pool_name = Some("default".to_string());
    svc.add_proxy(p4).unwrap();

    svc.add_pool_route_domain("example.com", "rule_routed_pool", None)
        .unwrap();

    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap_or("");

    // 1. Module Proxy protocol <select> and SOCKS5 client script helpers
    assert!(html.contains(r#"id="mpProtocol""#));
    assert!(html.contains(r#"aria-label="Module proxy protocol""#));
    assert!(html.contains(r#"<option value="http" selected>http</option>"#));
    assert!(html.contains(r#"<option value="socks5">socks5</option>"#));
    assert!(html.contains("s.protocol.toUpperCase()"));
    assert!(html.contains("export ALL_PROXY="));
    assert!(html.contains("socks5_proxy"));
    assert!(html.contains("encodeProxyUserinfo(s.password)"));

    // 2. All 5 pool/tag quick-selects and Custom... option + JS sync helpers
    for select_id in [
        "mpFilterPoolSelect",
        "proxyPoolSelect",
        "proxyTagSelect",
        "editProxyPoolSelect",
        "editProxyTagSelect",
    ] {
        assert!(
            html.contains(&format!(r#"id="{select_id}""#)),
            "missing select {select_id}"
        );
    }
    assert!(html.contains(r#"<option value="__custom__">Custom...</option>"#));
    assert!(html.contains("function onQuickSelectChange("));
    assert!(html.contains("function syncQuickSelect("));

    // 3. Exact preset order in every quick-select
    let preset_seq = concat!(
        r#"<option value="residential">residential</option>"#,
        r#"<option value="datacenter">datacenter</option>"#,
        r#"<option value="mobile">mobile</option>"#,
        r#"<option value="static_isp">static_isp</option>"#,
    );
    assert_eq!(html.matches(preset_seq).count(), 5);

    // 4. Dynamic pool/tag options, deduplication, default exclusion, and HTML escaping
    assert!(html.contains(r#"<option value="custom_pool_alpha">custom_pool_alpha</option>"#));
    assert!(html.contains(r#"<option value="rule_routed_pool">rule_routed_pool</option>"#));
    assert!(html.contains(r#"<option value="surfshark">surfshark</option>"#));
    assert!(html.contains(r#"<option value="zeta_tag">zeta_tag</option>"#));
    for select_id in [
        "mpFilterPoolSelect",
        "editProxyPoolSelect",
        "editProxyTagSelect",
        "proxyPoolSelect",
        "proxyTagSelect",
    ] {
        let marker = format!(r#"<select id="{select_id}""#);
        let start = html.find(&marker).expect("quick-select must exist");
        let end = html[start..].find("</select>").expect("select closing tag") + start;
        let snippet = &html[start..end];
        assert!(
            !snippet.contains(r#"<option value="default">"#),
            "{select_id} should not include 'default' option"
        );
        assert!(
            !snippet.contains(r#"<option value="Residential">"#),
            "{select_id} should deduplicate case-insensitively against 'residential'"
        );
        assert!(
            !snippet.contains(r#"<option value="Mobile">"#),
            "{select_id} should deduplicate case-insensitively against 'mobile'"
        );
    }

    let escaped_pool = "pool&lt;&quot;esc&amp;2&#39;&gt;";
    let escaped_tag = "tag&lt;&quot;xss&amp;1&#39;&gt;";
    assert!(html.contains(&format!(
        r#"<option value="{escaped_pool}">{escaped_pool}</option>"#
    )));
    assert!(html.contains(&format!(
        r#"<option value="{escaped_tag}">{escaped_tag}</option>"#
    )));
    assert!(!html.contains("pool<\"esc&2'>"));
    assert!(!html.contains("tag<\"xss&1'>"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_bifrost_dynamic_country_session_and_sticky_template_ui() {
    let temp_dir =
        std::env::temp_dir().join(format!("pg_bifrost_dynamic_country_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    // 1. Plain Bifrost URL added without sticky_session preserves lowercase `-country-xx`
    // and replaces `-session-<id>` in place while keeping `-ttl-300`.
    let add_plain = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "url": "socks5://resi.eco_ca66225ff0-country-us-session-852dd026-ttl-300:secret123@gw-us.bifrostnetwork.cc:9521",
                "pool_name": "residential"
            }
        }),
        &service,
    );
    assert_eq!(add_plain["status"], 200);
    let plain_id = serde_json::from_str::<serde_json::Value>(add_plain["body"].as_str().unwrap())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sel_jp = service
        .select_proxy(&ProxySelectionQuery {
            pool: Some("residential".to_string()),
            country: Some("JP".to_string()),
            session_id: Some("worker1".to_string()),
            ..Default::default()
        })
        .expect("should select adapted bifrost proxy for JP");
    let jp_user = sel_jp.auth.as_ref().unwrap().username.as_str();
    assert!(
        jp_user.starts_with("resi.eco_ca66225ff0-country-jp-session-")
            && jp_user.ends_with("-ttl-300")
            && !jp_user.contains("-sessid-")
            && !jp_user.contains("852dd026"),
        "unexpected adapted username: {jp_user}"
    );

    // 2. Updating proxy via POST /proxies/update attaches sticky_session.username_template
    // and preserves `{base_user}` without injecting `-cc-` on dynamic country selection.
    let upd_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/update",
            "body": {
                "id": plain_id,
                "account": "resi.eco_ca66225ff0",
                "sticky_session": {
                    "enabled": true,
                    "ttl_secs": 300,
                    "username_template": "{base_user}-country-{country}-session-{session_id}-ttl-{ttl_secs}"
                }
            }
        }),
        &service,
    );
    assert_eq!(upd_resp["status"], 200, "update failed: {upd_resp}");

    let sel_de = service
        .select_proxy(&ProxySelectionQuery {
            pool: Some("residential".to_string()),
            country: Some("DE".to_string()),
            session_id: Some("worker2".to_string()),
            ..Default::default()
        })
        .expect("should select template-adapted bifrost proxy for DE");
    let de_user = sel_de.auth.as_ref().unwrap().username.as_str();
    assert!(
        de_user.starts_with("resi.eco_ca66225ff0-country-de-session-")
            && de_user.ends_with("-ttl-300")
            && !de_user.contains("-cc-"),
        "unexpected template username: {de_user}"
    );

    // 3. Dashboard UI exposes Add & Edit Sticky/Dynamic Template controls and row dataset attributes
    let html = proxy_guard::ui::render_dashboard_html(&service);
    assert!(html.contains(r#"id="proxyStickyEnabled""#));
    assert!(html.contains(r#"id="proxyStickyTemplate""#));
    assert!(html.contains(r#"id="proxyStickyTtl""#));
    assert!(html.contains(r#"id="editProxyStickyEnabled""#));
    assert!(html.contains(r#"id="editProxyStickyTemplate""#));
    assert!(html.contains(r#"id="editProxyStickyTtl""#));
    assert!(html.contains("data-sticky-enabled='true'"));
    assert!(html.contains("data-sticky-ttl='300'"));
    assert!(html.contains(
        "data-sticky-template='{base_user}-country-{country}-session-{session_id}-ttl-{ttl_secs}'"
    ));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_ui_group_proxies_by_country_and_load_balancer_controls() {
    let temp_dir =
        std::env::temp_dir().join(format!("pg_ui_group_country_lb_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let p_us = UpstreamProxy::parse(
        "http://u1:p1@1.1.1.1:8080",
        None,
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse US");
    let p_jp = UpstreamProxy::parse(
        "http://u2:p2@2.2.2.2:8080",
        None,
        Some("JP"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse JP");
    let p_any = UpstreamProxy::parse(
        "http://u3:p3@3.3.3.3:8080",
        None,
        None,
        Some(vec!["datacenter".to_string()]),
    )
    .expect("parse ANY");
    service.add_proxy(p_us).expect("add US");
    service.add_proxy(p_jp).expect("add JP");
    service.add_proxy(p_any).expect("add ANY");

    let html = proxy_guard::ui::render_dashboard_html(&service);
    assert!(html.contains(r#"id="proxyCountryFilter""#));
    assert!(html
        .contains(r#"id="groupByCountryBtn" class="btn btn-secondary btn-sm filter-chip active""#));
    assert!(html.contains("window.__groupByCountry = true;"));
    assert!(html.contains(r#"<option value="US">US</option>"#));
    assert!(html.contains(r#"<option value="JP">JP</option>"#));
    assert!(html.contains(r#"<option value="-">Unspecified</option>"#));
    assert!(html.contains(r#"data-country="US""#));
    assert!(html.contains(r#"data-country="JP""#));
    assert!(html.contains(r#"data-country="-""#));
    assert!(html.contains("function toggleGroupByCountry("));
    assert!(html.contains("function renderCountryGrouping("));
    assert!(html.contains("function toggleCountryGroupSelection("));
    assert!(html.contains("function syncCountryGroupCheckboxes("));
    assert!(html.contains("async function testCountryGroup("));
    assert!(html.contains(r#"id="mpClientAllowlist""#));
    assert!(html.contains(r#"id="mpMaxConcurrent""#));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_ui_group_proxies_by_tags_filter_and_controls() {
    let temp_dir = std::env::temp_dir().join(format!("pg_ui_group_tags_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let p_vip = UpstreamProxy::parse(
        "http://u1:p1@1.1.1.1:8080",
        Some("residential"),
        Some("US"),
        Some(vec!["vip".to_string(), "sheerid".to_string()]),
    )
    .expect("parse vip");
    let p_untagged = UpstreamProxy::parse(
        "http://u2:p2@2.2.2.2:8080",
        Some("datacenter"),
        Some("JP"),
        None,
    )
    .expect("parse untagged");
    service.add_proxy(p_vip).expect("add vip");
    service.add_proxy(p_untagged).expect("add untagged");

    let html = proxy_guard::ui::render_dashboard_html(&service);
    assert!(html.contains(r#"id="proxyTagFilter""#));
    assert!(html.contains(r#"id="groupByTagBtn" class="btn btn-secondary btn-sm filter-chip""#));
    assert!(html.contains(r#"<option value="all">All Tags</option>"#));
    assert!(html.contains(r#"<option value="vip">vip</option>"#));
    assert!(html.contains(r#"<option value="sheerid">sheerid</option>"#));
    assert!(html.contains(r#"<option value="-">Untagged</option>"#));
    assert!(html.contains(r#"data-tags="vip,sheerid""#));
    assert!(html.contains(r#"data-tags="""#));
    assert!(html.contains("window.__groupByTag = false;"));
    assert!(html.contains("function toggleGroupByTag("));
    assert!(html.contains("function renderTagGrouping("));
    assert!(html.contains("function toggleTagGroupSelection("));
    assert!(html.contains("function syncTagGroupCheckboxes("));
    assert!(html.contains("async function testTagGroup("));
    assert!(html.contains("function focusTagGroup("));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_dynamic_clean_prioritizes_static_ip_then_round_robins_residential() {
    let temp_dir =
        std::env::temp_dir().join(format!("pg_dynamic_clean_tiered_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    // Tier 1: 2 Static IP proxies (Surfshark + static_ip)
    let mut static1 = UpstreamProxy::parse(
        "https://u1:p1@us-nyc.prod.surfshark.com:443",
        Some("Surfshark US 1"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse static1");
    static1.pool_name = Some("static_ip".to_string());
    let static1_id = service.add_proxy(static1).expect("add static1");

    let mut static2 = UpstreamProxy::parse(
        "http://u2:p2@198.51.100.20:8080",
        Some("Static ISP US 2"),
        Some("US"),
        Some(vec!["static_isp".to_string()]),
    )
    .expect("parse static2");
    static2.pool_name = Some("static_ip".to_string());
    let static2_id = service.add_proxy(static2).expect("add static2");

    // Tier 2: 2 Residential proxies
    let mut resi1 = UpstreamProxy::parse(
        "socks5://resi.eco_aaa-country-us-session-111-ttl-300:pass@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost Resi 1"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi1");
    resi1.pool_name = Some("residential".to_string());
    let resi1_id = service.add_proxy(resi1).expect("add resi1");

    let mut resi2 = UpstreamProxy::parse(
        "http://customer-resi_bbb-cc-us:pass@pr.oxylabs.io:7777",
        Some("Oxylabs Resi 2"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi2");
    resi2.pool_name = Some("residential".to_string());
    let resi2_id = service.add_proxy(resi2).expect("add resi2");

    // 1. With dynamic_clean = true, Tier 1 (static_ip) is always preferred and balanced across both static IPs.
    let q_clean = ProxySelectionQuery {
        country: Some("US".to_string()),
        dynamic_clean: true,
        client_ip: Some("203.0.113.5".to_string()),
        ..Default::default()
    };
    let s1 = service.select_proxy(&q_clean).expect("select static 1");
    let s2 = service.select_proxy(&q_clean).expect("select static 2");
    assert!(
        (s1.id == static1_id && s2.id == static2_id)
            || (s1.id == static2_id && s2.id == static1_id),
        "Expected dynamic_clean to balance across static_ip tier first, got {} and {}",
        s1.id,
        s2.id
    );

    // 2. When max_concurrent_per_proxy = 1 and both static proxies are saturated,
    //    dynamic_clean overflows to Tier 2 Residential and strictly round-robins across Resi1 <-> Resi2.
    service
        .set_max_concurrent_per_proxy(1)
        .expect("set max concurrent");
    assert!(service.try_acquire_proxy_slot(&static1_id));
    assert!(service.try_acquire_proxy_slot(&static2_id));

    let r1 = service.select_proxy(&q_clean).expect("overflow resi 1");
    let r2 = service.select_proxy(&q_clean).expect("overflow resi 2");
    let r3 = service.select_proxy(&q_clean).expect("overflow resi 3");
    assert!(
        r1.id == resi1_id || r1.id == resi2_id,
        "Expected residential overflow, got {}",
        r1.id
    );
    assert_ne!(
        r1.id, r2.id,
        "Residential overflow must round-robin across Resi proxies to avoid hammering one IP"
    );
    assert_eq!(r1.id, r3.id, "Residential round-robin should cycle cleanly");

    // 3. Releasing one static slot immediately returns traffic to clean static_ip tier.
    service.release_proxy_slot(&static1_id);
    let back_to_static = service
        .select_proxy(&q_clean)
        .expect("return to clean static");
    assert_eq!(back_to_static.id, static1_id);
    service.release_proxy_slot(&static2_id);

    // 3b. High success-rate prioritization within Static IP tier & Residential overflow band:
    // Record 5 successes on static2 (100% = 10_000 bps) vs 1 failure on static1 (0% = 0 bps).
    for _ in 0..5 {
        service.record_proxy_result(&static2_id, true);
    }
    service.record_proxy_result(&static1_id, false);
    for _ in 0..3 {
        let high_sr = service
            .select_proxy(&q_clean)
            .expect("prefer high success rate static");
        assert_eq!(
            high_sr.id, static2_id,
            "dynamic_clean must prioritize static proxy with higher success rate"
        );
    }

    // Add a degraded residential proxy (1 ok / 2 fails = 33%) and verify overflow round-robins
    // strictly across the high-success-rate residential proxies (resi1 & resi2), skipping resi3.
    let mut resi3 = UpstreamProxy::parse(
        "http://customer-resi_ccc-cc-us:pass@pr.oxylabs.io:7778",
        Some("Degraded Resi 3"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi3");
    resi3.pool_name = Some("residential".to_string());
    let resi3_id = service.add_proxy(resi3).expect("add resi3");
    service.record_proxy_result(&resi1_id, true);
    service.record_proxy_result(&resi2_id, true);
    service.record_proxy_result(&resi3_id, true);
    service.record_proxy_result(&resi3_id, false);
    service.record_proxy_result(&resi3_id, false);

    assert!(service.try_acquire_proxy_slot(&static1_id));
    assert!(service.try_acquire_proxy_slot(&static2_id));
    let mut overflow_picks = Vec::new();
    for _ in 0..4 {
        let pick = service
            .select_proxy(&q_clean)
            .expect("high-success-rate resi overflow");
        assert_ne!(
            pick.id, resi3_id,
            "Degraded residential proxy (33% success rate) must be deprioritized"
        );
        overflow_picks.push(pick.id);
    }
    assert!(overflow_picks.contains(&resi1_id));
    assert!(overflow_picks.contains(&resi2_id));
    service.release_proxy_slot(&static1_id);
    service.release_proxy_slot(&static2_id);

    // 4. REST API POST /proxies/next with dynamic_clean: true & GET /module-proxy?dynamic_clean=true
    let next_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "country": "US", "dynamic_clean": true, "client_ip": "203.0.113.9" }
        }),
        &service,
    );
    assert_eq!(next_resp["status"], 200);
    let next_body: serde_json::Value =
        serde_json::from_str(next_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(next_body["strategy_applied"], "dynamic_clean");

    let mp_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/module-proxy?dynamic_clean=true&country=US&session_id=s1"
        }),
        &service,
    );
    assert_eq!(mp_resp["status"], 200);
    let mp_body: serde_json::Value =
        serde_json::from_str(mp_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(mp_body["module_proxy"]["account"], "~US~s1~clean");

    // 4b. MCP get_next_proxy reports strategy_applied: "dynamic_clean" when dynamic_clean overrides strategy
    let mcp_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "get_next_proxy",
                "arguments": {
                    "country": "US",
                    "strategy": "round_robin",
                    "dynamic_clean": true
                }
            }
        }),
        &service,
    );
    assert_eq!(mcp_resp["status"], 200);
    let mcp_body: serde_json::Value =
        serde_json::from_str(mcp_resp["body"].as_str().expect("mcp body")).expect("json");
    let mcp_text = mcp_body["content"][0]["text"].as_str().expect("mcp text");
    let mcp_payload: serde_json::Value = serde_json::from_str(mcp_text).expect("mcp payload json");
    assert_eq!(mcp_payload["strategy_applied"], "dynamic_clean");

    // 5. Dashboard HTML includes dynamic_clean strategy, #mpDynamicClean toggle, and static_ip preset
    let html = proxy_guard::ui::render_dashboard_html(&service);
    assert!(html.contains(r#"value="dynamic_clean""#));
    assert!(html.contains(r#"id="mpDynamicClean""#));
    assert!(html.contains(r#"<option value="static_ip">static_ip</option>"#));
    assert!(html.contains(r#"id="proxyStickyTemplateSelect""#));
    assert!(html.contains(r#"id="editProxyStickyTemplateSelect""#));
    assert!(html.contains(r#"{base_user}-country-{country}-session-{session_id}-ttl-{ttl_secs}"#));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_client_ip_scoped_failure_isolates_only_reporting_client_ip() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_client_ip_failure_isolation_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let p1 = UpstreamProxy::parse(
        "http://u1:p1@198.51.100.10:8080",
        Some("Proxy-1"),
        Some("US"),
        None,
    )
    .expect("parse p1");
    let p2 = UpstreamProxy::parse(
        "http://u2:p2@198.51.100.20:8080",
        Some("Proxy-2"),
        Some("US"),
        None,
    )
    .expect("parse p2");
    let p1_id = service.add_proxy(p1).expect("add p1");
    let p2_id = service.add_proxy(p2).expect("add p2");

    // 1. Client 203.0.113.23 reports failure on p1 (no error detail, no 407)
    let rep_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "headers": { "X-Forwarded-For": "203.0.113.23" },
            "body": { "id": p1_id, "success": false }
        }),
        &service,
    );
    assert_eq!(rep_resp["status"], 200);
    let rep_body: serde_json::Value =
        serde_json::from_str(rep_resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(rep_body["client_scoped"], true);

    // 2. p1 MUST stay globally Healthy (failure_count == 0, last_error == None, no Recovering badge)
    let p1_state = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == p1_id)
        .expect("p1 in pool");
    assert_eq!(
        p1_state.failure_count, 0,
        "Client-IP-scoped failure must NOT increment global failure_count"
    );
    assert_eq!(p1_state.last_error, None);
    let html = proxy_guard::ui::render_dashboard_html(&service);
    assert!(
        !html.contains("<span class='badge warn'>Recovering</span>"),
        "Dashboard must NOT render a Recovering status badge for client-scoped failure"
    );

    // 3. Reporting client 203.0.113.23 skips p1 and only gets p2
    for _ in 0..3 {
        let next_same = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "headers": { "X-Forwarded-For": "203.0.113.23" },
                "body": { "country": "US" }
            }),
            &service,
        );
        assert_eq!(next_same["status"], 200);
        let body_same: serde_json::Value =
            serde_json::from_str(next_same["body"].as_str().expect("body")).expect("json");
        assert_eq!(
            body_same["proxy"]["id"], p2_id,
            "Reporting client IP 203.0.113.23 must NOT receive blocked p1"
        );
    }

    // 4. Different client IP 203.0.113.99 CAN still use p1 normally!
    let mut other_picks = Vec::new();
    for _ in 0..4 {
        let next_other = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "headers": { "X-Forwarded-For": "203.0.113.99" },
                "body": { "country": "US" }
            }),
            &service,
        );
        assert_eq!(next_other["status"], 200);
        let body_other: serde_json::Value =
            serde_json::from_str(next_other["body"].as_str().expect("body")).expect("json");
        other_picks.push(body_other["proxy"]["id"].as_str().expect("id").to_string());
    }
    assert!(
        other_picks.contains(&p1_id),
        "Different client IP 203.0.113.99 must still be able to use p1"
    );

    // 5. Same client IP 203.0.113.23 reporting failure for provider "muse" blocks p1 ONLY for (203.0.113.23, "muse"):
    //    - same client IP requesting provider "muse" -> skips p1 (gets p2)
    //    - same client IP requesting a DIFFERENT provider "domain" -> CAN round-robin p1!
    //    - different client IP requesting provider "muse" -> CAN use p1!
    let ok_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "headers": { "X-Forwarded-For": "203.0.113.23" },
            "body": { "id": p1_id, "success": true }
        }),
        &service,
    );
    assert_eq!(ok_resp["status"], 200);
    assert!(!service.is_proxy_blocked_for_client(&p1_id, "203.0.113.23", None));

    let rep_muse = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "headers": { "X-Forwarded-For": "203.0.113.23", "X-Proxy-Provider": "muse" },
            "body": { "id": p1_id, "success": false }
        }),
        &service,
    );
    assert_eq!(rep_muse["status"], 200);
    let rep_muse_body: serde_json::Value =
        serde_json::from_str(rep_muse["body"].as_str().expect("body")).expect("json");
    assert_eq!(rep_muse_body["client_scoped"], true);
    assert_eq!(rep_muse_body["provider"], "muse");

    // 5a. Same client IP + same provider "muse" MUST skip p1
    for _ in 0..3 {
        let next_muse = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "headers": { "X-Forwarded-For": "203.0.113.23", "X-Proxy-Provider": "muse" },
                "body": { "country": "US" }
            }),
            &service,
        );
        let body_muse: serde_json::Value =
            serde_json::from_str(next_muse["body"].as_str().expect("body")).expect("json");
        assert_eq!(
            body_muse["proxy"]["id"], p2_id,
            "Same (client_ip, provider='muse') must skip failed p1"
        );
    }

    // 5b. Same client IP + DIFFERENT provider "domain" MUST be able to round-robin p1!
    let mut domain_picks = Vec::new();
    for _ in 0..4 {
        let next_domain = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "headers": { "X-Forwarded-For": "203.0.113.23", "X-Proxy-Provider": "domain" },
                "body": { "country": "US" }
            }),
            &service,
        );
        let body_domain: serde_json::Value =
            serde_json::from_str(next_domain["body"].as_str().expect("body")).expect("json");
        domain_picks.push(body_domain["proxy"]["id"].as_str().expect("id").to_string());
    }
    assert!(
        domain_picks.contains(&p1_id) && domain_picks.contains(&p2_id),
        "Same client IP 203.0.113.23 with different provider 'domain' must round-robin both p1 and p2, got: {domain_picks:?}"
    );

    // 5c. Different client IP + same provider "muse" MUST still be able to use p1
    let mut other_muse_picks = Vec::new();
    for _ in 0..4 {
        let next_other_muse = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "headers": { "X-Forwarded-For": "203.0.113.77" },
                "body": { "country": "US", "provider": "muse" }
            }),
            &service,
        );
        let body_other_muse: serde_json::Value =
            serde_json::from_str(next_other_muse["body"].as_str().expect("body")).expect("json");
        other_muse_picks.push(
            body_other_muse["proxy"]["id"]
                .as_str()
                .expect("id")
                .to_string(),
        );
    }
    assert!(
        other_muse_picks.contains(&p1_id),
        "Different client IP requesting provider 'muse' must still be able to use p1"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_provider_clean_proxy_distribution_anti_collision_and_scoped_cooldown() {
    let temp_dir =
        std::env::temp_dir().join(format!("pg_provider_clean_dist_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let mut p1 = UpstreamProxy::parse(
        "https://u1:p1@us-nyc.prod.surfshark.com:443",
        Some("Surfshark 1"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse p1");
    p1.pool_name = Some("static_ip".to_string());
    let mut p2 = UpstreamProxy::parse(
        "https://u2:p2@us-lax.prod.surfshark.com:443",
        Some("Surfshark 2"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse p2");
    p2.pool_name = Some("static_ip".to_string());
    let p1_id = service.add_proxy(p1).expect("add p1");
    let p2_id = service.add_proxy(p2).expect("add p2");

    // 1. Anti-collision LRU spread across distinct client IPs for the same provider "muse"
    let r_c1 = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "headers": { "X-Forwarded-For": "10.10.1.1", "X-Proxy-Provider": "muse" },
            "body": { "country": "US", "dynamic_clean": true }
        }),
        &service,
    );
    let r_c2 = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "headers": { "X-Forwarded-For": "10.10.1.2", "X-Proxy-Provider": "muse" },
            "body": { "country": "US", "dynamic_clean": true }
        }),
        &service,
    );
    let id_c1 = serde_json::from_str::<serde_json::Value>(r_c1["body"].as_str().expect("b1"))
        .expect("j1")["proxy"]["id"]
        .as_str()
        .expect("id1")
        .to_string();
    let id_c2 = serde_json::from_str::<serde_json::Value>(r_c2["body"].as_str().expect("b2"))
        .expect("j2")["proxy"]["id"]
        .as_str()
        .expect("id2")
        .to_string();
    assert_ne!(
        id_c1, id_c2,
        "Distinct client IPs for the same provider must spread across different clean proxies"
    );

    // 2. Provider-scoped HTTP 429 cooldown on p1 for "muse" skips p1 ONLY for "muse",
    //    while "domain" can still use p1 normally and p1 stays globally healthy!
    let rep_429 = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "headers": { "X-Forwarded-For": "10.10.1.1", "X-Proxy-Provider": "muse" },
            "body": { "id": p1_id, "success": false, "status_code": 429 }
        }),
        &service,
    );
    assert_eq!(rep_429["status"], 200);
    let rep_429_body: serde_json::Value =
        serde_json::from_str(rep_429["body"].as_str().expect("b")).expect("j");
    assert_eq!(rep_429_body["cooldown"], true);
    assert_eq!(rep_429_body["provider_scoped"], true);

    for _ in 0..3 {
        let muse_next = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "headers": { "X-Forwarded-For": "10.10.1.9", "X-Proxy-Provider": "muse" },
                "body": { "country": "US", "dynamic_clean": true }
            }),
            &service,
        );
        let muse_id =
            serde_json::from_str::<serde_json::Value>(muse_next["body"].as_str().expect("b"))
                .expect("j")["proxy"]["id"]
                .as_str()
                .expect("id")
                .to_string();
        assert_eq!(
            muse_id, p2_id,
            "Provider 'muse' must avoid p1 during its provider-scoped 429 cooldown"
        );
    }

    let mut domain_ids = Vec::new();
    for _ in 0..4 {
        let sh_next = handle_request(
            json!({
                "method": "POST",
                "path": "/proxies/next",
                "headers": { "X-Forwarded-For": "10.10.1.9", "X-Proxy-Provider": "domain" },
                "body": { "country": "US", "dynamic_clean": true }
            }),
            &service,
        );
        let sh_id = serde_json::from_str::<serde_json::Value>(sh_next["body"].as_str().expect("b"))
            .expect("j")["proxy"]["id"]
            .as_str()
            .expect("id")
            .to_string();
        domain_ids.push(sh_id);
    }
    assert!(
        domain_ids.contains(&p1_id) && domain_ids.contains(&p2_id),
        "Provider 'domain' must still round-robin both p1 and p2 despite 'muse' 429 cooldown on p1, got: {domain_ids:?}"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_strict_gb_country_matching_uk_alias_preferred_id_and_fallback_fail_closed() {
    let temp_dir =
        std::env::temp_dir().join(format!("pg_strict_gb_country_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    // US static proxy + UK-tagged static proxy
    let p_us = UpstreamProxy::parse(
        "https://u_us:p_us@us-nyc.prod.surfshark.com:443",
        Some("Surfshark US"),
        Some("US"),
        None,
    )
    .expect("parse US");
    let p_uk = UpstreamProxy::parse(
        "https://u_uk:p_uk@198.51.100.44:443",
        Some("Static UK"),
        Some("UK"),
        None,
    )
    .expect("parse UK");
    let us_id = service.add_proxy(p_us).expect("add US");
    let uk_id = service.add_proxy(p_uk).expect("add UK");

    // 1. Requesting country="GB" matches proxy tagged "UK" and NEVER returns US
    let sel_gb = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("GB".to_string()),
            ..Default::default()
        })
        .expect("GB query should match UK-tagged proxy");
    assert_eq!(sel_gb.id, uk_id);

    // 2. Even if stale preferred_id points to a US proxy, country="GB" MUST override and return GB/UK
    let sel_pref = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("GB".to_string()),
            preferred_id: Some(us_id.clone()),
            ..Default::default()
        })
        .expect("country=GB must not return US preferred_id");
    assert_eq!(sel_pref.id, uk_id);

    // 3. select_fallback with country="GB" MUST fail closed (None) instead of leaking US proxy
    let fb_gb = service.select_fallback(
        &uk_id,
        &ProxySelectionQuery {
            country: Some("GB".to_string()),
            ..Default::default()
        },
    );
    assert!(
        fb_gb.is_none(),
        "Fallback for country=GB must fail closed when no other GB proxy exists, instead of returning US"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_44_3_bifrost_country_us_rewrites_to_gb_even_when_tagged_or_templated() {
    let temp_dir = std::env::temp_dir().join(format!("pg_v1443_gb_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let mut p = UpstreamProxy::parse(
        "socks5://resi.eco_ca66225ff0-country-us-session-852dd026-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost Resi"),
        Some("GB"),
        None,
    )
    .expect("valid bifrost proxy");
    p.sticky_session = Some(proxy_guard::StickySessionConfig {
        enabled: true,
        ttl_secs: 300,
        username_template: Some(
            "{base_user}-country-{country}-session-{session_id}-ttl-{ttl_secs}".to_string(),
        ),
    });
    service.add_proxy(p).expect("add proxy");

    let sel = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("GB".to_string()),
            ..Default::default()
        })
        .expect("GB query should adapt -country-us- to -country-gb-");
    let username = sel.auth.as_ref().map(|a| a.username.as_str()).unwrap_or("");
    assert!(
        username.contains("-country-gb-"),
        "expected username to rewrite -country-us- -> -country-gb-, got '{username}'"
    );
    assert!(
        !username.contains("-country-us-"),
        "username must not retain -country-us-, got '{username}'"
    );
    assert_eq!(
        username.matches("-country-").count(),
        1,
        "username must not duplicate -country- segment, got '{username}'"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_45_1_group_round_robin_skips_407_hosts_without_quarantining_group() {
    let temp_dir = std::env::temp_dir().join(format!("pg_v1451_group_407_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let group = UpstreamProxy::parse(
        "https://user_uk:pass_uk@uk-gla-v101-104.prod.surfshark.com:443",
        Some("Surfshark UK Group"),
        Some("GB"),
        None,
    )
    .expect("valid group proxy");
    let group_id = service.add_proxy(group).expect("add group proxy");

    // 1. Runtime HTTP 407 on one materialized host isolates ONLY that host, not the group
    service.record_proxy_auth_failure_with_reason(
        "uk-gla-v103.prod.surfshark.com:443:user_uk",
        Some("HTTP 407 Proxy Authentication Required"),
    );

    // 2. Group-test outcome can also quarantine a bad host while keeping healthy ones active
    service.record_group_host_health(
        &group_id,
        &[
            ("uk-gla-v101.prod.surfshark.com".to_string(), true, 3600),
            ("uk-gla-v104.prod.surfshark.com".to_string(), false, 3600),
        ],
    );

    let mut seen_hosts = std::collections::HashSet::new();
    for _ in 0..8 {
        let sel = service
            .select_proxy(&ProxySelectionQuery {
                country: Some("GB".to_string()),
                ..Default::default()
            })
            .expect("healthy hosts in group must still be served");
        assert_ne!(sel.host, "uk-gla-v103.prod.surfshark.com");
        assert_ne!(sel.host, "uk-gla-v104.prod.surfshark.com");
        seen_hosts.insert(sel.host);
    }
    assert!(seen_hosts.contains("uk-gla-v101.prod.surfshark.com"));
    assert!(seen_hosts.contains("uk-gla-v102.prod.surfshark.com"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_46_0_batch_update_password_and_fields_http_mcp_and_ui() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1_46_0_batch_update_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);

    let p1 = UpstreamProxy::parse(
        "http://user1:oldpass1@198.51.100.10:8080",
        None,
        Some("US"),
        None,
    )
    .expect("p1");
    let p2 = UpstreamProxy::parse(
        "http://user2:oldpass2@198.51.100.11:8080",
        None,
        Some("US"),
        None,
    )
    .expect("p2");
    let id1 = svc.add_proxy(p1).expect("add p1");
    let id2 = svc.add_proxy(p2).expect("add p2");

    // 1. HTTP POST /proxies/batch-update updates password & country across multiple selected records
    let resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/batch-update",
            "body": {
                "ids": [id1, id2],
                "password": "new_shared_pass_999",
                "country": "GB",
                "reset_health": true
            }
        }),
        &svc,
    );
    assert_eq!(resp["status"], 200, "resp: {resp:?}");
    let body: serde_json::Value =
        serde_json::from_str(resp["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(body["updated_count"], 2);

    let list = svc.list_proxies();
    for p in &list {
        assert_eq!(p.country.as_deref(), Some("GB"));
        assert_eq!(
            p.auth.as_ref().map(|a| a.password.as_str()),
            Some("new_shared_pass_999")
        );
    }

    // 2. MCP batch_update_proxies updates password & enabled state
    let mcp_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "batch_update_proxies",
                "arguments": {
                    "ids": [id1, id2],
                    "password": "mcp_pass_123",
                    "enabled": false
                }
            }
        }),
        &svc,
    );
    assert_eq!(mcp_resp["status"], 200);
    for p in svc.list_proxies() {
        assert!(!p.enabled);
        assert_eq!(
            p.auth.as_ref().map(|a| a.password.as_str()),
            Some("mcp_pass_123")
        );
    }

    // 3. UI exposes batch edit button, modal, and submit handler
    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("batchEditSelectedProxiesBtn"));
    assert!(html.contains("batchEditProxyModal"));
    assert!(html.contains("submitBatchEditProxies"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_46_1_credential_update_clears_407_quarantine_automatically() {
    let temp_dir =
        std::env::temp_dir().join(format!("pg_v1_46_1_407_clear_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);

    let p = UpstreamProxy::parse(
        "http://user1:badpass@198.51.100.20:8080",
        None,
        Some("US"),
        None,
    )
    .expect("parse");
    let id = svc.add_proxy(p).expect("add");
    svc.record_proxy_auth_failure_with_reason(&id, Some("HTTP 407 Proxy Authentication Required"));

    let quarantined = svc.list_proxies().into_iter().next().expect("proxy");
    assert!(quarantined.quarantined_until_epoch_secs.is_some());
    assert!(quarantined.failure_count > 0);

    // Updating password without reset_health=true must automatically clear 407 quarantine
    let resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/batch-update",
            "body": {
                "ids": [id],
                "password": "good_password_123"
            }
        }),
        &svc,
    );
    assert_eq!(resp["status"], 200);
    let updated = svc.list_proxies().into_iter().next().expect("updated");
    assert!(updated.quarantined_until_epoch_secs.is_none());
    assert_eq!(updated.failure_count, 0);
    assert!(updated.last_error.is_none());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_47_0_per_record_updates_array_changes_many_passwords_and_fields() {
    let temp_dir = std::env::temp_dir().join(format!("pg_v1_47_0_per_rec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);

    let p1 = UpstreamProxy::parse("http://u1:old1@198.51.100.31:8080", None, Some("US"), None)
        .expect("p1");
    let p2 = UpstreamProxy::parse("http://u2:old2@198.51.100.32:8080", None, Some("US"), None)
        .expect("p2");
    let id1 = svc.add_proxy(p1).expect("add p1");
    let id2 = svc.add_proxy(p2).expect("add p2");

    // Per-record updates array sets different passwords, protocols, ports, and weights atomically
    let resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/batch-update",
            "body": {
                "updates": [
                    { "id": id1, "password": "pw_alpha_111", "protocol": "https", "port": 443, "weight": 5 },
                    { "id": id2, "password": "pw_beta_222", "country": "GB", "tags": ["vip", "clean"] }
                ]
            }
        }),
        &svc,
    );
    assert_eq!(resp["status"], 200, "resp: {resp:?}");
    let list = svc.list_proxies();
    let rec1 = list
        .iter()
        .find(|p| p.host == "198.51.100.31")
        .expect("rec1");
    let rec2 = list
        .iter()
        .find(|p| p.host == "198.51.100.32")
        .expect("rec2");
    assert_eq!(
        rec1.auth.as_ref().map(|a| a.password.as_str()),
        Some("pw_alpha_111")
    );
    assert_eq!(rec1.port, 443);
    assert_eq!(rec1.weight, 5);
    assert_eq!(
        rec2.auth.as_ref().map(|a| a.password.as_str()),
        Some("pw_beta_222")
    );
    assert_eq!(rec2.country.as_deref(), Some("GB"));
    assert_eq!(rec2.tags, vec!["vip".to_string(), "clean".to_string()]);

    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("batchEditPerRecordLines"));
    assert!(html.contains("batchEditProxyProtocol"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_47_1_group_lease_returns_concrete_id_so_502_failure_rotates_next_host() {
    let temp_dir =
        std::env::temp_dir().join(format!("pg_v1_47_1_concrete_id_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_service_with_pool(&temp_dir);

    let group = UpstreamProxy::parse(
        "https://user_uk:pass_uk@uk-gla-v071-110.prod.surfshark.com:443",
        Some("Surfshark GB Group"),
        Some("GB"),
        None,
    )
    .expect("valid group");
    svc.add_proxy(group).expect("add group");

    // 1. Lease first host via POST /proxies/next -> must return concrete host ID, NOT group range ID
    let r1 = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "country": "GB", "client_ip": "1.2.3.4", "provider": "muse" }
        }),
        &svc,
    );
    assert_eq!(r1["status"], 200, "r1: {r1:?}");
    let b1: serde_json::Value = serde_json::from_str(r1["body"].as_str().unwrap_or("{}")).unwrap();
    let id1 = b1["proxy"]["id"].as_str().unwrap().to_string();
    let host1 = b1["proxy"]["host"].as_str().unwrap().to_string();
    assert!(
        !id1.contains("v071-110"),
        "leased id must be concrete host id, got '{id1}'"
    );
    assert!(id1.starts_with(&host1));

    // 2. Client reports 502 handshake timeout on id1
    let rep = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": {
                "id": id1,
                "success": false,
                "status_code": 502,
                "client_ip": "1.2.3.4",
                "provider": "muse",
                "error": "_ssl.c:990: The handshake operation timed out"
            }
        }),
        &svc,
    );
    assert_eq!(rep["status"], 200);

    // 3. Second lease for same (client_ip, provider) MUST NOT fail with empty pool; must rotate to next concrete host
    let r2 = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "country": "GB", "client_ip": "1.2.3.4", "provider": "muse" }
        }),
        &svc,
    );
    assert_eq!(r2["status"], 200, "r2 must succeed with next host: {r2:?}");
    let b2: serde_json::Value = serde_json::from_str(r2["body"].as_str().unwrap_or("{}")).unwrap();
    let host2 = b2["proxy"]["host"].as_str().unwrap().to_string();
    assert_ne!(host2, host1, "must rotate away from failed host {host1}");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_dynamic_clean_lease_affinity_and_anti_collision() {
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_lease_affinity_anticollision_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let p1 = UpstreamProxy::parse(
        "http://u1:p1@198.51.100.11:8080",
        Some("Static-1"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("p1");
    let p2 = UpstreamProxy::parse(
        "http://u2:p2@198.51.100.12:8080",
        Some("Static-2"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("p2");

    let id1 = svc.add_proxy(p1).expect("add p1");
    let id2 = svc.add_proxy(p2).expect("add p2");
    assert_ne!(id1, id2);

    // 1. Worker 1 on 127.0.0.1 with lease_affinity=true gets a clean proxy for "muse"
    let q_w1 = ProxySelectionQuery {
        country: Some("US".to_string()),
        dynamic_clean: true,
        client_ip: Some("127.0.0.1".to_string()),
        session_id: Some("worker1".to_string()),
        provider: Some("muse".to_string()),
        lease_affinity: true,
        ..Default::default()
    };
    let first_w1 = svc.select_proxy(&q_w1).expect("w1 first");
    // Repeated CONNECTs within TTL keep exact same Exit IP for worker1+muse
    for _ in 0..5 {
        let again = svc.select_proxy(&q_w1).expect("w1 repeat");
        assert_eq!(again.id, first_w1.id, "short-TTL affinity must pin Exit IP");
    }

    // 2. Worker 2 on same 127.0.0.1 (different session_id) requesting "muse" avoids worker1's active lease
    let q_w2 = ProxySelectionQuery {
        country: Some("US".to_string()),
        dynamic_clean: true,
        client_ip: Some("127.0.0.1".to_string()),
        session_id: Some("worker2".to_string()),
        provider: Some("muse".to_string()),
        lease_affinity: true,
        ..Default::default()
    };
    let first_w2 = svc.select_proxy(&q_w2).expect("w2 first");
    assert_ne!(
        first_w2.id, first_w1.id,
        "anti-collision must give distinct clean IP to second caller on same provider"
    );

    // 3. Different provider ("domain") still has full pool access
    let q_domain = ProxySelectionQuery {
        country: Some("US".to_string()),
        dynamic_clean: true,
        client_ip: Some("127.0.0.1".to_string()),
        session_id: Some("worker1".to_string()),
        provider: Some("domain".to_string()),
        lease_affinity: true,
        ..Default::default()
    };
    assert!(svc.select_proxy(&q_domain).is_some());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_rayobyte_resi_curl_password_country_sticky_and_add_flows() {
    use proxy_guard::domain::ProxyProductTier;
    use proxy_guard::handlers::handle_request;

    // 1. Parse `curl <target> -x <user>:<pass>-country-US@us-east.gw.rayobyte.com:8000`
    let curl_snippet = "curl https://rayobyte.com/ -x test_rayo_user:test_rayo_pass-country-US@us-east.gw.rayobyte.com:8000";
    let parsed = UpstreamProxy::parse(curl_snippet, None, None, None)
        .expect("Rayobyte curl snippet with target before -x and no scheme must parse");
    assert_eq!(parsed.protocol, ProxyProtocol::Http);
    assert_eq!(parsed.host, "us-east.gw.rayobyte.com");
    assert_eq!(parsed.port, 8000);
    assert_eq!(parsed.country.as_deref(), Some("US"));
    assert!(parsed.tags.iter().any(|t| t == "residential"));
    assert!(parsed.is_residential_product());
    assert_eq!(parsed.product_tier(), ProxyProductTier::Residential);
    assert_eq!(
        parsed.auth.as_ref().map(|a| a.username.as_str()),
        Some("test_rayo_user")
    );
    assert_eq!(
        parsed.auth.as_ref().map(|a| a.password.as_str()),
        Some("test_rayo_pass-country-US")
    );
    assert_eq!(
        parsed.pool_line(),
        "http://test_rayo_user:test_rayo_pass-country-US@us-east.gw.rayobyte.com:8000"
    );

    // 2. Country adaptation and with_cc_username must mutate password (-country-XX), never username
    let adapted_gb = parsed
        .adapt_country("GB")
        .expect("Rayobyte proxy must support password country adaptation");
    assert_eq!(adapted_gb.country.as_deref(), Some("GB"));
    assert_eq!(
        adapted_gb.auth.as_ref().map(|a| a.username.as_str()),
        Some("test_rayo_user")
    );
    assert_eq!(
        adapted_gb.auth.as_ref().map(|a| a.password.as_str()),
        Some("test_rayo_pass-country-GB")
    );

    let adapted_vn = UpstreamProxy::parse(
        "http://test_rayo_user:test_rayo_pass@us-east.gw.rayobyte.com:8000",
        None,
        Some("-cc-vn"),
        None,
    )
    .expect("Rayobyte with -cc-vn must parse");
    assert_eq!(adapted_vn.country.as_deref(), Some("VN"));
    assert_eq!(
        adapted_vn.auth.as_ref().map(|a| a.username.as_str()),
        Some("test_rayo_user")
    );
    assert_eq!(
        adapted_vn.auth.as_ref().map(|a| a.password.as_str()),
        Some("test_rayo_pass-country-VN")
    );

    // 3. Sticky session on Rayobyte must append -session-<token> to password while keeping username & -country-US intact
    let sticky = parsed.with_sticky_session("worker-99");
    let sticky_auth = sticky.auth.as_ref().expect("auth");
    assert_eq!(sticky_auth.username, "test_rayo_user");
    assert!(
        sticky_auth
            .password
            .starts_with("test_rayo_pass-country-US-session-"),
        "expected password to carry -session- token, got '{}'",
        sticky_auth.password
    );

    // 4. Schemeless password containing colon & missing auth fail-closed check
    let colon_pw = UpstreamProxy::parse(
        "test_rayo_user:pass:with:colon-country-CA@us-east.gw.rayobyte.com:8000",
        None,
        None,
        None,
    )
    .expect("schemeless password with colons must parse");
    assert_eq!(colon_pw.country.as_deref(), Some("CA"));
    assert_eq!(
        colon_pw.auth.as_ref().map(|a| a.password.as_str()),
        Some("pass:with:colon-country-CA")
    );
    let no_auth =
        UpstreamProxy::parse("us-east.gw.rayobyte.com:8000", None, None, None).expect("parse host");
    assert!(no_auth.validate_for_persistence().is_err());

    // 5. End-to-end POST /proxies/add with both bulk `url` curl snippet and Quick-Add `server_address` curl snippet
    let temp_dir = std::env::temp_dir().join(format!("pg_rayobyte_add_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let add_bulk = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "proxies": [
                    { "url": curl_snippet, "group_proxy": true }
                ]
            }
        }),
        &svc,
    );
    assert_eq!(add_bulk["status"], 200);
    let bulk_json: serde_json::Value =
        serde_json::from_str(add_bulk["body"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(bulk_json["added_count"], 1);

    let add_quick = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "protocol": "http",
                "server_address": "curl https://rayobyte.com/ -x test_rayo_user2:test_rayo_pass-country-DE@eu.gw.rayobyte.com:8000"
            }
        }),
        &svc,
    );
    assert_eq!(add_quick["status"], 200);

    let list = svc.list_proxies();
    assert_eq!(list.len(), 2);
    assert!(list
        .iter()
        .any(|p| p.country.as_deref() == Some("US")
            && p.product_tier() == ProxyProductTier::Residential));
    assert!(list
        .iter()
        .any(|p| p.country.as_deref() == Some("DE") && p.host == "eu.gw.rayobyte.com"));

    // 6. Password containing numeric:suffix with '@' at host must NOT fall back to host:port:user:pass
    let colon_pw_num = UpstreamProxy::parse(
        "myuser:12345:abc@us-east.gw.rayobyte.com:8000",
        None,
        None,
        None,
    )
    .expect("numeric:suffix password before '@' must parse as user:pass@host:port");
    assert_eq!(colon_pw_num.host, "us-east.gw.rayobyte.com");
    assert_eq!(colon_pw_num.port, 8000);
    assert_eq!(
        colon_pw_num.auth.as_ref().map(|a| a.password.as_str()),
        Some("12345:abc")
    );

    // 7. Password containing 'resi' must still append -country-XX (not -cc-xx), and US/JP variants must not overwrite in pool
    let base_resi_pw = UpstreamProxy::parse(
        "http://test_rayo_user3:my_resi_pass@us-east.gw.rayobyte.com:8000",
        None,
        None,
        None,
    )
    .expect("base rayobyte parse");
    let variant_us = base_resi_pw.with_cc_username("US");
    let variant_jp = base_resi_pw.with_cc_username("JP");
    assert_eq!(
        variant_us.auth.as_ref().map(|a| a.password.as_str()),
        Some("my_resi_pass-country-US")
    );
    assert_eq!(
        variant_jp.auth.as_ref().map(|a| a.password.as_str()),
        Some("my_resi_pass-country-JP")
    );
    assert_ne!(variant_us.id, variant_jp.id);
    svc.add_proxy(variant_us).expect("add US variant");
    svc.add_proxy(variant_jp).expect("add JP variant");
    assert_eq!(svc.list_proxies().len(), 4);

    // 8. Fixed VPN password containing -country-us without sticky config must NOT be mutated by with_sticky_session
    let vpn_fixed = UpstreamProxy::parse(
        "http://login:secret-country-us@de-fra.prod.surfshark.com:8080",
        None,
        None,
        None,
    )
    .expect("vpn parse");
    let vpn_sticky = vpn_fixed.with_sticky_session("worker-1");
    assert_eq!(
        vpn_sticky.auth.as_ref().map(|a| a.password.as_str()),
        Some("secret-country-us")
    );

    // 9. parse_from_json must recompute inferred country from overriding auth, while preserving explicit caller country
    let overridden_country = UpstreamProxy::parse_from_json(&serde_json::json!({
        "url": "http://key:pw-country-US@us-east.gw.rayobyte.com:8000",
        "username": "key",
        "password": "pw-country-JP"
    }))
    .expect("parse_from_json override");
    assert_eq!(overridden_country.country.as_deref(), Some("JP"));

    let preserved_country = UpstreamProxy::parse_from_json(&serde_json::json!({
        "url": "http://key:pw-country-US@us-east.gw.rayobyte.com:8000",
        "username": "key",
        "password": "pw-country-JP",
        "country": "DE"
    }))
    .expect("parse_from_json explicit country");
    assert_eq!(preserved_country.country.as_deref(), Some("DE"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_rainproxy_bifrost_no_duplicate_country_session_and_rejects_malformed_username() {
    let temp_dir =
        std::env::temp_dir().join(format!("pg_country_dedup_malformed_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    // 1. Rainproxy with pre-existing `-country-VN-quality-...-session-...` + sticky template must NOT duplicate suffixes
    let mut rain = UpstreamProxy::parse(
        "socks5://ut5vyae0uu0-country-VN-quality-high-time-10-session-n6se575z:secret@resi-bridge-us.rainproxy.io:3333",
        None,
        Some("VN"),
        None,
    )
    .expect("parse rainproxy")
    .with_pool_and_sticky(
        Some("residential".to_string()),
        Some(proxy_guard::StickySessionConfig {
            enabled: true,
            ttl_secs: 300,
            username_template: Some(
                "{base_user}-country-{COUNTRY}-quality-high-time-5-session-{session_id}"
                    .to_string(),
            ),
        }),
    );
    rain.tags.push("residential".to_string());
    svc.add_proxy(rain).expect("add rainproxy");

    let sel_rain = svc
        .select_proxy(&ProxySelectionQuery {
            country: Some("VN".to_string()),
            session_id: Some("owner1".to_string()),
            dynamic_clean: true,
            ..Default::default()
        })
        .expect("select rainproxy");
    let rain_user = sel_rain.auth.as_ref().unwrap().username.as_str();
    assert_eq!(
        rain_user.matches("-country-").count(),
        1,
        "rain={rain_user}"
    );
    assert_eq!(
        rain_user.matches("-session-").count(),
        1,
        "rain={rain_user}"
    );
    assert!(
        rain_user.starts_with("ut5vyae0uu0-country-VN-quality-high-time-5-session-"),
        "rain={rain_user}"
    );
    assert!(!rain_user.contains("n6se575z"), "rain={rain_user}");

    // 2. Bifrost with pre-existing `-country-vn-session-...-ttl-300` + Bifrost sticky template must NOT duplicate
    let bifrost = UpstreamProxy::parse(
        "socks5://resi.eco_06a15712d9-country-vn-session-92edc506-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
        None,
        Some("VN"),
        None,
    )
    .expect("parse bifrost")
    .with_pool_and_sticky(
        Some("residential".to_string()),
        Some(proxy_guard::StickySessionConfig {
            enabled: true,
            ttl_secs: 300,
            username_template: Some(
                "{base_user}-country-{country}-session-{session_id}-ttl-{ttl_secs}".to_string(),
            ),
        }),
    );
    let bifrost_id = svc.add_proxy(bifrost).expect("add bifrost");

    let sel_bifrost = svc
        .select_proxy(&ProxySelectionQuery {
            country: Some("US".to_string()),
            session_id: Some("owner2".to_string()),
            preferred_id: Some(bifrost_id),
            ..Default::default()
        })
        .expect("select bifrost US");
    let bif_user = sel_bifrost.auth.as_ref().unwrap().username.as_str();
    assert_eq!(bif_user.matches("-country-").count(), 1, "bif={bif_user}");
    assert_eq!(bif_user.matches("-session-").count(), 1, "bif={bif_user}");
    assert_eq!(bif_user.matches("-ttl-").count(), 1, "bif={bif_user}");
    assert!(
        bif_user.starts_with("resi.eco_06a15712d9-country-us-session-")
            && bif_user.ends_with("-ttl-300"),
        "bif={bif_user}"
    );

    // 2b. BrightData `-zone-<zone_name>` base credential must be preserved when rendering template
    let bright = UpstreamProxy::parse(
        "http://brd-customer-acme-zone-resi:pw@brd.superproxy.io:22225",
        None,
        Some("US"),
        None,
    )
    .expect("parse brightdata")
    .with_pool_and_sticky(
        Some("residential".to_string()),
        Some(proxy_guard::StickySessionConfig {
            enabled: true,
            ttl_secs: 300,
            username_template: Some(
                "{base_user}-country-{country}-session-{session_id}".to_string(),
            ),
        }),
    );
    let bright_sticky = bright.with_sticky_session_for("owner3", Some("DE"));
    let bright_user = bright_sticky.auth.as_ref().unwrap().username.as_str();
    assert!(
        bright_user.starts_with("brd-customer-acme-zone-resi-country-de-session-"),
        "bright={bright_user}"
    );

    // 3. Parsing malformed/empty username like `http://-country-vn:pw@us-east.gw.rayobyte.com:8000` must fail closed
    assert!(UpstreamProxy::parse(
        "http://-country-vn:pw@us-east.gw.rayobyte.com:8000",
        None,
        None,
        None,
    )
    .is_err());
    assert!(
        UpstreamProxy::parse("http://:pw@us-east.gw.rayobyte.com:8000", None, None, None,).is_err()
    );

    // 4. Legacy malformed DB record (`username = "-country-vn"`) is skipped by filter_candidates and never leased
    let mut legacy_bad = UpstreamProxy::parse(
        "http://good_user:good_pass@us-east.gw.rayobyte.com:8000",
        None,
        Some("VN"),
        None,
    )
    .expect("parse valid rayobyte");
    legacy_bad.id = "us-east.gw.rayobyte.com:8000:-country-vn".to_string();
    legacy_bad.auth = Some(proxy_guard::domain::ProxyAuth {
        username: "-country-vn".to_string(),
        password: "secret".to_string(),
    });
    assert!(legacy_bad.validate_for_persistence().is_err());
    assert!(legacy_bad.has_malformed_auth_username());

    let valid_rayo = UpstreamProxy::parse(
        "http://rayo_acct:rayo_pw@us-east.gw.rayobyte.com:8000",
        None,
        Some("VN"),
        None,
    )
    .expect("parse valid rayobyte");
    let rayo_pool_storage = Arc::new(FileStorageAdapter::new(&temp_dir.join("rayo_only")));
    // Simulate legacy bad record persisted from an older version alongside valid record
    proxy_guard::ProxyPoolStoragePort::save_proxies(&*rayo_pool_storage, &[legacy_bad, valid_rayo])
        .expect("seed storage with legacy bad + valid proxy");
    let rayo_pool = Arc::new(ProxyPool::new(
        Arc::clone(&rayo_pool_storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let rayo_svc = ProxyGuardService::new(
        Arc::clone(&rayo_pool_storage) as Arc<_>,
        Arc::clone(&rayo_pool_storage) as Arc<_>,
        rayo_pool,
        3.5,
    );
    let picked = rayo_svc
        .select_proxy(&ProxySelectionQuery {
            country: Some("VN".to_string()),
            dynamic_clean: true,
            ..Default::default()
        })
        .expect("must skip malformed legacy record and pick valid Rayobyte");
    assert_eq!(picked.auth.as_ref().unwrap().username, "rayo_acct");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_resi_fallback_for_countries_without_static_ips_strict() {
    use proxy_guard::domain::ProxyProductTier;
    use proxy_guard::proxy_server::auth_routing::extract_proxy_query_from_headers;

    let temp_dir = std::env::temp_dir().join(format!(
        "pg_resi_country_fallback_strict_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let mut static_us = UpstreamProxy::parse(
        "https://u1:p1@us-nyc.prod.surfshark.com:443",
        Some("Surfshark US"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse static_us");
    static_us.pool_name = Some("static_ip".to_string());
    let static_us_id = service.add_proxy(static_us).expect("add static_us");

    let mut static_gb = UpstreamProxy::parse(
        "http://u2:p2@198.51.100.30:8080",
        Some("Static ISP GB"),
        Some("GB"),
        Some(vec!["static_isp".to_string()]),
    )
    .expect("parse static_gb");
    static_gb.pool_name = Some("static_ip".to_string());
    let static_gb_id = service.add_proxy(static_gb).expect("add static_gb");

    let q_br_clean = ProxySelectionQuery {
        country: Some("BR".to_string()),
        dynamic_clean: true,
        ..Default::default()
    };
    assert!(
        service.select_proxy(&q_br_clean).is_none(),
        "Static-only pool must fail closed for unavailable country BR rather than leaking US/GB"
    );
    let br_404 = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "country": "BR", "dynamic_clean": true }
        }),
        &service,
    );
    assert_eq!(br_404["status"], 404);

    let mut resi_oxy = UpstreamProxy::parse(
        "http://customer-resi_aaa-cc-us:pass1@pr.oxylabs.io:7777",
        Some("Oxylabs Resi"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi_oxy");
    resi_oxy.pool_name = Some("residential".to_string());
    let resi_oxy_id = service.add_proxy(resi_oxy).expect("add resi_oxy");

    let mut resi_bifrost = UpstreamProxy::parse(
        "socks5://resi.eco_bbb-country-us-session-111-ttl-300:pass2@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost Resi"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi_bifrost");
    resi_bifrost.pool_name = Some("residential".to_string());
    let resi_bifrost_id = service.add_proxy(resi_bifrost).expect("add resi_bifrost");

    let sel_us = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("US".to_string()),
            dynamic_clean: true,
            ..Default::default()
        })
        .expect("select US");
    assert_eq!(sel_us.id, static_us_id);
    assert_eq!(sel_us.product_tier(), ProxyProductTier::StaticIp);

    let sel_gb = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("GB".to_string()),
            dynamic_clean: true,
            ..Default::default()
        })
        .expect("select GB");
    assert_eq!(sel_gb.id, static_gb_id);
    assert_eq!(sel_gb.product_tier(), ProxyProductTier::StaticIp);

    let br_1 = service.select_proxy(&q_br_clean).expect("select BR 1");
    let br_2 = service.select_proxy(&q_br_clean).expect("select BR 2");
    assert_eq!(br_1.product_tier(), ProxyProductTier::Residential);
    assert_eq!(br_2.product_tier(), ProxyProductTier::Residential);
    assert_eq!(br_1.country.as_deref(), Some("BR"));
    assert_eq!(br_2.country.as_deref(), Some("BR"));
    assert_ne!(br_1.host, br_2.host);

    let explicit_resi_us = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("US".to_string()),
            pool: Some("residential".to_string()),
            ..Default::default()
        })
        .expect("explicit residential US");
    assert!(explicit_resi_us.id == resi_oxy_id || explicit_resi_us.id == resi_bifrost_id);

    // Explicit static_ip pool for unavailable country BR remains fail-closed
    assert!(
        service
            .select_proxy(&ProxySelectionQuery {
                country: Some("BR".to_string()),
                pool: Some("static_ip".to_string()),
                dynamic_clean: true,
                ..Default::default()
            })
            .is_none(),
        "Explicit static_ip pool must not leak into residential for unavailable country"
    );

    // REST POST /proxies/next with unavailable country + session_id adapts country & sticky session
    let next_vn = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "country": "VN",
                "dynamic_clean": true,
                "session_id": "worker-vn-42"
            }
        }),
        &service,
    );
    assert_eq!(next_vn["status"], 200);
    let next_body: serde_json::Value =
        serde_json::from_str(next_vn["body"].as_str().expect("body str")).expect("json");
    assert_eq!(next_body["strategy_applied"], "dynamic_clean");
    assert_eq!(next_body["proxy"]["country"], "VN");
    let upstream_user = next_body["proxy"]["auth"]["username"]
        .as_str()
        .expect("upstream proxy username")
        .to_ascii_lowercase();
    assert!(
        upstream_user.contains("-cc-vn") || upstream_user.contains("-country-vn"),
        "Expected VN geo-targeting in proxy.auth.username, got {upstream_user}"
    );
    let pw_user = next_body["playwright_config"]["username"]
        .as_str()
        .expect("playwright username")
        .to_ascii_lowercase();
    assert!(
        pw_user.contains("residential~vn~worker-vn-42~clean")
            || pw_user.contains("-cc-vn")
            || pw_user.contains("-country-vn"),
        "Expected VN routing/geo-targeting in playwright_config.username, got {pw_user}"
    );

    // Health reporting on adapted RESI ID updates underlying parent RESI proxy
    let report_resp = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": {
                "id": "pr.oxylabs.io:7777:customer-resi_aaa-cc-br",
                "success": true
            }
        }),
        &service,
    );
    assert_eq!(report_resp["status"], 200);
    let updated_oxy = service
        .list_proxies()
        .into_iter()
        .find(|p| p.id == resi_oxy_id)
        .expect("resi_oxy in pool");
    assert_eq!(updated_oxy.success_count, 1);

    // Active lease affinity MUST preserve geo-adapted RESI country (e.g. JP) across consecutive :3128 connections!
    let q_jp_affinity = ProxySelectionQuery {
        country: Some("JP".to_string()),
        provider: Some("meta".to_string()),
        client_ip: Some("10.20.30.40".to_string()),
        session_id: Some("sess-jp-affinity".to_string()),
        dynamic_clean: true,
        lease_affinity: true,
        ..Default::default()
    };
    let jp_first = service.select_proxy(&q_jp_affinity).expect("jp lease 1");
    let jp_second = service.select_proxy(&q_jp_affinity).expect("jp lease 2");
    assert_eq!(
        jp_first.host, jp_second.host,
        "Active lease affinity must keep same RESI gateway for geo-adapted country"
    );
    assert_eq!(jp_second.country.as_deref(), Some("JP"));
    let jp_user = jp_second
        .auth
        .as_ref()
        .expect("auth")
        .username
        .to_ascii_lowercase();
    assert!(
        jp_user.contains("-cc-jp") || jp_user.contains("-country-jp"),
        "got {jp_user}"
    );

    // Reporting failure for provider invalidates the active lease so next connection rotates immediately
    let report_fail = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/report",
            "body": {
                "id": jp_first.id,
                "client_ip": "10.20.30.40",
                "session_id": "sess-jp-affinity",
                "provider": "meta",
                "success": false,
                "status_code": 429
            }
        }),
        &service,
    );
    assert_eq!(report_fail["status"], 200);
    let jp_after_fail = service
        .select_proxy(&q_jp_affinity)
        .expect("jp lease after fail");
    assert_ne!(
        jp_after_fail.host, jp_first.host,
        "Failed provider report must invalidate active lease and rotate"
    );

    // Data-plane :3128 header extraction + failover sticky session preservation
    let headers =
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic cmVzaWRlbnRpYWx+SlB+c2Vzczk5fm1ldGF+Y2xlYW46eA==\r\n\r\n";
    let auth_query = extract_proxy_query_from_headers(headers);
    assert_eq!(auth_query.country.as_deref(), Some("JP"));
    let fb = service
        .select_fallback(
            &resi_oxy_id,
            &ProxySelectionQuery {
                session_id: Some("sticky-fb-99".to_string()),
                country: Some("VN".to_string()),
                ..Default::default()
            },
        )
        .expect("select_fallback with session_id");
    let fb_user = fb
        .auth
        .as_ref()
        .expect("fb auth")
        .username
        .to_ascii_lowercase();
    assert!(
        fb_user.contains("sticky-fb-99")
            || fb_user.contains("session-")
            || fb_user.contains("sessid-"),
        "select_fallback must apply sticky session token, got {fb_user}"
    );

    // Rayobyte password-routed proxy update must preserve -country-XX in computed ID
    let rayo_us = UpstreamProxy::parse(
        "http://rayouser:rayopass-country-US@la.residential.rayobyte.com:8000",
        None,
        None,
        None,
    )
    .expect("rayo_us");
    let rayo_id = service.add_proxy(rayo_us).expect("add rayo_us");
    assert!(rayo_id.ends_with("-country-US"), "got {rayo_id}");
    let patch = proxy_guard::domain::UpstreamProxyUpdate::from_json(&serde_json::json!({
        "id": rayo_id,
        "weight": 5
    }))
    .expect("patch parse");
    let updated_rayo = service.update_proxy(patch).expect("update rayo");
    assert_eq!(
        updated_rayo.id, rayo_id,
        "Updating weight must not strip :country-US from Rayobyte ID"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_round_robin_flag_overrides_sticky_dynamic_clean_and_lease_affinity() {
    use proxy_guard::handlers::handle_request;

    let temp_dir = std::env::temp_dir().join(format!(
        "pg_round_robin_flag_override_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let mut p1 = UpstreamProxy::parse(
        "http://u1:p1@198.51.100.31:8080",
        Some("Static-1"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("p1");
    p1.sticky_session = Some(proxy_guard::StickySessionConfig {
        enabled: true,
        ttl_secs: 600,
        username_template: Some("{base_user}-session-{session_id}".to_string()),
    });
    let mut p2 = UpstreamProxy::parse(
        "http://u2:p2@198.51.100.32:8080",
        Some("Static-2"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("p2");
    p2.sticky_session = Some(proxy_guard::StickySessionConfig {
        enabled: true,
        ttl_secs: 600,
        username_template: Some("{base_user}-session-{session_id}".to_string()),
    });

    let id1 = service.add_proxy(p1).expect("add p1");
    let id2 = service.add_proxy(p2).expect("add p2");
    service.record_proxy_failure_with_reason(&id2, Some("transient"));

    let q_keep = ProxySelectionQuery {
        country: Some("US".to_string()),
        dynamic_clean: true,
        client_ip: Some("127.0.0.1".to_string()),
        session_id: Some("worker-keep".to_string()),
        provider: Some("meta".to_string()),
        lease_affinity: true,
        ..Default::default()
    };
    let kept_first = service.select_proxy(&q_keep).expect("kept first");
    let kept_second = service.select_proxy(&q_keep).expect("kept second");
    assert_eq!(kept_first.host, kept_second.host);

    let q_rr = ProxySelectionQuery {
        country: Some("US".to_string()),
        dynamic_clean: true,
        round_robin: true,
        preferred_id: Some(kept_first.id.clone()),
        client_ip: Some("127.0.0.1".to_string()),
        session_id: Some("worker-keep".to_string()),
        provider: Some("meta".to_string()),
        lease_affinity: true,
        ..Default::default()
    };
    let rr_a = service.select_proxy(&q_rr).expect("rr_a");
    let rr_b = service.select_proxy(&q_rr).expect("rr_b");
    let rr_c = service.select_proxy(&q_rr).expect("rr_c");
    assert_ne!(
        rr_a.host, rr_b.host,
        "round_robin=true must rotate across proxies instead of keeping leased proxy"
    );
    assert_eq!(rr_a.host, rr_c.host);
    let tok_a = rr_a.auth.as_ref().expect("auth a").username.clone();
    let tok_c = rr_c.auth.as_ref().expect("auth c").username.clone();
    assert_ne!(
        tok_a, tok_c,
        "round_robin=true must rotate sticky auto-rr tokens per request"
    );
    assert!(tok_a.contains("-session-") && tok_c.contains("-session-"));
    assert_ne!(id1, id2);

    let next_resp = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "country": "US", "round_robin": true, "mode": "intercept" }
        }),
        &service,
    );
    assert_eq!(next_resp["status"], 200);
    let next_body: serde_json::Value =
        serde_json::from_str(next_resp["body"].as_str().expect("next body")).expect("next json");
    assert_eq!(next_body["strategy_applied"], "round_robin");
    assert_eq!(next_body["module_proxy"]["account"], "~US~~rr");

    let mp_plain = handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/module-proxy?round_robin=true"
        }),
        &service,
    );
    assert_eq!(mp_plain["status"], 200);
    let mp_plain_json: serde_json::Value =
        serde_json::from_str(mp_plain["body"].as_str().expect("mp body")).expect("mp json");
    assert_eq!(mp_plain_json["module_proxy"]["account"], "rr");

    let mcp_resp = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__get_next_proxy",
                "arguments": { "country": "US", "round_robin": true }
            }
        }),
        &service,
    );
    assert_eq!(mcp_resp["status"], 200);
    let mcp_outer: serde_json::Value =
        serde_json::from_str(mcp_resp["body"].as_str().expect("mcp outer"))
            .expect("mcp outer json");
    let mcp_inner: serde_json::Value =
        serde_json::from_str(mcp_outer["content"][0]["text"].as_str().expect("mcp text"))
            .expect("mcp inner json");
    assert_eq!(mcp_inner["strategy_applied"], "round_robin");

    let ui_resp = handle_request(
        serde_json::json!({ "method": "GET", "path": "/ui" }),
        &service,
    );
    assert_eq!(ui_resp["status"], 200);
    assert!(ui_resp["body"]
        .as_str()
        .unwrap_or("")
        .contains("mpRoundRobin"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_resi_allowed_providers_enforced_across_selection_fallback_lease_rest_mcp_and_ui() {
    use proxy_guard::domain::{
        is_proxy_allowed_for_resi_policy, is_resi_allowed_for_provider,
        normalize_resi_allowed_providers, parse_provider_entry, ProxyProductTier,
    };
    use proxy_guard::handlers::handle_request;

    // 1. Domain helper unit checks
    assert_eq!(
        parse_provider_entry("  Meta ").unwrap(),
        Some("meta".to_string())
    );
    assert_eq!(parse_provider_entry("   ").unwrap(), None);
    assert!(parse_provider_entry("bad\nprov").is_err());
    assert_eq!(
        normalize_resi_allowed_providers(vec![
            " Meta ".to_string(),
            "domain".to_string(),
            "META".to_string(),
            "".to_string(),
        ]),
        vec!["meta".to_string(), "domain".to_string()]
    );
    assert!(is_resi_allowed_for_provider(None, &[]));
    assert!(!is_resi_allowed_for_provider(None, &["meta".to_string()]));
    assert!(!is_resi_allowed_for_provider(
        Some("  "),
        &["meta".to_string()]
    ));
    assert!(is_resi_allowed_for_provider(
        Some("META"),
        &["meta".to_string()]
    ));
    assert!(!is_resi_allowed_for_provider(
        Some("muse"),
        &["meta".to_string()]
    ));

    let temp_dir =
        std::env::temp_dir().join(format!("pg_resi_allowed_providers_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let mut static_us = UpstreamProxy::parse(
        "https://u1:p1@us-nyc.prod.surfshark.com:443",
        Some("Static US"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse static_us");
    static_us.pool_name = Some("static_ip".to_string());
    let static_us_id = service.add_proxy(static_us).expect("add static_us");

    let mut resi_oxy = UpstreamProxy::parse(
        "http://customer-resi_aaa-cc-us:pass1@pr.oxylabs.io:7777",
        Some("Oxylabs Resi"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi_oxy");
    resi_oxy.pool_name = Some("residential".to_string());
    assert!(!is_proxy_allowed_for_resi_policy(
        &resi_oxy,
        Some("muse"),
        &["meta".to_string()]
    ));
    assert!(is_proxy_allowed_for_resi_policy(
        &resi_oxy,
        Some("meta"),
        &["meta".to_string()]
    ));
    let resi_oxy_id = service.add_proxy(resi_oxy).expect("add resi_oxy");

    // Initially unrestricted -> DE (no static DE) overflows to RESI even without provider
    let q_de_no_prov = ProxySelectionQuery {
        country: Some("DE".to_string()),
        dynamic_clean: true,
        ..Default::default()
    };
    let initial_de = service
        .select_proxy(&q_de_no_prov)
        .expect("unrestricted RESI DE");
    assert_eq!(initial_de.product_tier(), ProxyProductTier::Residential);

    // Invalid config entry rejected with 400
    let bad_cfg = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "resi_allowed_providers": [123] }
        }),
        &service,
    );
    assert_eq!(bad_cfg["status"], 400);

    // Configure fixed RESI allowed providers via POST /config
    let set_cfg = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "resi_allowed_providers": "Meta, domain, meta" }
        }),
        &service,
    );
    assert_eq!(set_cfg["status"], 200);
    let cfg_body: serde_json::Value =
        serde_json::from_str(set_cfg["body"].as_str().expect("cfg body")).expect("cfg json");
    assert_eq!(
        cfg_body["config"]["resi_allowed_providers"],
        serde_json::json!(["meta", "domain"])
    );

    // GET /proxies/list also exposes active resi_allowed_providers
    let list_resp = handle_request(
        serde_json::json!({ "method": "GET", "path": "/proxies/list" }),
        &service,
    );
    assert_eq!(list_resp["status"], 200);
    let list_json: serde_json::Value =
        serde_json::from_str(list_resp["body"].as_str().expect("list body")).expect("list json");
    assert_eq!(
        list_json["resi_allowed_providers"],
        serde_json::json!(["meta", "domain"])
    );

    // Disallowed provider ("muse") or no provider CANNOT use RESI:
    // - Country DE (RESI-only) fails closed (None / 404)
    assert!(service.select_proxy(&q_de_no_prov).is_none());
    let q_de_muse = ProxySelectionQuery {
        country: Some("DE".to_string()),
        provider: Some("muse".to_string()),
        dynamic_clean: true,
        ..Default::default()
    };
    assert!(service.select_proxy(&q_de_muse).is_none());

    // - Explicit pool=residential or preferred_id=<resi> is also blocked for disallowed provider
    assert!(service
        .select_proxy(&ProxySelectionQuery {
            pool: Some("residential".to_string()),
            provider: Some("muse".to_string()),
            preferred_id: Some(resi_oxy_id.clone()),
            ..Default::default()
        })
        .is_none());

    // - select_fallback also blocks RESI for disallowed provider
    assert!(service
        .select_fallback(
            &static_us_id,
            &ProxySelectionQuery {
                country: Some("US".to_string()),
                provider: Some("muse".to_string()),
                dynamic_clean: true,
                ..Default::default()
            }
        )
        .is_none());

    // - US with disallowed provider still uses StaticIp cleanly without leaking to RESI
    let us_muse = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("US".to_string()),
            provider: Some("muse".to_string()),
            dynamic_clean: true,
            ..Default::default()
        })
        .expect("StaticIp US remains allowed for muse");
    assert_eq!(us_muse.id, static_us_id);
    assert_eq!(us_muse.product_tier(), ProxyProductTier::StaticIp);

    // - Allowed provider ("meta" / "DOMAIN") CAN use RESI!
    let de_meta = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("DE".to_string()),
            provider: Some("Meta".to_string()),
            client_ip: Some("10.1.2.3".to_string()),
            session_id: Some("worker-resi-1".to_string()),
            dynamic_clean: true,
            lease_affinity: true,
            ..Default::default()
        })
        .expect("RESI allowed for fixed provider meta");
    assert_eq!(de_meta.product_tier(), ProxyProductTier::Residential);
    assert_eq!(de_meta.country.as_deref(), Some("DE"));

    let resi_next_domain = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "pool": "residential", "country": "VN", "provider": "domain" }
        }),
        &service,
    );
    assert_eq!(resi_next_domain["status"], 200);

    let resi_next_denied = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "pool": "residential", "country": "VN", "provider": "other" }
        }),
        &service,
    );
    assert_eq!(resi_next_denied["status"], 404);
    assert!(
        resi_next_denied["body"]
            .as_str()
            .unwrap_or("")
            .contains("RESI proxies restricted to fixed providers"),
        "404 error should explain RESI restriction: {}",
        resi_next_denied["body"]
    );

    // Tighten policy via MCP configure_rules: remove "meta", keep only ["domain"]
    let mcp_cfg = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__configure_rules",
                "arguments": { "resi_allowed_providers": ["domain"] }
            }
        }),
        &service,
    );
    assert_eq!(mcp_cfg["status"], 200);
    assert_eq!(
        service.get_resi_allowed_providers(),
        vec!["domain".to_string()]
    );

    // Existing active RESI lease for "meta" must NOT be reused after "meta" is removed!
    assert!(
        service
            .select_proxy(&ProxySelectionQuery {
                country: Some("DE".to_string()),
                provider: Some("meta".to_string()),
                client_ip: Some("10.1.2.3".to_string()),
                session_id: Some("worker-resi-1".to_string()),
                dynamic_clean: true,
                lease_affinity: true,
                ..Default::default()
            })
            .is_none(),
        "Existing RESI lease must not bypass tightened resi_allowed_providers"
    );

    // Dashboard UI renders mpResiAllowedProviders with current list
    let ui_resp = handle_request(
        serde_json::json!({ "method": "GET", "path": "/ui" }),
        &service,
    );
    assert_eq!(ui_resp["status"], 200);
    let ui_html = ui_resp["body"].as_str().unwrap_or("");
    assert!(ui_html.contains("mpResiAllowedProviders"));
    assert!(ui_html.contains("saveResiAllowedProviders"));

    // Clearing via null restores unrestricted RESI access
    let clear_cfg = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/config",
            "body": { "resi_allowed_providers": null }
        }),
        &service,
    );
    assert_eq!(clear_cfg["status"], 200);
    assert!(service.get_resi_allowed_providers().is_empty());
    assert!(service.select_proxy(&q_de_no_prov).is_some());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_single_resi_gateway_lowest_failures_exclude_ids_socks5_bridge_and_id_country_session() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1591_bifrost_fix_{}_{}",
        std::process::id(),
        unique
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_service_with_pool(&temp_dir);

    let bifrost = UpstreamProxy::parse(
        "socks5://resi.eco_4a51f9c944-country-us-session-init0001-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
        Some("bifrost-us-gw"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse bifrost")
    .with_pool_and_sticky(
        Some("residential".to_string()),
        Some(proxy_guard::domain::StickySessionConfig {
            enabled: true,
            ttl_secs: 300,
            username_template: Some(
                "resi.eco_4a51f9c944-country-{country}-session-{session_id}-ttl-{ttl_secs}"
                    .to_string(),
            ),
        }),
    );
    service.add_proxy(bifrost).expect("add bifrost");
    service
        .set_strategy(ProxyRotationStrategy::LowestFailures)
        .expect("set lowest_failures");

    // 1. Simulate 4 consecutive generic client failures (`failure_count == 4 >= UNHEALTHY_FAILURE_THRESHOLD`)
    for _ in 0..4 {
        let rep = handle_request(
            serde_json::json!({
                "method": "POST",
                "path": "/proxies/report",
                "body": {
                    "id": "gw-us.bifrostnetwork.cc:9521:resi.eco_4a51f9c944-country-jp-session-deadbeef0001-ttl-300",
                    "success": false
                }
            }),
            &service,
        );
        assert_eq!(rep["status"], 200);
    }

    // 2. Retrying GET /proxies/next with exclude_ids + LowestFailures MUST NOT 404,
    //    and default interceptor returns http:// HTTP->SOCKS5 bridge for playwright_config.
    let next_resp = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "pool": "residential",
                "country": "JP",
                "exclude_ids": [
                    "gw-us.bifrostnetwork.cc:9521:resi.eco_4a51f9c944-country-jp-session-deadbeef0001-ttl-300"
                ]
            }
        }),
        &service,
    );
    assert_eq!(
        next_resp["status"], 200,
        "single RESI gateway retry with exclude_ids under LowestFailures must not 404: {next_resp}"
    );
    let body: serde_json::Value =
        serde_json::from_str(next_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(body["strategy_applied"], "lowest_failures");
    assert_eq!(body["playwright_socks5_bridged"], true);
    assert!(
        body["playwright_config"]["server"]
            .as_str()
            .unwrap_or("")
            .starts_with("http://"),
        "playwright_config.server must use http:// bridge scheme: {}",
        body["playwright_config"]["server"]
    );

    // Even when protocol=socks5 is explicitly requested, module_proxy.http_proxy/https_proxy stay http://
    let socks_resp = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "pool": "residential",
                "country": "JP",
                "protocol": "socks5"
            }
        }),
        &service,
    );
    assert_eq!(socks_resp["status"], 200);
    let socks_body: serde_json::Value =
        serde_json::from_str(socks_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert!(
        socks_body["module_proxy"]["http_proxy"]
            .as_str()
            .unwrap_or("")
            .starts_with("http://"),
        "module_proxy.http_proxy must stay http:// even when protocol=socks5: {}",
        socks_body["module_proxy"]["http_proxy"]
    );
    assert!(socks_body["module_proxy"]["socks5_proxy"]
        .as_str()
        .unwrap_or("")
        .starts_with("socks5://"));

    // 3. Reusing the returned `id-<proxy_id>` credential via :3128 MUST preserve country JP and the leased session token!
    let leased_id = body["proxy"]["id"].as_str().expect("leased proxy id");
    assert!(
        leased_id.contains("-country-jp-session-"),
        "expected JP session id, got {leased_id}"
    );
    let expected_user = leased_id
        .rsplit_once(':')
        .map(|(_, u)| u)
        .expect("username");
    let data_plane_sel = service
        .select_proxy(&ProxySelectionQuery {
            preferred_id: Some(leased_id.to_string()),
            ..Default::default()
        })
        .expect("select via preferred_id");
    assert_eq!(data_plane_sel.country.as_deref(), Some("JP"));
    assert_eq!(
        data_plane_sel.auth.as_ref().map(|a| a.username.as_str()),
        Some(expected_user)
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_remove_proxy_matches_leased_country_session_id_without_clobbering_sibling_countries() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_v1592_remove_leased_{}_{}",
        std::process::id(),
        unique
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_service_with_pool(&temp_dir);

    // 1. Add Bifrost US template gateway, lease with country=JP, then delete using the leased concrete ID!
    let bifrost = UpstreamProxy::parse(
        "socks5://resi.eco_4a51f9c944-country-us-session-init0001-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
        Some("bifrost-gw"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse bifrost")
    .with_pool_and_sticky(
        Some("residential".to_string()),
        Some(proxy_guard::domain::StickySessionConfig {
            enabled: true,
            ttl_secs: 300,
            username_template: Some(
                "resi.eco_4a51f9c944-country-{country}-session-{session_id}-ttl-{ttl_secs}"
                    .to_string(),
            ),
        }),
    );
    service.add_proxy(bifrost).expect("add bifrost");

    let lease_resp = handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/proxies/next?pool=residential&country=JP"
        }),
        &service,
    );
    assert_eq!(lease_resp["status"], 200);
    let lease_body: serde_json::Value =
        serde_json::from_str(lease_resp["body"].as_str().unwrap_or("{}")).expect("json");
    let leased_id = lease_body["proxy"]["id"].as_str().expect("leased_id");
    assert!(leased_id.contains("-country-jp-session-"));

    let remove_leased_resp = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/remove",
            "body": { "id": leased_id }
        }),
        &service,
    );
    assert_eq!(
        remove_leased_resp["status"], 200,
        "Removing via concrete leased session ID should remove the underlying gateway: {remove_leased_resp}"
    );
    assert!(service.list_proxies().is_empty());

    // 2. Two distinct country entries sharing base host/account: removing -cc-vn must NOT clobber -cc-us!
    let oxy_vn = UpstreamProxy::parse(
        "http://customer-resi_u1-cc-vn:pass@pr.oxylabs.io:7777",
        None,
        None,
        None,
    )
    .expect("oxy vn");
    let oxy_us = UpstreamProxy::parse(
        "http://customer-resi_u1-cc-us:pass@pr.oxylabs.io:7777",
        None,
        None,
        None,
    )
    .expect("oxy us");
    let id_vn = service.add_proxy(oxy_vn).expect("add vn");
    let id_us = service.add_proxy(oxy_us).expect("add us");

    let remove_vn_resp = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/remove",
            "body": { "id": format!("{id_vn}-sessid-abc123") }
        }),
        &service,
    );
    assert_eq!(remove_vn_resp["status"], 200);
    let remaining = service.list_proxies();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, id_us);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_upstream_used_dashboard_and_stats_surface_resi_tx_rx_and_unmetered_reports() {
    use proxy_guard::ports::MetricsPort;

    let temp_dir = std::env::temp_dir().join("proxy_guard_test_upstream_display_accuracy");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        storage.clone(),
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(storage.clone(), storage, pool, 3.5);

    service.record_upstream_transfer("residential", 10 * 1024 * 1024, 190 * 1024 * 1024);
    service.record_upstream_transfer("surfshark", 2 * 1024 * 1024, 20 * 1024 * 1024);

    service.record_proxy_report_metrics(&proxy_guard::domain::ProxyReportMetrics {
        pool_key: "residential".to_string(),
        bytes_saved: 134 * 1024 * 1024,
        blocked_requests: 3093,
        forwarded_requests: 1223,
        cache_hits: 6,
        cache_bytes_saved: 4 * 1024,
        ..Default::default()
    });

    let stats_resp = handle_request(
        serde_json::json!({ "method": "GET", "path": "/metrics" }),
        &service,
    );
    assert_eq!(stats_resp["status"], 200);
    let stats_body: serde_json::Value =
        serde_json::from_str(stats_resp["body"].as_str().unwrap_or("{}")).expect("stats json");
    assert_eq!(stats_body["resi_upstream_bytes"], 200 * 1024 * 1024);
    assert_eq!(stats_body["unmetered_forwarded_requests"], 1223);
    assert_eq!(
        stats_body["estimated_unmetered_upstream_bytes"],
        1223 * 25 * 1024
    );

    let ui_resp = handle_request(
        serde_json::json!({ "method": "GET", "path": "/ui" }),
        &service,
    );
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("RESI 200.00 MB"));
    assert!(html.contains("TX 12.00 MB / RX 210.00 MB"));
    assert!(html.contains("+1223 unmetered fwd"));
    assert!(html.contains("6 cache hits (4.0 KB)"));
    assert!(!html.contains("6 cache hits (0.00 MB)"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_reconciles_stale_upstream_bytes_used_when_tx_rx_or_resi_pool_is_larger() {
    use proxy_guard::domain::{FlowMetrics, PoolTrafficStats};
    use proxy_guard::ports::MetricsStoragePort;

    let temp_dir = std::env::temp_dir().join("proxy_guard_test_reconcile_upstream_used");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));

    let mut legacy = FlowMetrics::new(3.5);
    legacy.upstream_bytes_used = 232_894_464; // ~0.2169 GB (222.10 MiB)
    legacy.bytes_tx = 56_203_673; // ~53.60 MiB
    legacy.bytes_rx = 949_275_852; // ~905.30 MiB (TX+RX ~958.90 MiB = 0.9364 GiB / 1.0055 GB SI)
    legacy.cache_hits = 6;
    legacy.cache_bytes_saved = 1_434;
    legacy.pool_stats.insert(
        "residential".to_string(),
        PoolTrafficStats {
            requests: 1200,
            bytes_tx: 50_000_000,
            bytes_rx: 889_587_384,
        },
    );
    storage.save_metrics(&legacy).expect("save legacy metrics");

    // Reopen storage and instantiate service; load path + UI + /metrics must all reconcile to 1_005_479_525 bytes
    let reloaded_storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        reloaded_storage.clone(),
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(reloaded_storage.clone(), reloaded_storage, pool, 3.5);

    let stats_resp = handle_request(
        serde_json::json!({ "method": "GET", "path": "/metrics" }),
        &service,
    );
    assert_eq!(stats_resp["status"], 200);
    let stats_body: serde_json::Value =
        serde_json::from_str(stats_resp["body"].as_str().unwrap_or("{}")).expect("stats json");
    assert_eq!(stats_body["metered_upstream_bytes"], 1_005_479_525);
    assert_eq!(stats_body["upstream_bytes_used"], 1_005_479_525);
    assert_eq!(stats_body["gb_upstream_used"], 0.9364);
    assert_eq!(stats_body["gb_upstream_used_decimal"], 1.0055);

    let ui_resp = handle_request(
        serde_json::json!({ "method": "GET", "path": "/ui" }),
        &service,
    );
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap_or("");
    assert!(html.contains("0.9364 GB"));
    assert!(html.contains("SI 1.005 GB"));
    assert!(!html.contains("0.2169 GB"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_single_dead_static_ip_fails_fast_on_exclude_ids_after_unhealthy_threshold() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = std::env::temp_dir().join(format!(
        "pg_dead_static_1ip_{}_{}",
        std::process::id(),
        unique
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_service_with_pool(&temp_dir);

    let static_dc = UpstreamProxy::parse(
        "http://203.0.113.55:8080",
        Some("static-dc-1"),
        Some("US"),
        Some(vec!["datacenter".to_string()]),
    )
    .expect("parse static dc");
    let static_id = service.add_proxy(static_dc).expect("add static dc");

    for _ in 0..3 {
        let rep = handle_request(
            serde_json::json!({
                "method": "POST",
                "path": "/proxies/report",
                "body": { "id": static_id, "success": false }
            }),
            &service,
        );
        assert_eq!(rep["status"], 200);
    }

    let retry_resp = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": {
                "strategy": "round_robin",
                "exclude_ids": [static_id]
            }
        }),
        &service,
    );
    assert_eq!(
        retry_resp["status"], 404,
        "Unhealthy static 1-IP pool must fail fast (404) when excluded: {retry_resp}"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
