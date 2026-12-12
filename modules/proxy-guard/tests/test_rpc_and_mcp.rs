use proxy_guard::domain::ProxyRotationStrategy;
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::sync::Arc;

fn make_test_service(temp_dir: &std::path::Path) -> ProxyGuardService {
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
fn test_rpc_health_endpoint() {
    let temp_dir = std::env::temp_dir().join(format!("pg_rpc_test_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    let req = json!({
        "method": "GET",
        "path": "/custom/proxy-guard/health"
    });

    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body_str = resp["body"].as_str().unwrap();
    assert!(body_str.contains("healthy"));
    assert!(body_str.contains("proxy-guard"));
}

#[test]
fn test_rpc_evaluate_url() {
    let temp_dir = std::env::temp_dir().join(format!("pg_rpc_eval_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    let req = json!({
        "method": "POST",
        "path": "/custom/proxy-guard/evaluate",
        "body": {
            "url": "https://www.google-analytics.com/analytics.js",
            "method": "GET",
            "resource_type": "script"
        }
    });

    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body_str = resp["body"].as_str().unwrap();
    assert!(body_str.contains("mock_script"));
}

#[test]
fn test_mcp_tool_invocation() {
    let temp_dir = std::env::temp_dir().join(format!("pg_mcp_test_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    let req = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": {
            "name": "proxy-guard__evaluate_url",
            "arguments": {
                "url": "https://connect.facebook.net/en_US/fbevents.js",
                "method": "GET"
            }
        }
    });

    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body_str = resp["body"].as_str().unwrap();
    assert!(body_str.contains("BLOCKED"));
    assert!(body_str.contains("fbevents.js"));
}

#[test]
fn test_mcp_optimize_flow_har_and_validation() {
    let temp_dir = std::env::temp_dir().join(format!("pg_mcp_har_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    // 1. HAR format with nested request.url and response.bodySize
    let req = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": {
            "name": "proxy-guard__optimize_flow",
            "arguments": {
                "requests": [
                    {
                        "request": {
                            "url": "https://www.google-analytics.com/analytics.js",
                            "method": "GET"
                        },
                        "response": {
                            "bodySize": 52000
                        }
                    },
                    {
                        "url": "https://example.com/api/products",
                        "method": "GET",
                        "size_bytes": 1000
                    }
                ]
            }
        }
    });

    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body_str = resp["body"].as_str().unwrap();
    assert!(body_str.contains("flow_summary"));
    assert!(body_str.contains("blocked_requests"));
    assert!(body_str.contains("forwarded_requests"));

    // 2. Validation error for entry missing both forms
    let invalid_req = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": {
            "name": "proxy-guard__optimize_flow",
            "arguments": {
                "requests": [
                    { "invalid_key": 123 }
                ]
            }
        }
    });
    let invalid_resp = handle_request(invalid_req, &service);
    let invalid_body = invalid_resp["body"].as_str().unwrap();
    assert!(invalid_body.contains("Invalid request entry"));
}

#[test]
fn test_models_endpoint_and_mcp() {
    let temp_dir = std::env::temp_dir().join(format!("pg_models_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    // 1. Direct /v1/models route
    let req = json!({
        "method": "GET",
        "path": "/v1/models"
    });
    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body_str = resp["body"].as_str().unwrap();
    assert!(body_str.contains("proxy-guard"));
    assert!(body_str.contains("model"));

    // 2. MCP tool proxy-guard__list_models
    let mcp_req = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": {
            "name": "proxy-guard__list_models",
            "arguments": {}
        }
    });
    let mcp_resp = handle_request(mcp_req, &service);
    assert_eq!(mcp_resp["status"], 200);
    let mcp_body = mcp_resp["body"].as_str().unwrap();
    assert!(mcp_body.contains("proxy-guard"));
}

#[test]
fn test_chat_completions_endpoint_and_url_evaluation() {
    let temp_dir = std::env::temp_dir().join(format!("pg_chat_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    // 1. Chat completion asking for status / bandwidth overview
    let status_req = json!({
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": {
            "messages": [
                { "role": "user", "content": "How much bandwidth have we saved?" }
            ]
        }
    });
    let status_resp = handle_request(status_req, &service);
    assert_eq!(status_resp["status"], 200);
    let status_body = status_resp["body"].as_str().unwrap();
    assert!(status_body.contains("chat.completion"));
    assert!(status_body.contains("Proxy Guard"));
    assert!(status_body.contains("Bandwidth Saved"));

    // 2. Chat completion asking to evaluate a URL
    let eval_req = json!({
        "method": "POST",
        "path": "/chat/completions",
        "body": {
            "messages": [
                { "role": "user", "content": "Can you check https://www.google-analytics.com/analytics.js please?" }
            ]
        }
    });
    let eval_resp = handle_request(eval_req, &service);
    assert_eq!(eval_resp["status"], 200);
    let eval_body = eval_resp["body"].as_str().unwrap();
    assert!(eval_body.contains("BLOCKED"));
    assert!(eval_body.contains("google-analytics.com"));

    // 3. MCP tool proxy-guard__chat
    let mcp_chat = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": {
            "name": "proxy-guard__chat",
            "arguments": {
                "prompt": "Evaluate https://quotes.toscrape.com"
            }
        }
    });
    let mcp_chat_resp = handle_request(mcp_chat, &service);
    assert_eq!(mcp_chat_resp["status"], 200);
    let mcp_chat_body = mcp_chat_resp["body"].as_str().unwrap();
    assert!(mcp_chat_body.contains("FORWARDED"));
}

#[test]
fn test_tools_list_and_header_dispatch() {
    let temp_dir = std::env::temp_dir().join(format!("pg_tools_list_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    // 1. /tools/list endpoint
    let req = json!({
        "method": "GET",
        "path": "/tools/list"
    });
    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    let tools = body["tools"].as_array().expect("Tools must be an array");
    assert!(tools.len() >= 6, "Must expose all registered MCP tools");
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(tool_names.contains(&"proxy-guard__evaluate_url"));
    assert!(tool_names.contains(&"proxy-guard__optimize_flow"));
    assert!(tool_names.contains(&"proxy-guard__chat"));
    assert!(tool_names.contains(&"proxy-guard__list_models"));

    // 2. Dispatch via x-mcp-tool header
    let header_req = json!({
        "method": "POST",
        "path": "/any-path",
        "headers": {
            "x-mcp-tool": "proxy-guard__list_models"
        },
        "body": {}
    });
    let header_resp = handle_request(header_req, &service);
    assert_eq!(header_resp["status"], 200);
    let header_body = header_resp["body"].as_str().unwrap();
    assert!(header_body.contains("proxy-guard"));
}

#[test]
fn test_not_found_and_bad_request_routes() {
    let temp_dir = std::env::temp_dir().join(format!("pg_err_routes_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    // 1. 404 Not Found
    let nf_req = json!({
        "method": "GET",
        "path": "/nonexistent/endpoint/404"
    });
    let nf_resp = handle_request(nf_req, &service);
    assert_eq!(nf_resp["status"], 404);
    assert!(nf_resp["body"].as_str().unwrap().contains("Not Found"));

    // 2. 400 Bad Request on invalid body format
    let bad_req = json!({
        "method": "POST",
        "path": "/evaluate",
        "body": "this is not valid json or object for evaluate"
    });
    let bad_resp = handle_request(bad_req, &service);
    assert_eq!(bad_resp["status"], 400);
}

#[test]
fn test_dashboard_ui_endpoint() {
    let temp_dir = std::env::temp_dir().join(format!("pg_ui_test_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    let req = json!({
        "method": "GET",
        "path": "/custom/proxy-guard/ui"
    });
    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body_str = resp["body"].as_str().unwrap();
    assert!(body_str.contains("Proxy Guard Dashboard"));
    assert!(body_str.contains("Data Optimized (GB Saved)"));
    assert!(body_str.contains("Data Optimization Efficiency"));
    assert!(body_str.contains("GB"));
    assert!(body_str.contains("Registered Upstream Proxies"));
    assert!(body_str.contains("Add Multiple Upstream Proxies"));
    // Action menu & navigation bar
    assert!(body_str.contains("id=\"actionMenu\""));
    assert!(body_str.contains("Actions"));
    assert!(body_str.contains("setStrategy('round_robin')"));
    assert!(body_str.contains("setDefaultRoute('direct')"));
    assert!(body_str.contains("resetMetrics()"));
    assert!(body_str.contains("exportMetricsJson()"));
    assert!(body_str.contains("toggleAutoRefresh()"));
    // SVG Charts & Split-Routing panel
    assert!(body_str.contains("<svg"));
    assert!(body_str.contains("Request Disposition Breakdown"));
    assert!(body_str.contains("Bandwidth Saved vs. Upstream Transfer"));
    assert!(body_str.contains("Traffic by Route / Proxy Pool"));
    assert!(body_str.contains("Proxy Pool Health"));
    assert!(body_str.contains("Split-Routing &amp; Filter Rules"));
    assert!(body_str.contains("toggleHttpCache(this.checked)"));
    assert!(body_str.contains(env!("CARGO_PKG_VERSION")));

    // Partial cache toggle via POST /rules preserves existing max_entries and domain_ttl_overrides
    let init_cache = handle_request(
        json!({
            "method": "POST",
            "path": "/rules",
            "body": {
                "cache": {
                    "enabled": true,
                    "max_entries": 2048,
                    "domain_ttl_overrides": { "orgsearch.domain.example": 3600 }
                }
            }
        }),
        &service,
    );
    assert_eq!(init_cache["status"], 200);
    let toggle_cache = handle_request(
        json!({
            "method": "POST",
            "path": "/rules",
            "body": { "cache": { "enabled": false } }
        }),
        &service,
    );
    assert_eq!(toggle_cache["status"], 200);
    let current_cache = service.http_cache().config();
    assert!(!current_cache.enabled);
    assert_eq!(current_cache.max_entries, 2048);
    assert_eq!(
        current_cache
            .domain_ttl_overrides
            .get("orgsearch.domain.example")
            .copied(),
        Some(3600)
    );

    // Base stripped mount paths (`""` and `"/"`) from gateway reverse proxy must also render UI
    for root_path in ["", "/"] {
        let root_resp = handle_request(json!({ "method": "GET", "path": root_path }), &service);
        assert_eq!(root_resp["status"], 200);
        assert!(root_resp["body"]
            .as_str()
            .unwrap()
            .contains("Proxy Guard Dashboard"));
    }
}

#[test]
fn test_dashboard_ui_renders_pool_charts_and_407_quarantine_restore() {
    use proxy_guard::{MetricsPort, ProxyPoolManagementPort};

    let temp_dir =
        std::env::temp_dir().join(format!("pg_ui_quarantine_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let service = make_test_service(&temp_dir);

    let proxy = proxy_guard::domain::UpstreamProxy::parse(
        "http://user:pass@pr.oxylabs.io:7777",
        Some("OxylabsJP"),
        Some("JP"),
        Some(vec!["residential".to_string()]),
    )
    .unwrap();
    let proxy_id = service.add_proxy(proxy).unwrap();
    service.record_proxy_auth_failure(&proxy_id);
    service.record_upstream_transfer("residential", 12_000, 48_000);
    service.record_upstream_transfer("direct", 4_000, 96_000);

    let req = json!({
        "method": "GET",
        "path": "/custom/proxy-guard/ui"
    });
    let resp = handle_request(req, &service);
    assert_eq!(resp["status"], 200);
    let body_str = resp["body"].as_str().unwrap();

    assert!(body_str.contains("407 Quarantined"));
    assert!(body_str.contains("unquarantineProxy"));
    assert!(body_str.contains("1 in 407 quarantine"));
    assert!(body_str.contains("residential"));
    assert!(body_str.contains("direct"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_dashboard_ui_reloads_persisted_logs_and_metrics_across_instances() {
    use proxy_guard::FlowOptimizerPort;

    let temp_dir =
        std::env::temp_dir().join(format!("pg_ui_persist_reload_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);

    // Instance A (e.g., proxy listener) intercepts a request and flushes metrics + logs to .state/
    let writer_service = make_test_service(&temp_dir);
    let _ = writer_service.evaluate_url(
        "https://www.google-analytics.com/g/collect?tid=G-TEST",
        "POST",
        Some("beacon"),
    );
    writer_service.flush_metrics().unwrap();

    // Instance B (e.g., fresh stdio-stream /ui request) starts cold on same base_dir
    let reader_service = make_test_service(&temp_dir);
    let resp = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/ui"
        }),
        &reader_service,
    );
    assert_eq!(resp["status"], 200);
    let html = resp["body"].as_str().unwrap();
    assert!(
        html.contains("www.google-analytics.com"),
        "Dashboard should reload persisted request_logs.json"
    );
    assert!(
        html.contains("1 blocked / 1 total"),
        "Dashboard should reload persisted metrics.json"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_readonly_service_drop_does_not_overwrite_newer_metrics() {
    use proxy_guard::{FlowOptimizerPort, MetricsPort};

    let temp_dir =
        std::env::temp_dir().join(format!("pg_readonly_drop_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);

    // 1. Read-only service starts while metrics.json is still empty (0 requests)
    let readonly_service = make_test_service(&temp_dir);

    // 2. Concurrent writer service records traffic and flushes to disk
    {
        let writer_service = make_test_service(&temp_dir);
        let _ = writer_service.evaluate_url(
            "https://www.google-analytics.com/analytics.js",
            "GET",
            Some("script"),
        );
        writer_service.flush_metrics().unwrap();
    }

    // 3. Dropping the read-only service MUST NOT clobber metrics.json back to 0
    drop(readonly_service);

    // 4. Fresh service verifies metrics.json still has total_requests == 1
    let verifier = make_test_service(&temp_dir);
    let metrics = verifier.get_metrics();
    assert_eq!(metrics.total_requests, 1);
    assert_eq!(metrics.blocked_requests, 1);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_proxy_next_and_report_persist_to_live_logs_and_ui() {
    use proxy_guard::ProxyPoolManagementPort;

    let temp_dir =
        std::env::temp_dir().join(format!("pg_lease_report_logs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);

    let service = make_test_service(&temp_dir);
    let proxy = proxy_guard::domain::UpstreamProxy::parse(
        "http://user:pass@pr.oxylabs.io:7777",
        Some("OxylabsTest"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .unwrap();
    let proxy_id = service.add_proxy(proxy).unwrap();

    // 1. Lease proxy via /proxies/next
    let next_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/next",
            "body": { "country": "US" }
        }),
        &service,
    );
    assert_eq!(next_resp["status"], 200);

    // 2. Report failure via /proxies/report
    let report_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": { "id": proxy_id, "success": false, "status_code": 407 }
        }),
        &service,
    );
    assert_eq!(report_resp["status"], 200);

    // 3. Fresh instance rendering /ui should see both persisted events in Live Logs
    let reader = make_test_service(&temp_dir);
    let ui_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/ui"
        }),
        &reader,
    );
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap();
    assert!(html.contains("LEASE"));
    assert!(html.contains("Leased (round_robin)"));
    assert!(html.contains("REPORT"));
    assert!(html.contains("Quarantined (407)"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_config_endpoint_get_and_post() {
    let temp_dir = std::env::temp_dir().join(format!("pg_config_test_{}", std::process::id()));
    let service = make_test_service(&temp_dir);

    // 1. GET /modules/proxy-guard/config returns default JSON config
    let get_req = json!({
        "method": "GET",
        "path": "/modules/proxy-guard/config"
    });
    let get_resp = handle_request(get_req, &service);
    assert_eq!(get_resp["status"], 200);
    let body: Value = serde_json::from_str(get_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["rotation_strategy"], "round_robin");
    assert_eq!(body["block_analytics"], true);
    assert_eq!(body["block_ads"], true);

    // 2. POST /modules/proxy-guard/config updates multi-proxy pool and rotation strategy
    let post_req = json!({
        "method": "POST",
        "path": "/modules/proxy-guard/config",
        "body": {
            "upstream_proxy_pool": "http://user1:pass1@proxy1.com:8080\nhttp://user2:pass2@proxy2.com:8080",
            "rotation_strategy": "lowest_failures",
            "block_media": false,
            "cost_per_gb_usd": 4.2
        }
    });
    let post_resp = handle_request(post_req, &service);
    assert_eq!(post_resp["status"], 200);
    let post_body: Value = serde_json::from_str(post_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(post_body["status"], "success");
    assert_eq!(post_body["config"]["rotation_strategy"], "lowest_failures");
    assert_eq!(post_body["config"]["block_media"], false);
    assert_eq!(post_body["config"]["cost_per_gb_usd"], 4.2);
    assert!(post_body["config"]["upstream_proxy_pool"]
        .as_str()
        .unwrap()
        .contains("proxy1.com"));

    // 3. GET /modules/proxy-guard/config with text/html Accept header returns dashboard HTML
    let html_req = json!({
        "method": "GET",
        "path": "/modules/proxy-guard/config",
        "headers": {
            "accept": "text/html,application/xhtml+xml"
        }
    });
    let html_resp = handle_request(html_req, &service);
    assert_eq!(html_resp["status"], 200);
    assert!(html_resp["body"]
        .as_str()
        .unwrap()
        .contains("Proxy Guard Dashboard"));

    // 4. GET /config alias also works
    let alias_req = json!({
        "method": "GET",
        "path": "/config"
    });
    let alias_resp = handle_request(alias_req, &service);
    assert_eq!(alias_resp["status"], 200);
}

#[test]
fn test_request_logs_api_and_mcp() {
    use proxy_guard::ports::{FlowOptimizerPort, MetricsPort};
    let temp_dir = std::env::temp_dir().join(format!("pg_logs_test_{}", std::process::id()));
    let service = make_test_service(&temp_dir);
    service.reset_metrics();

    // 1. Initially empty logs
    let req_logs_empty = json!({
        "method": "GET",
        "path": "/custom/proxy-guard/logs"
    });
    let resp_empty = handle_request(req_logs_empty, &service);
    assert_eq!(resp_empty["status"], 200);
    let body_empty: Value = serde_json::from_str(resp_empty["body"].as_str().unwrap()).unwrap();
    assert_eq!(body_empty["logs_count"], 0);
    assert_eq!(body_empty["request_reduction_percentage"], 0.0);

    // 2. Intercept a blocked request and an allowed request
    let _ = service.evaluate_url("https://www.google-analytics.com/analytics.js", "GET", None);
    let _ = service.evaluate_url("https://api.ipify.org?format=json", "GET", None);

    // 3. Query GET /custom/proxy-guard/logs
    let req_logs = json!({
        "method": "GET",
        "path": "/custom/proxy-guard/logs?limit=10"
    });
    let resp = handle_request(req_logs, &service);
    assert_eq!(resp["status"], 200);
    let body: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["logs_count"], 2);
    assert_eq!(body["total_requests"], 2);
    assert_eq!(body["blocked_requests"], 1);
    assert_eq!(body["forwarded_requests"], 1);
    assert_eq!(body["request_reduction_percentage"], 50.0);

    let logs = body["logs"].as_array().unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0]["host"], "api.ipify.org");
    assert_eq!(logs[0]["action"], "Forwarded (Upstream)");
    assert_eq!(logs[1]["host"], "www.google-analytics.com");
    assert!(logs[1]["action"].as_str().unwrap().contains("Mocked"));

    // 4. Query via MCP tool proxy-guard__get_request_logs
    let mcp_req = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": {
            "name": "proxy-guard__get_request_logs",
            "arguments": { "limit": 5 }
        }
    });
    let mcp_resp = handle_request(mcp_req, &service);
    assert_eq!(mcp_resp["status"], 200);
    let mcp_body: Value = serde_json::from_str(mcp_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_body["isError"], false);

    // 5. POST /custom/proxy-guard/logs/clear
    let clear_req = json!({
        "method": "POST",
        "path": "/custom/proxy-guard/logs/clear"
    });
    let clear_resp = handle_request(clear_req, &service);
    assert_eq!(clear_resp["status"], 200);
    assert_eq!(service.get_request_logs(10).len(), 0);
}

#[test]
fn test_v1_21_0_report_proxy_updates_metrics_gateway_db_and_ui() {
    use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy};
    use proxy_guard::ports::ProxyPoolManagementPort;
    use proxy_guard::proxy_pool::ProxyPool;
    use proxy_guard::service::ProxyGuardService;
    use proxy_guard::storage::GatewaySqliteStorage;
    use std::sync::Arc;

    let temp_dir = std::env::temp_dir().join(format!("pg_v121_report_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let _ = std::fs::create_dir_all(&temp_dir);
    let db_path = temp_dir.join("gateway.db");

    {
        let sqlite =
            Arc::new(GatewaySqliteStorage::open(&db_path, &temp_dir).expect("open gateway sqlite"));
        let pool = Arc::new(ProxyPool::new(
            Arc::clone(&sqlite) as Arc<_>,
            ProxyRotationStrategy::LowestFailures,
        ));
        let svc = ProxyGuardService::new(
            Arc::clone(&sqlite) as Arc<_>,
            Arc::clone(&sqlite) as Arc<_>,
            pool,
            3.5,
        );
        let proxy = UpstreamProxy::parse(
            "http://user:pass@pr.oxylabs.io:7777",
            Some("oxy-1"),
            Some("JP"),
            None,
        )
        .expect("parse proxy")
        .with_pool_and_sticky(Some("oxylabs-lade1".to_string()), None);
        let proxy_id = svc.add_proxy(proxy).expect("add proxy");

        // 1. Bare /proxies/report without explicit byte counters still updates pool & request metrics
        let bare = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/report",
                "body": { "id": proxy_id, "success": true }
            }),
            &svc,
        );
        assert_eq!(bare["status"], 200);
        let bare_body: Value = serde_json::from_str(bare["body"].as_str().unwrap()).unwrap();
        assert_eq!(bare_body["metrics_recorded"], true);

        // 2. Telemetry-enriched /proxies/report updates blocked, saved bytes, and TX/RX
        let rich = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/report",
                "body": {
                    "id": proxy_id,
                    "success": true,
                    "blocked_requests": 20,
                    "forwarded_requests": 5,
                    "direct_bypassed_requests": 5,
                    "bytes_saved": 8_500_000,
                    "bytes_tx": 120_000,
                    "bytes_rx": 480_000
                }
            }),
            &svc,
        );
        assert_eq!(rich["status"], 200);
        svc.flush_dirty_state().expect("flush metrics & logs");
    }

    // 3. Reopen from gateway.db in fresh service instance and inspect /metrics and /ui
    let sqlite2 =
        Arc::new(GatewaySqliteStorage::open(&db_path, &temp_dir).expect("reopen gateway sqlite"));
    let pool2 = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite2) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    let reader = ProxyGuardService::new(
        Arc::clone(&sqlite2) as Arc<_>,
        Arc::clone(&sqlite2) as Arc<_>,
        pool2,
        3.5,
    );

    let metrics_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/metrics"
        }),
        &reader,
    );
    assert_eq!(metrics_resp["status"], 200);
    let m: Value = serde_json::from_str(metrics_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(m["total_requests"], 31);
    assert_eq!(m["blocked_requests"], 20);
    assert_eq!(m["bytes_saved"], 8_500_000);
    assert_eq!(m["pool_stats"]["oxylabs-lade1"]["requests"], 31);
    assert_eq!(m["pool_stats"]["oxylabs-lade1"]["bytes_tx"], 120_000);
    assert_eq!(m["pool_stats"]["oxylabs-lade1"]["bytes_rx"], 480_000);

    let ui_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/ui"
        }),
        &reader,
    );
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap();
    assert!(html.contains("oxylabs-lade1"));
    assert!(html.contains("2 OK / 0 fails"));
    assert!(html.contains("8.11 MB saved"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_26_0_request_logs_capture_and_render_client_ip() {
    use proxy_guard::storage::GatewaySqliteStorage;
    let temp_dir = std::env::temp_dir().join("pg_test_v1_26_0_client_ip_logs");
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

    // 1. /evaluate extracts client IP from X-Forwarded-For (first hop)
    let eval_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/evaluate",
            "headers": { "X-Forwarded-For": "198.51.100.42, 10.0.0.1" },
            "body": { "url": "https://www.google-analytics.com/analytics.js", "method": "GET" }
        }),
        &svc,
    );
    assert_eq!(eval_resp["status"], 200);

    // 2. /proxies/add + /proxies/next records client IP from X-Real-IP on LEASE log
    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": { "url": "http://user:pass@1.2.3.4:8080" }
        }),
        &svc,
    );
    assert_eq!(add_resp["status"], 200);

    let next_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/proxies/next",
            "headers": [["x-real-ip", "203.0.113.77:54321"]]
        }),
        &svc,
    );
    assert_eq!(next_resp["status"], 200);

    // 3. /logs returns client_ip on each entry (persisted in SQLite)
    let logs_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/logs" }),
        &svc,
    );
    assert_eq!(logs_resp["status"], 200);
    let logs_body: Value = serde_json::from_str(logs_resp["body"].as_str().unwrap()).unwrap();
    let logs = logs_body["logs"].as_array().expect("logs array");
    assert!(logs
        .iter()
        .any(|l| l["client_ip"] == "198.51.100.42" && l["method"] == "GET"));
    assert!(logs
        .iter()
        .any(|l| l["client_ip"] == "203.0.113.77" && l["method"] == "LEASE"));

    // 4. /ui renders Client IP column and displays both client IPs
    let ui_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/ui" }),
        &svc,
    );
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap();
    assert!(html.contains("<th>Client IP</th>"));
    assert!(html.contains("198.51.100.42"));
    assert!(html.contains("203.0.113.77"));

    // 5. Reporting a proxy failure with an error message surfaces last_error in /proxies/list and /ui
    let fail_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": "1.2.3.4:8080:user",
                "success": false,
                "status_code": 502,
                "error": "Upstream connection refused by 1.2.3.4:8080"
            }
        }),
        &svc,
    );
    assert_eq!(fail_resp["status"], 200);

    let list_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/proxies/list" }),
        &svc,
    );
    assert_eq!(list_resp["status"], 200);
    let list_body: Value = serde_json::from_str(list_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        list_body["proxies"][0]["last_error"],
        "Upstream connection refused by 1.2.3.4:8080"
    );
    assert!(list_body["proxies"][0]["last_error_at"].is_string());

    let ui_err_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/ui" }),
        &svc,
    );
    assert_eq!(ui_err_resp["status"], 200);
    assert!(ui_err_resp["body"]
        .as_str()
        .unwrap()
        .contains("Upstream connection refused by 1.2.3.4:8080"));

    // Accumulate multiple failures (e.g. 5 failures -> Failing), then a single success must reset failure_count to 0
    for _ in 0..4 {
        let _ = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/report",
                "body": {
                    "id": "1.2.3.4:8080:user",
                    "success": false,
                    "error": "Upstream connection refused by 1.2.3.4:8080"
                }
            }),
            &svc,
        );
    }
    let list_failing = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/proxies/list" }),
        &svc,
    );
    let list_failing_body: Value =
        serde_json::from_str(list_failing["body"].as_str().unwrap()).unwrap();
    assert_eq!(list_failing_body["proxies"][0]["failure_count"], 5);

    // A single verified success (Test OK / Restore) resets failure_count to 0 and clears last_error
    let ok_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": { "id": "1.2.3.4:8080:user", "success": true }
        }),
        &svc,
    );
    assert_eq!(ok_resp["status"], 200);
    let list_after = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/proxies/list" }),
        &svc,
    );
    let list_after_body: Value =
        serde_json::from_str(list_after["body"].as_str().unwrap()).unwrap();
    assert_eq!(list_after_body["proxies"][0]["failure_count"], 0);
    assert!(list_after_body["proxies"][0].get("last_error").is_none());

    // 6. Client 404 lease failure and report failure without error field both log clear error messages
    let lease_404 = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/proxies/next?country=ZZ",
            "headers": { "X-Forwarded-For": "198.51.100.88" }
        }),
        &svc,
    );
    assert_eq!(lease_404["status"], 404);

    let report_no_err = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "headers": { "X-Real-IP": "198.51.100.88" },
            "body": { "id": "1.2.3.4:8080:user", "success": false }
        }),
        &svc,
    );
    assert_eq!(report_no_err["status"], 200);

    let logs_err_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/logs" }),
        &svc,
    );
    let logs_err_body: Value =
        serde_json::from_str(logs_err_resp["body"].as_str().unwrap()).unwrap();
    let logs_arr = logs_err_body["logs"].as_array().expect("logs");
    assert!(logs_arr.iter().any(|l| l["action"] == "Lease Failed (404)"
        && l["client_ip"] == "198.51.100.88"
        && l["reason"]
            .as_str()
            .unwrap_or("")
            .contains("No healthy upstream proxy")));

    let list_with_fallback = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/proxies/list" }),
        &svc,
    );
    let list_fb_body: Value =
        serde_json::from_str(list_with_fallback["body"].as_str().unwrap()).unwrap();
    // Client-IP-scoped failure isolates 198.51.100.88 without poisoning global last_error
    assert!(list_fb_body["proxies"][0]["last_error"].is_null());
    assert!(logs_arr.iter().any(|l| {
        l["action"] == "Client Blocked (198.51.100.88)" && l["client_ip"] == "198.51.100.88"
    }));

    let ui_fail_html = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/ui" }),
        &svc,
    );
    assert!(ui_fail_html["body"]
        .as_str()
        .unwrap()
        .contains("<span class='badge err'>Lease Failed (404)</span>"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_37_0_rule_crud_cache_clear_restore_all_and_ui_controls() {
    let temp_dir = std::env::temp_dir().join(format!("pg_v137_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let svc = make_test_service(&temp_dir);

    // 1. Add pool route + whitelist domain
    let add_rules_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/rules",
            "body": {
                "add_pool_routes": [{ "domain": "api.example.org", "pool": "residential" }],
                "add_whitelist_domains": ["trusted.example.com"]
            }
        }),
        &svc,
    );
    assert_eq!(add_rules_resp["status"], 200);

    // 2. GET /rules exposes rules, whitelist, default_route, cache
    let get_rules_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/rules" }),
        &svc,
    );
    assert_eq!(get_rules_resp["status"], 200);
    let rules_body: Value = serde_json::from_str(get_rules_resp["body"].as_str().unwrap()).unwrap();
    assert!(rules_body["whitelist"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d == "trusted.example.com"));
    assert!(rules_body["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == "pool:exact:api.example.org"));

    // 3. Toggle custom rule off -> on, then remove rule + whitelist domain
    let toggle_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/rules",
            "body": {
                "toggle_rules": [{ "id": "pool:exact:api.example.org", "enabled": false }]
            }
        }),
        &svc,
    );
    assert_eq!(toggle_resp["status"], 200);

    let eval_paused = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/evaluate",
            "body": { "url": "https://api.example.org/data", "method": "GET" }
        }),
        &svc,
    );
    let eval_paused_body: Value =
        serde_json::from_str(eval_paused["body"].as_str().unwrap()).unwrap();
    assert_eq!(eval_paused_body["action"], "forward_upstream");

    // 4. UI renders new filter/routing/cache/batch controls
    let ui_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/ui" }),
        &svc,
    );
    let ui_html = ui_resp["body"].as_str().unwrap();
    assert!(ui_html.contains("proxySearch"));
    assert!(ui_html.contains("proxyPoolFilter"));
    assert!(ui_html.contains("customRulesTable"));
    assert!(ui_html.contains("costPerGbInput"));
    assert!(ui_html.contains("cacheTtlInput"));
    assert!(ui_html.contains("log-action-chip"));
    assert!(ui_html.contains("Test All"));
    assert!(ui_html.contains("Restore Unhealthy"));

    let remove_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/rules",
            "body": {
                "remove_rule_ids": ["pool:exact:api.example.org"],
                "remove_whitelist_domains": ["trusted.example.com"]
            }
        }),
        &svc,
    );
    assert_eq!(remove_resp["status"], 200);

    let after_remove = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/rules" }),
        &svc,
    );
    let after_body: Value = serde_json::from_str(after_remove["body"].as_str().unwrap()).unwrap();
    assert!(!after_body["whitelist"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d == "trusted.example.com"));
    assert!(!after_body["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == "pool:exact:api.example.org"));

    // 5. POST /cache/clear succeeds
    let clear_cache = handle_request(
        json!({ "method": "POST", "path": "/custom/proxy-guard/cache/clear" }),
        &svc,
    );
    assert_eq!(clear_cache["status"], 200);
    let clear_body: Value = serde_json::from_str(clear_cache["body"].as_str().unwrap()).unwrap();
    assert_eq!(clear_body["cleared"], true);

    // 6. Add proxy, quarantine with 407, then restore-all
    let add_proxy = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/add",
            "body": { "url": "http://u:p@198.51.100.10:8080" }
        }),
        &svc,
    );
    assert_eq!(add_proxy["status"], 200);
    let _ = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": { "id": "198.51.100.10:8080:u", "success": false, "status_code": 407 }
        }),
        &svc,
    );
    let restore_resp = handle_request(
        json!({ "method": "POST", "path": "/custom/proxy-guard/proxies/restore-all" }),
        &svc,
    );
    assert_eq!(restore_resp["status"], 200);
    let restore_body: Value = serde_json::from_str(restore_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(restore_body["restored_count"], 1);

    // 7. Sibling pool with dirty batched health picks up soft-failure reset across shared storage
    let daemon_pool = Arc::new(proxy_guard::proxy_pool::ProxyPool::new(
        Arc::new(proxy_guard::storage::FileStorageAdapter::new(&temp_dir)),
        proxy_guard::domain::ProxyRotationStrategy::RoundRobin,
    ));
    let daemon_svc = Arc::new(proxy_guard::service::ProxyGuardService::new(
        Arc::new(proxy_guard::storage::FileStorageAdapter::new(&temp_dir)),
        Arc::new(proxy_guard::storage::FileStorageAdapter::new(&temp_dir)),
        daemon_pool,
        3.5,
    ));
    daemon_svc.enable_daemon_batching();
    // Simulate in-memory dirty health + soft failure inside daemon while sibling UI service resets it
    daemon_svc.record_proxy_failure_with_reason("198.51.100.10:8080:u", Some("timeout"));
    svc.reload_live_state();
    // Save a soft failure on svc storage so restore-all clears & bumps health_reset_seq
    svc.record_proxy_failure_with_reason("198.51.100.10:8080:u", Some("upstream reset"));
    let reset_resp = handle_request(
        json!({ "method": "POST", "path": "/custom/proxy-guard/proxies/restore-all" }),
        &svc,
    );
    assert_eq!(reset_resp["status"], 200);
    // Daemon forces reload -> picks up soft reset even though dirty_health_count was > 0
    daemon_svc.reload_live_state();
    let daemon_list = daemon_svc.list_proxies();
    let target = daemon_list
        .iter()
        .find(|p| p.id == "198.51.100.10:8080:u")
        .expect("proxy present");
    assert_eq!(target.failure_count, 0);
    assert!(target.last_error.is_none());

    // 8. MCP get_next_proxy supports mode='intercept' & protocol='socks5'
    let mcp_socks_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__get_next_proxy",
                "arguments": {
                    "mode": "intercept",
                    "protocol": "socks5",
                    "session_id": "mcp-s5"
                }
            }
        }),
        &svc,
    );
    assert_eq!(mcp_socks_resp["status"], 200);
    let mcp_outer: Value = serde_json::from_str(mcp_socks_resp["body"].as_str().unwrap()).unwrap();
    let mcp_text = mcp_outer["content"][0]["text"].as_str().unwrap();
    let mcp_inner: Value = serde_json::from_str(mcp_text).unwrap();
    assert_eq!(mcp_inner["module_proxy"]["protocol"], "socks5");
    assert!(mcp_inner["interceptor_server"]
        .as_str()
        .is_some_and(|s| s.starts_with("socks5://")));
    assert!(mcp_inner["module_proxy"]["socks5_proxy"]
        .as_str()
        .is_some_and(|s| s.starts_with("socks5://")));

    // 9. MCP get_next_proxy masks credentials cleanly in socks5h intercept mode & UI renders SOCKS5 guidance
    let mcp_masked_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__get_next_proxy",
                "arguments": {
                    "mode": "intercept",
                    "protocol": "socks5h",
                    "session_id": "mcp-s5-masked",
                    "mask_credentials": true
                }
            }
        }),
        &svc,
    );
    assert_eq!(mcp_masked_resp["status"], 200);
    let masked_outer: Value =
        serde_json::from_str(mcp_masked_resp["body"].as_str().unwrap()).unwrap();
    let masked_inner: Value =
        serde_json::from_str(masked_outer["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(masked_inner["module_proxy"]["protocol"], "socks5");

    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    assert_eq!(ui_resp["status"], 200);
    let ui_html = ui_resp["body"].as_str().unwrap();
    assert!(ui_html.contains("SOCKS5 (RFC 1928/1929)"));
    assert!(ui_html.contains("socks5h://"));
    assert!(ui_html.contains("Browser engines reject authenticated socks5://"));

    // 10. Unmasked MCP mode='intercept' + protocol='socks5' gives http:// bridge & real auth_password in playwright_config
    svc.set_proxy_auth_password(Some("mcp_secret_pw".to_string()))
        .expect("set proxy auth password");
    let mcp_unmasked_pw = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__get_next_proxy",
                "arguments": {
                    "mode": "intercept",
                    "protocol": "socks5",
                    "session_id": "mcp-s5-exec",
                    "mask_credentials": false
                }
            }
        }),
        &svc,
    );
    assert_eq!(mcp_unmasked_pw["status"], 200);
    let exec_outer: Value =
        serde_json::from_str(mcp_unmasked_pw["body"].as_str().unwrap()).unwrap();
    let exec_inner: Value =
        serde_json::from_str(exec_outer["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(exec_inner["playwright_config"]["server"]
        .as_str()
        .is_some_and(|s| s.starts_with("http://")));
    assert_eq!(
        exec_inner["playwright_config"]["password"].as_str(),
        Some("mcp_secret_pw")
    );
    assert_eq!(
        exec_inner["module_proxy"]["password"].as_str(),
        Some("mcp_secret_pw")
    );
    assert!(exec_inner["curl_arg"]
        .as_str()
        .is_some_and(|s| s.contains(":mcp_secret_pw@") && !s.contains("PROXY_PASSWORD")));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_56_1_report_proxy_logs_distinguish_saved_vs_heavy_resi_usage() {
    use proxy_guard::domain::UpstreamProxy;
    use proxy_guard::storage::GatewaySqliteStorage;
    use proxy_guard::MetricsPort;
    let temp_dir = std::env::temp_dir().join("pg_test_v1_56_1_report_telemetry");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    let db_path = temp_dir.join("gateway.db");

    let sqlite = Arc::new(GatewaySqliteStorage::open(&db_path, &temp_dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&sqlite) as Arc<_>,
        Arc::clone(&sqlite) as Arc<_>,
        pool,
        3.5,
    );

    let mut proxy = UpstreamProxy::parse(
        "socks5://resi_user:secret@gw-us.example.com:9521",
        Some("Bifrost RESI"),
        Some("JP"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse residential proxy");
    proxy.pool_name = Some("residential".to_string());
    let proxy_id = svc.add_proxy(proxy).expect("add proxy");

    // 1. High bytes_saved (50.97 MB) with small upstream usage (512 KB) is NOT heavy RESI usage
    let saved_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": proxy_id,
                "success": true,
                "bytes_saved": 53_445_918,
                "upstream_bytes_used": 524_288,
                "blocked_requests": 42,
                "forwarded_requests": 8
            }
        }),
        &svc,
    );
    assert_eq!(saved_resp["status"], 200);
    let saved_body: Value = serde_json::from_str(saved_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(saved_body["upstream_bytes_used"], 524_288);
    assert_eq!(saved_body["heavy_resi_usage"], false);

    // 2. High actual upstream usage (>= 10 MiB) on residential pool IS flagged as Heavy RESI
    let heavy_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": proxy_id,
                "success": true,
                "bytes_saved": 1_048_576,
                "bytes_tx": 1_048_576,
                "bytes_rx": 14_680_064,
                "forwarded_requests": 12
            }
        }),
        &svc,
    );
    assert_eq!(heavy_resp["status"], 200);
    let heavy_body: Value = serde_json::from_str(heavy_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(heavy_body["upstream_bytes_used"], 15_728_640);
    assert_eq!(heavy_body["heavy_resi_usage"], true);

    let logs = svc.get_request_logs(10);
    assert!(logs.len() >= 2);
    // Most recent log is the heavy RESI report
    assert_eq!(logs[0].action, "Report OK (Heavy RESI)");
    assert!(logs[0].reason.contains("upstream 15.00 MB"));
    assert!(logs[0].reason.contains("[Heavy RESI Usage]"));
    // Previous log is the high-savings / low-upstream report
    assert_eq!(logs[1].action, "Report OK");
    assert!(logs[1].reason.contains("saved 50.97 MB"));
    assert!(logs[1].reason.contains("upstream 512.0 KB"));
    assert!(logs[1].reason.contains("42 blocked, 8 fwd"));
    assert!(!logs[1].reason.contains("[Heavy RESI Usage]"));

    let ui_resp = handle_request(json!({ "method": "GET", "path": "/ui" }), &svc);
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().unwrap();
    assert!(html.contains("Report OK (Heavy RESI)"));
    assert!(html.contains("Bandwidth saved (blocked/cached/direct), not upstream traffic used"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_57_0_unmetered_heavy_resi_requests_and_session_delta_dedup() {
    use proxy_guard::domain::UpstreamProxy;
    use proxy_guard::storage::GatewaySqliteStorage;
    use proxy_guard::{MetricsPort, MetricsStoragePort};

    let temp_dir = std::env::temp_dir().join("pg_test_v1_57_0_resi_dedup");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    let db_path = temp_dir.join("gateway.db");

    let sqlite = Arc::new(GatewaySqliteStorage::open(&db_path, &temp_dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&sqlite) as Arc<_>,
        Arc::clone(&sqlite) as Arc<_>,
        pool,
        3.5,
    );

    let mut proxy = UpstreamProxy::parse(
        "socks5://resi.eco_4a51f9c944-country-jp-session-38ebb6935a04-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost RESI"),
        Some("JP"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse residential proxy");
    proxy.pool_name = Some("residential".to_string());
    let lease_id = svc.add_proxy(proxy).expect("add proxy");

    // 1. High unmetered forwarded_requests (598 fwd) on residential pool triggers Heavy RESI Requests
    let r1 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": lease_id,
                "success": true,
                "bytes_saved": 84_745_912,
                "blocked_requests": 1_856,
                "forwarded_requests": 598
            }
        }),
        &svc,
    );
    assert_eq!(r1["status"], 200);
    let b1: Value = serde_json::from_str(r1["body"].as_str().unwrap()).unwrap();
    assert_eq!(b1["heavy_resi_usage"], true);
    assert_eq!(b1["heavy_resi_reason"], "high_forwarded_requests");
    assert_eq!(b1["upstream_unmetered"], true);
    assert_eq!(b1["delta_applied"], false);
    assert!(b1["estimated_upstream_bytes"].as_u64().unwrap_or(0) > 10 * 1024 * 1024);
    assert!(b1["recommendation"].as_str().is_some());

    // 2. Cumulative follow-up on the SAME concrete session ID records only the net delta
    let r2 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": lease_id,
                "success": true,
                "bytes_saved": 100_000_000,
                "blocked_requests": 2_000,
                "forwarded_requests": 650
            }
        }),
        &svc,
    );
    assert_eq!(r2["status"], 200);
    let b2: Value = serde_json::from_str(r2["body"].as_str().unwrap()).unwrap();
    assert_eq!(b2["delta_applied"], true);
    assert_eq!(b2["heavy_resi_usage"], false); // delta is only 52 fwd (< 250)

    // 3. Exact duplicate replay on the same session ID records zero delta
    let r3 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": lease_id,
                "success": true,
                "bytes_saved": 100_000_000,
                "blocked_requests": 2_000,
                "forwarded_requests": 650
            }
        }),
        &svc,
    );
    assert_eq!(r3["status"], 200);
    let b3: Value = serde_json::from_str(r3["body"].as_str().unwrap()).unwrap();
    assert_eq!(b3["delta_applied"], true);

    // 4. Cross-session identical replay for the same proxy family within 60s also records zero delta
    let r4 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": "gw-us.bifrostnetwork.cc:9521:resi.eco_4a51f9c944-country-jp-session-0ba2e8616a68-ttl-300",
                "success": true,
                "bytes_saved": 100_000_000,
                "blocked_requests": 2_000,
                "forwarded_requests": 650
            }
        }),
        &svc,
    );
    assert_eq!(r4["status"], 200);
    let b4: Value = serde_json::from_str(r4["body"].as_str().unwrap()).unwrap();
    assert_eq!(b4["delta_applied"], true);

    let metrics = svc.get_metrics();
    assert_eq!(metrics.bytes_saved, 100_000_000);
    assert_eq!(metrics.blocked_requests, 2_000);
    assert_eq!(metrics.forwarded_requests, 650);

    let logs = svc.get_request_logs(10);
    assert!(logs[0].reason.contains("duplicate report (delta 0)"));
    assert!(logs[1].reason.contains("duplicate report (delta 0)"));
    assert!(logs[2].reason.contains("delta saved"));
    assert_eq!(logs[3].action, "Report OK (Heavy RESI)");
    assert!(logs[3].reason.contains("[Heavy RESI Requests]"));
    assert!(logs[3].reason.contains("est. upstream"));

    // 5. SQLite log reload preserves full colon-delimited report IDs (not truncated at first ':')
    svc.flush_dirty_state().expect("flush logs");
    let reloaded_logs = sqlite.load_request_logs();
    let expected_id = format!("report_{lease_id}");
    assert!(
        reloaded_logs.iter().any(|l| l.id == expected_id),
        "SQLite log reload must preserve full report ID '{expected_id}'"
    );

    // 6. reset_metrics clears dedup watermarks so a fresh report after reset is counted cleanly
    svc.reset_metrics();
    let r5 = handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": {
                "id": lease_id,
                "success": true,
                "bytes_saved": 100_000_000,
                "blocked_requests": 2_000,
                "forwarded_requests": 650
            }
        }),
        &svc,
    );
    assert_eq!(r5["status"], 200);
    let b5: Value = serde_json::from_str(r5["body"].as_str().unwrap()).unwrap();
    assert_eq!(b5["delta_applied"], false);
    assert_eq!(svc.get_metrics().bytes_saved, 100_000_000);

    // 7. online-metrix.net anti-fraud telemetry is never cached
    assert!(!svc.http_cache().is_request_cacheable(
        "GET",
        "https://h.online-metrix.net/fp/tags.js",
        b"GET /fp/tags.js HTTP/1.1\r\nHost: h.online-metrix.net\r\n\r\n"
    ));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_58_0_debug_log_file_cache_rotates_zips_and_exposes_files_endpoint() {
    use proxy_guard::storage::{
        DebugLogFileCache, GatewaySqliteStorage, DEFAULT_DEBUG_LOG_RETENTION_SECS,
    };

    let temp_dir = std::env::temp_dir().join("pg_test_v1_58_0_debug_log_zip");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    let db_path = temp_dir.join("gateway.db");
    let log_dir = temp_dir.join("cache").join("logs");

    let sqlite = Arc::new(GatewaySqliteStorage::open(&db_path, &temp_dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    let debug_cache = Arc::new(DebugLogFileCache::new(
        log_dir.clone(),
        1024,
        DEFAULT_DEBUG_LOG_RETENTION_SECS,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&sqlite) as Arc<_>,
        Arc::clone(&sqlite) as Arc<_>,
        pool,
        3.5,
    )
    .with_debug_log_archive(debug_cache);

    for idx in 0..10 {
        let resp = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/report",
                "body": {
                    "id": format!("gw-us.example.com:9521:resi_user_{idx}"),
                    "success": true,
                    "bytes_saved": 1_048_576,
                    "forwarded_requests": 5
                }
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200);
    }

    let files_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/logs/files?prune=true"
        }),
        &svc,
    );
    assert_eq!(files_resp["status"], 200);
    let body: Value = serde_json::from_str(files_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["config"]["enabled"], true);
    assert_eq!(body["config"]["retention_secs"], 2 * 24 * 60 * 60);
    let files = body["files"].as_array().expect("files array");
    assert!(
        files.iter().any(|f| f["compressed"] == true),
        "Expected at least one zipped debug log archive: {body}"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
