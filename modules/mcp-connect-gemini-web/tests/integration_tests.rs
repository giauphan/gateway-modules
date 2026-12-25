//! Core domain, JSON-RPC, stdio-stream, HTTP server, and tunnel integration tests.

mod common;

use common::{make_temp_dir, make_test_config, MockRunner};
use mcp_connect_gemini_web::domain::{
    is_mcp_request_authorized, mask_secret_preview, negotiate_protocol_version, redact_mcp_path,
    truncate_text, CommandOutput, ReasoningEffort, SafeSlug, DEFAULT_PROTOCOL_VERSION,
};
use mcp_connect_gemini_web::handlers::handle_request;
use mcp_connect_gemini_web::http_server::serve_listener;
use mcp_connect_gemini_web::service::BridgeService;
use mcp_connect_gemini_web::tunnel::{extract_trycloudflare_url, normalize_https_hostname};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

#[test]
fn domain_slug_and_effort_validation() {
    assert!(SafeSlug::parse("conv_123-abc:v1.0", "conversation_id").is_ok());
    assert!(SafeSlug::parse("", "conversation_id").is_err());
    assert!(SafeSlug::parse("bad slug with spaces", "model").is_err());
    assert!(SafeSlug::parse("bad;rm -rf /", "model").is_err());
    assert!(SafeSlug::parse(&"a".repeat(81), "model").is_err());

    assert_eq!(
        ReasoningEffort::parse("HIGH").ok(),
        Some(ReasoningEffort::High)
    );
    assert_eq!(
        ReasoningEffort::parse("xhigh").ok(),
        Some(ReasoningEffort::XHigh)
    );
    assert!(ReasoningEffort::parse("ultra").is_err());
}

#[test]
fn domain_auth_redaction_and_truncation() {
    let secret = "super-secret-token-value-1234567890";
    assert!(is_mcp_request_authorized(
        &format!("/mcp/{secret}"),
        None,
        secret
    ));
    assert!(is_mcp_request_authorized(
        "/mcp",
        Some(&format!("Bearer {secret}")),
        secret
    ));
    assert!(!is_mcp_request_authorized("/mcp/wrong", None, secret));
    assert!(!is_mcp_request_authorized(
        "/mcp",
        Some("Bearer wrong"),
        secret
    ));
    assert!(!is_mcp_request_authorized("/mcp", None, secret));

    assert_eq!(
        redact_mcp_path(&format!("/mcp/{secret}?foo=1")),
        "/mcp/[REDACTED]?foo=1"
    );
    assert_eq!(redact_mcp_path("/healthz"), "/healthz");
    assert_eq!(mask_secret_preview(secret), "supe...7890");
    assert_eq!(mask_secret_preview("short"), "[REDACTED]");

    assert_eq!(negotiate_protocol_version("2025-11-25"), "2025-11-25");
    assert_eq!(
        negotiate_protocol_version("2024-01-01"),
        DEFAULT_PROTOCOL_VERSION
    );

    let short = "hello world";
    assert_eq!(truncate_text(short, 100), short);
    let long = "x".repeat(500);
    let truncated = truncate_text(&long, 200);
    assert!(truncated.contains("truncated 300 chars"));
}

#[test]
fn workdir_blocks_path_traversal_outside_allowed_root() {
    let root = make_temp_dir("traversal");
    let cfg = make_test_config(&root, false);

    assert!(cfg.resolve_workdir(None).is_ok());
    let escaped = cfg.resolve_workdir(Some("../../"));
    assert!(escaped.is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn service_tools_and_jsonrpc_dispatch() {
    let root = make_temp_dir("service");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: r#"{"status":"SUCCESS","conversation_id":"conv-42","duration_seconds":1.5,"response":"Plan ready"}"#.to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, true),
        "test-secret-0123456789".to_string(),
        Arc::clone(&runner),
    );

    // Notification returns None
    assert!(service
        .dispatch_jsonrpc(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .is_none());

    // Initialize negotiates protocol
    let init_resp = service.dispatch_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    }));
    let init_val = init_resp.unwrap_or_default();
    assert_eq!(init_val["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init_val["result"]["serverInfo"]["name"], "agy-vps-bridge");

    // tools/list returns 9 tools (including agy_run_readonly_command, agy_cloudflare_tunnel, agy_write_files, agy_run_command, agy_ssh_exec, agy_cleanup)
    let list_resp = service
        .dispatch_jsonrpc(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .unwrap_or_default();
    let tools = list_resp["result"]["tools"].as_array().map_or(0, Vec::len);
    assert_eq!(tools, 9);

    // agy_server_status
    let status_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "agy_server_status", "arguments": {} }
        }))
        .unwrap_or_default();
    assert_eq!(status_resp["result"]["isError"], false);
    let status_text = status_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(status_text.contains("agy 1.2.3"));
    assert!(status_text.contains("gateway-modules, notes"));

    // agy_ask_readonly passes --mode plan and never --dangerously-skip-permissions
    let ask_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "agy_ask_readonly",
                "arguments": {
                    "prompt": "Explain architecture",
                    "model": "gemini-4-neon-high",
                    "effort": "high"
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ask_resp["result"]["isError"], false);
    let ask_args = runner.last_args();
    assert!(ask_args.contains(&"--mode".to_string()));
    assert!(ask_args.contains(&"plan".to_string()));
    assert!(!ask_args.contains(&"--dangerously-skip-permissions".to_string()));

    // agy_run_task with auto_approve=true and allow_skip_permissions=true passes flag
    let run_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "agy_run_task",
                "arguments": {
                    "prompt": "Run cargo test",
                    "conversation_id": "conv-42",
                    "auto_approve": true
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(run_resp["result"]["isError"], false);
    let run_args = runner.last_args();
    assert!(run_args.contains(&"--conversation".to_string()));
    assert!(run_args.contains(&"conv-42".to_string()));
    assert!(run_args.contains(&"--dangerously-skip-permissions".to_string()));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn gateway_stdio_stream_handlers_work() {
    let root = make_temp_dir("gateway");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let secret = "gw-secret-token-abcdef123456";
    let service = Arc::new(BridgeService::new(
        make_test_config(&root, false),
        secret.to_string(),
        runner,
    ));

    // Health
    let health = handle_request(
        &json!({ "method": "GET", "path": "/custom/mcp-connect-gemini-web/health" }),
        &service,
        &root,
    );
    assert_eq!(health["status"], 200);

    // Cloudflare status & stop endpoints
    let cf_status = handle_request(
        &json!({ "method": "GET", "path": "/custom/mcp-connect-gemini-web/cloudflare/status" }),
        &service,
        &root,
    );
    assert_eq!(cf_status["status"], 200);
    let cf_body: Value =
        serde_json::from_str(cf_status["body"].as_str().unwrap_or("{}")).unwrap_or_default();
    assert_eq!(cf_body["running"], false);

    let cf_stop = handle_request(
        &json!({ "method": "POST", "path": "/custom/mcp-connect-gemini-web/cloudflare/stop" }),
        &service,
        &root,
    );
    assert_eq!(cf_stop["status"], 200);

    // UI
    let ui = handle_request(
        &json!({ "method": "GET", "path": "/custom/mcp-connect-gemini-web/ui" }),
        &service,
        &root,
    );
    assert_eq!(ui["status"], 200);
    assert!(ui["body"]
        .as_str()
        .unwrap_or("")
        .contains("MCP Connect Gemini Web"));

    // Gateway MCP /tools/call
    let call = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/mcp-connect-gemini-web/tools/call",
            "body": json!({ "name": "mcp-connect-gemini-web__agy_server_status", "arguments": {} }).to_string()
        }),
        &service,
        &root,
    );
    assert_eq!(call["status"], 200);

    // Streamable HTTP via gateway namespace
    let mcp_unauth = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/mcp-connect-gemini-web/mcp/bad-token",
            "body": json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string()
        }),
        &service,
        &root,
    );
    assert_eq!(mcp_unauth["status"], 404);

    let mcp_ok = handle_request(
        &json!({
            "method": "POST",
            "path": format!("/custom/mcp-connect-gemini-web/mcp/{secret}"),
            "body": json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string()
        }),
        &service,
        &root,
    );
    assert_eq!(mcp_ok["status"], 200);
    let parsed_body: Value =
        serde_json::from_str(mcp_ok["body"].as_str().unwrap_or("{}")).unwrap_or_default();
    assert_eq!(parsed_body["id"], 1);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn standalone_http_server_streamable_http_contract() {
    let root = make_temp_dir("http_server");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let secret = "live-http-secret-0123456789";
    let service = Arc::new(BridgeService::new(
        make_test_config(&root, false),
        secret.to_string(),
        runner,
    ));

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };

    let svc_clone = Arc::clone(&service);
    thread::spawn(move || {
        let _ = serve_listener(&listener, &svc_clone);
    });

    // 1. GET /healthz -> 200
    let health_resp = send_raw_http(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(health_resp.contains("agy-vps-bridge"));

    // 2. Unauthorized POST -> 404
    let unauth_resp = send_raw_http(
        addr,
        "POST /mcp/wrong HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(unauth_resp.starts_with("HTTP/1.1 404 Not Found"));

    // 3. Authorized GET -> 405 Method Not Allowed
    let get_mcp = send_raw_http(
        addr,
        &format!("GET /mcp/{secret} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    assert!(get_mcp.starts_with("HTTP/1.1 405 Method Not Allowed"));

    // 4. Authorized DELETE -> 204 No Content
    let del_mcp = send_raw_http(
        addr,
        &format!("DELETE /mcp/{secret} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    assert!(del_mcp.starts_with("HTTP/1.1 204 No Content"));

    // 5. Authorized POST via Bearer token -> 200 JSON-RPC ping
    let ping_body = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
    let ping_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let ping_resp = send_raw_http(addr, &ping_req);
    assert!(ping_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(ping_resp.contains(r#""id":7"#));

    // 6. Transfer-Encoding: chunked POST -> 200 JSON-RPC ping
    let chunked_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{ping_body}\r\n0\r\n\r\n",
        ping_body.len()
    );
    let chunked_resp = send_raw_http(addr, &chunked_req);
    assert!(chunked_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(chunked_resp.contains(r#""id":7"#));

    let _ = std::fs::remove_dir_all(&root);
}

fn send_raw_http(addr: std::net::SocketAddr, request: &str) -> String {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return String::new();
    };
    let _ = stream.write_all(request.as_bytes());
    let _ = stream.flush();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

#[test]
fn cloudflare_url_extraction_and_tool_status() {
    let sample = "2026-12-15T10:50:00Z INF |  https://bright-river-42.trycloudflare.com  |";
    assert_eq!(
        extract_trycloudflare_url(sample),
        Some("https://bright-river-42.trycloudflare.com".to_string())
    );
    assert_eq!(extract_trycloudflare_url("https://evil.example.com"), None);
    assert_eq!(
        extract_trycloudflare_url("https://bad_sub.trycloudflare.com"),
        None
    );

    assert_eq!(
        normalize_https_hostname("mcp.example.com/"),
        "https://mcp.example.com"
    );
    assert_eq!(
        normalize_https_hostname("https://mcp.example.com/"),
        "https://mcp.example.com"
    );

    let root = make_temp_dir("cf_tool");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "cf-test-secret-0123456789".to_string(),
        runner,
    );
    let resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "agy_cloudflare_tunnel", "arguments": { "action": "status" } }
        }))
        .unwrap_or_default();
    assert_eq!(resp["result"]["isError"], false);
    assert!(resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("\"running\": false"));

    let _ = std::fs::remove_dir_all(&root);
}
