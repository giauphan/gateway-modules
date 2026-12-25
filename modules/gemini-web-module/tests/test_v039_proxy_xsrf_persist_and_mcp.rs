//! Regression tests for `gemini-web-module v0.3.9`:
//! 1. Auto-refreshed `SNlM0e` (`at_token`) and `build_label` (plus `authuser` fallback) during
//!    `run_task` / `list_conversations` persist back to SQLite so subsequent turns skip redundant
//!    `/app` HTML fetches.
//! 2. `proxy_url` validation, config persistence, masked `/config` preview, and URL credential
//!    redaction in `redact_upstream_error`.
//! 3. Modern MCP Streamable HTTP `protocolVersion` negotiation (`2025-03-26`, `2025-11-25`, `2026-07-28`)
//!    and JSON-RPC 2.0 batch request array handling.

use gemini_web_module::client::{
    redact_upstream_error, HttpTransport, LiveGeminiClient, RawHttpResponse,
};
use gemini_web_module::domain::{DomainError, GeminiConfig};
use gemini_web_module::handlers::handle_request;
use gemini_web_module::service::GeminiWebService;
use gemini_web_module::storage::InMemoryTaskRepository;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct CountingRefreshTransport {
    app_page_fetches: AtomicUsize,
    stream_calls: AtomicUsize,
}

impl CountingRefreshTransport {
    fn new() -> Self {
        Self {
            app_page_fetches: AtomicUsize::new(0),
            stream_calls: AtomicUsize::new(0),
        }
    }
}

impl HttpTransport for CountingRefreshTransport {
    fn post(
        &self,
        url: &str,
        _headers: &[(String, String)],
        body: &[u8],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        let body_str = std::str::from_utf8(body).unwrap_or("");
        assert!(
            url.contains("StreamGenerate"),
            "expected StreamGenerate URL: {url}"
        );
        self.stream_calls.fetch_add(1, Ordering::SeqCst);
        if body_str.contains("at=fresh_xsrf_999") {
            let inner = json!([
                null,
                ["c_persisted_1", "r_persisted_1"],
                null,
                null,
                [["rc_persisted_1", ["Hello from persisted XSRF!"]]]
            ])
            .to_string();
            let env = json!([["wrb.fr", null, inner]]).to_string();
            let raw = format!(")]}}'\n\n{}\n{}\n", env.len(), env);
            Ok(RawHttpResponse {
                headers: HashMap::new(),
                body: raw,
            })
        } else {
            Ok(RawHttpResponse {
                headers: HashMap::new(),
                body: ")]}'\n\n10\n[[\"er\",4]]\n".to_string(),
            })
        }
    }

    fn get(
        &self,
        _url: &str,
        _headers: &[(String, String)],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        self.app_page_fetches.fetch_add(1, Ordering::SeqCst);
        let html = r#"<html><script>window.WIZ_global_data = {"SNlM0e":"fresh_xsrf_999","cfb2h":"boq_gemini-web-uiserver_20261216.01_p0","oPEP7c":"user@example.com"};</script></html>"#;
        Ok(RawHttpResponse {
            headers: HashMap::new(),
            body: html.to_string(),
        })
    }
}

#[test]
fn auto_refreshed_snlm0e_persists_to_repository_for_subsequent_prompts() {
    let repo = Arc::new(InMemoryTaskRepository::new());
    let transport = Arc::new(CountingRefreshTransport::new());
    let client = Arc::new(LiveGeminiClient::with_transport(transport.clone()));
    let service = GeminiWebService::new(repo, client);

    service
        .save_config(&GeminiConfig {
            authuser: 0,
            cookie: "__Secure-1PSID=abc; SAPISID=sapi123".to_string(),
            at_token: String::new(),
            ..GeminiConfig::default()
        })
        .expect("save initial cookie-only config");

    // Turn 1: cookie-only config auto-fetches /app once and persists fresh_xsrf_999.
    let task1 = service
        .send_prompt("First prompt", None, None)
        .expect("first prompt succeeds");
    assert_eq!(
        task1.result_text.as_deref(),
        Some("Hello from persisted XSRF!")
    );
    assert_eq!(transport.app_page_fetches.load(Ordering::SeqCst), 1);

    let persisted = service.load_config();
    assert_eq!(persisted.at_token, "fresh_xsrf_999");
    assert_eq!(
        persisted.build_label,
        "boq_gemini-web-uiserver_20261216.01_p0"
    );

    // Turn 2: uses persisted at_token directly without fetching /app a second time!
    let task2 = service
        .send_prompt("Second prompt", None, None)
        .expect("second prompt succeeds");
    assert_eq!(
        task2.result_text.as_deref(),
        Some("Hello from persisted XSRF!")
    );
    assert_eq!(
        transport.app_page_fetches.load(Ordering::SeqCst),
        1,
        "second prompt must reuse persisted SNlM0e without re-downloading /app"
    );
    assert_eq!(transport.stream_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn proxy_url_validation_masking_and_error_redaction_work() {
    let repo = Arc::new(InMemoryTaskRepository::new());
    let client = Arc::new(LiveGeminiClient::new());
    let service = GeminiWebService::new(repo, client);

    // Reject invalid scheme or CRLF in proxy_url
    let bad_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/config",
            "body": { "proxy_url": "ftp://bad.example:21" }
        }),
        &service,
    );
    assert_eq!(bad_resp["status"], 400);

    // Accept valid proxy-guard URL and mask password in GET /config
    let ok_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/config",
            "body": { "proxy_url": "http://static_ip~US:supersecretpw@127.0.0.1:3128" }
        }),
        &service,
    );
    assert_eq!(ok_resp["status"], 200);
    let body: Value =
        serde_json::from_str(ok_resp["body"].as_str().unwrap_or("{}")).unwrap_or_default();
    assert_eq!(body["proxy_configured"], true);
    let preview = body["proxy_url"].as_str().unwrap_or("");
    assert!(
        !preview.contains("supersecretpw"),
        "leaked password: {preview}"
    );
    assert!(preview.contains("static_ip~US"));
    assert!(preview.contains("127.0.0.1:3128"));

    let redacted_err = redact_upstream_error(
        "connect failed via http://us:mysecret999@proxy.example:3128?api_key=AIzaSecret",
    );
    assert!(!redacted_err.contains("mysecret999"));
    assert!(!redacted_err.contains("AIzaSecret"));
    assert!(redacted_err.contains("http://us:[REDACTED]@proxy.example:3128"));
}

#[test]
fn mcp_negotiates_2025_protocol_versions_and_handles_batch_arrays() {
    let repo = Arc::new(InMemoryTaskRepository::new());
    let client = Arc::new(LiveGeminiClient::new());
    let service = GeminiWebService::new(repo, client);

    for ver in [
        "2024-11-05",
        "2025-03-26",
        "2025-06-18",
        "2025-11-25",
        "2026-07-28",
    ] {
        let resp = handle_request(
            &json!({
                "method": "POST",
                "path": "/mcp",
                "body": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": ver }
                }
            }),
            &service,
        );
        assert_eq!(resp["status"], 200);
        let parsed: Value =
            serde_json::from_str(resp["body"].as_str().unwrap_or("{}")).unwrap_or_default();
        assert_eq!(parsed["result"]["protocolVersion"], ver);
    }

    let batch_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/mcp",
            "body": [
                { "jsonrpc": "2.0", "method": "notifications/initialized" },
                { "jsonrpc": "2.0", "id": 10, "method": "ping" },
                { "jsonrpc": "2.0", "id": 11, "method": "tools/list" }
            ]
        }),
        &service,
    );
    assert_eq!(batch_resp["status"], 200);
    let batch_arr: Value =
        serde_json::from_str(batch_resp["body"].as_str().unwrap_or("[]")).unwrap_or_default();
    let arr = batch_arr.as_array().expect("batch array response");
    assert_eq!(arr.len(), 2, "notification omitted, 2 responses returned");
    assert_eq!(arr[0]["id"], 10);
    assert_eq!(arr[1]["id"], 11);
    assert!(arr[1]["result"]["tools"].is_array());
}
