//! Regression tests for `daily-news v1.22.9`:
//! 1. Modern MCP Streamable HTTP `protocolVersion` support (`2025-03-26`, `2025-06-18`, `2025-11-25`)
//!    in `initialize`, `_meta`, and `server/discover` while keeping invalid versions fail-closed.
//! 2. `build_feed_http_agent` disables ambient `HTTP_PROXY`/`HTTPS_PROXY` auto-pickup so setting
//!    `HTTPS_PROXY=http://127.0.0.1:3128` on the host never collides with `SsrfSafeResolver`.

use daily_news::domain::ModuleConfig;
use daily_news::fetcher::LiveFeedFetcher;
use daily_news::mcp::handle_mcp_tool_request;
use daily_news::service::DailyNewsService;
use daily_news::storage::InMemoryStorageAdapter;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::thread;

fn build_test_service() -> DailyNewsService {
    let storage = Arc::new(InMemoryStorageAdapter::new());
    let fetcher = Arc::new(LiveFeedFetcher::new(None));
    DailyNewsService::new(fetcher, storage, daily_news::CandidateScorer::default())
}

#[test]
fn test_v1229_mcp_supports_2025_streamable_http_protocol_versions() {
    let service = build_test_service();
    let base_dir = Path::new(".");

    for ver in ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"] {
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": ver,
                "capabilities": {},
                "clientInfo": { "name": "mcp-client", "version": "1.0" }
            }
        });
        let resp = handle_mcp_tool_request(&service, base_dir, &init_req, None);
        assert_eq!(resp["status"], 200);
        let body: Value =
            serde_json::from_str(resp["body"].as_str().unwrap_or("{}")).unwrap_or_default();
        assert_eq!(body["result"]["protocolVersion"], ver);

        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "_meta": { "protocolVersion": ver }
        });
        let list_resp = handle_mcp_tool_request(&service, base_dir, &list_req, None);
        assert_eq!(list_resp["status"], 200, "tools/list rejected {ver}");
    }

    let discover_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "server/discover"
    });
    let disc_resp = handle_mcp_tool_request(&service, base_dir, &discover_req, None);
    let disc_body: Value =
        serde_json::from_str(disc_resp["body"].as_str().unwrap_or("{}")).unwrap_or_default();
    let versions = disc_body["result"]["supportedVersions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(versions.contains(&json!("2025-03-26")));
    assert!(versions.contains(&json!("2025-11-25")));
}

#[test]
fn test_v1229_feed_agent_ignores_ambient_loopback_proxy_env() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback feed server");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let payload = r#"{"data":[{"id":"p1","title":"Rust 2026 Feed Isolation","url":"https://blog.rust-lang.org/2026/12/feed","permalink":"/r/rust/comments/p1/test/","author":"ferris","selftext":"Body","created_utc":1797380000,"score":99,"num_comments":5,"is_self":false}]}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    // Simulate dead ambient HTTP_PROXY/HTTPS_PROXY on an unreachable closed port:
    // with `.proxy(None)`, `http_agent_for_url` connects directly instead of failing through the dead env proxy.
    let prev_http = std::env::var_os("HTTP_PROXY");
    let prev_https = std::env::var_os("HTTPS_PROXY");
    std::env::set_var("HTTP_PROXY", "http://127.0.0.1:1");
    std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:1");

    let base_url = format!("http://{addr}");
    let items = daily_news::arctic::fetch_arctic_subreddit_with_base(
        Some(&base_url),
        "rust",
        5,
        Some("daily-news-test/1.22.9"),
    );

    match prev_http {
        Some(v) => std::env::set_var("HTTP_PROXY", v),
        None => std::env::remove_var("HTTP_PROXY"),
    }
    match prev_https {
        Some(v) => std::env::set_var("HTTPS_PROXY", v),
        None => std::env::remove_var("HTTPS_PROXY"),
    }

    let _ = handle.join();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Rust 2026 Feed Isolation");
    let _ = ModuleConfig::default();
}
