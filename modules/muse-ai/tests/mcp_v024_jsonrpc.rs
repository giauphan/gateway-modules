//! Regression test for `muse-ai v0.2.4`:
//! Full JSON-RPC 2.0 MCP Streamable HTTP envelope support (`initialize`, `notifications/*`,
//! `tools/list`, `tools/call` with `muse-ai__` prefix stripping, and batch arrays) plus
//! `GET /tools/list` gateway discovery parity.

use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};

#[test]
fn mcp_jsonrpc_envelope_initialize_tools_list_and_prefixed_call() {
    let tmp = std::env::temp_dir().join(format!("muse_mcp_v024_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    std::env::set_var("MUSE_AI_DISABLE_BG_CLEANUP", "1");
    std::env::set_var("MUSE_AI_QUIET_LOGS", "1");
    std::env::set_var("GW_STATE_DIR", tmp.join("state"));
    std::env::set_var("GW_MODULE_DB_PATH", tmp.join("gateway.db"));
    let svc = MuseStandaloneService::new(tmp.clone()).expect("new standalone service");

    // 1. GET /custom/muse-ai/tools/list works
    let tl_get = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/tools/list" }),
        &svc,
    );
    assert_eq!(tl_get["status"], 200);

    // 2. POST /custom/muse-ai/mcp JSON-RPC 2.0 initialize negotiates 2025-03-26 & 2025-11-25
    for ver in ["2024-11-05", "2025-03-26", "2025-11-25", "2026-07-28"] {
        let init_resp = handle_request(
            &json!({
                "method": "POST",
                "path": "/custom/muse-ai/mcp",
                "body": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": ver }
                }
            }),
            &svc,
        );
        assert_eq!(init_resp["status"], 200);
        let init_body: Value =
            serde_json::from_str(init_resp["body"].as_str().unwrap_or("{}")).unwrap_or_default();
        assert_eq!(init_body["result"]["protocolVersion"], ver);
    }

    // 3. POST /custom/muse-ai/mcp JSON-RPC 2.0 tools/call with muse-ai__ prefix succeeds
    let call_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/mcp",
            "body": {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "muse-ai__list_accounts",
                    "arguments": {}
                }
            }
        }),
        &svc,
    );
    assert_eq!(call_resp["status"], 200);
    let call_body: Value =
        serde_json::from_str(call_resp["body"].as_str().unwrap_or("{}")).unwrap_or_default();
    assert_eq!(call_body["result"]["isError"], false);

    let _ = std::fs::remove_dir_all(&tmp);
}
