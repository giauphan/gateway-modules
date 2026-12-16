//! MCP Standard Compliance & Security Hardening Suite for `colab-cron` v1.17.8.

use colab_cron::handlers::handle_request;
use colab_cron::ports::{NoopDispatcher, SystemClock};
use colab_cron::service::ColabCronService;
use colab_cron::storage::SqliteClusterStorage;
use serde_json::{json, Value};
use std::error::Error;
use std::sync::Arc;

fn make_test_service() -> Result<(ColabCronService, std::path::PathBuf), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_mcp_v1178_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir)?;
    let db_path = dir.join("test.db");
    let storage = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let noop = Arc::new(NoopDispatcher);
    let svc = ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;
    Ok((svc, dir))
}

#[test]
fn test_colab_cron_mcp_negotiation_descriptions_and_batch() -> Result<(), Box<dyn Error>> {
    let (svc, dir) = make_test_service()?;

    for ver in ["2025-11-25", "2025-03-26", "2024-11-05"] {
        let init_resp = handle_request(
            &json!({
                "method": "POST",
                "path": "/custom/colab-cron/mcp",
                "body": json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": ver }
                }).to_string()
            }),
            &svc,
        );
        assert_eq!(init_resp["status"], 200);
        let parsed: Value = serde_json::from_str(init_resp["body"].as_str().unwrap_or("{}"))?;
        assert_eq!(parsed["result"]["protocolVersion"], ver);
        assert_eq!(parsed["result"]["serverInfo"]["name"], "colab-cron");
    }

    let list_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/colab-cron/mcp",
            "body": json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string()
        }),
        &svc,
    );
    assert_eq!(list_resp["status"], 200);
    let list_body: Value = serde_json::from_str(list_resp["body"].as_str().unwrap_or("{}"))?;
    let tools = list_body["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(tools.len() >= 30);
    for tool in &tools {
        let desc = tool["description"].as_str().unwrap_or("").trim();
        assert!(
            !desc.is_empty(),
            "tool '{}' missing description",
            tool["name"]
        );
        assert_eq!(tool["inputSchema"]["type"], "object");
    }

    let batch_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/colab-cron/mcp",
            "body": json!([
                { "jsonrpc": "2.0", "method": "notifications/initialized" },
                { "jsonrpc": "2.0", "id": "b1", "method": "resources/list" },
                { "jsonrpc": "2.0", "id": "b2", "method": "prompts/list" },
                { "jsonrpc": "2.0", "id": "b3", "method": "tools/call", "params": { "name": "list_workers" } }
            ]).to_string()
        }),
        &svc,
    );
    assert_eq!(batch_resp["status"], 200);
    let batch_arr: Value = serde_json::from_str(batch_resp["body"].as_str().unwrap_or("[]"))?;
    assert_eq!(batch_arr.as_array().map_or(0, Vec::len), 3);
    assert_eq!(batch_arr[0]["result"]["resources"], json!([]));
    assert_eq!(batch_arr[1]["result"]["prompts"], json!([]));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn test_colab_cron_mcp_security_validation_delete_and_sse() -> Result<(), Box<dyn Error>> {
    let (svc, dir) = make_test_service()?;

    let bad_json = handle_request(
        &json!({ "method": "POST", "path": "/custom/colab-cron/mcp", "body": "{bad-json" }),
        &svc,
    );
    assert_eq!(bad_json["status"], 400);
    let bad_json_val: Value = serde_json::from_str(bad_json["body"].as_str().unwrap_or("{}"))?;
    assert_eq!(bad_json_val["error"]["code"], -32700);

    let empty_batch = handle_request(
        &json!({ "method": "POST", "path": "/custom/colab-cron/mcp", "body": "[]" }),
        &svc,
    );
    let empty_batch_val: Value =
        serde_json::from_str(empty_batch["body"].as_str().unwrap_or("{}"))?;
    assert_eq!(empty_batch_val["error"]["code"], -32600);

    let bad_args = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/colab-cron/mcp",
            "body": json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": { "name": "list_workers", "arguments": "not-an-object" }
            }).to_string()
        }),
        &svc,
    );
    let bad_args_val: Value = serde_json::from_str(bad_args["body"].as_str().unwrap_or("{}"))?;
    assert_eq!(bad_args_val["error"]["code"], -32602);

    let nul_call = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/colab-cron/mcp",
            "body": json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "remove_worker", "arguments": { "worker_id": "bad\u{0000}id" } }
            }).to_string()
        }),
        &svc,
    );
    let nul_val: Value = serde_json::from_str(nul_call["body"].as_str().unwrap_or("{}"))?;
    assert_eq!(nul_val["error"]["code"], -32602);

    let del_resp = handle_request(
        &json!({ "method": "DELETE", "path": "/custom/colab-cron/mcp" }),
        &svc,
    );
    assert_eq!(del_resp["status"], 204);

    let sse_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/colab-cron/mcp/sse" }),
        &svc,
    );
    assert_eq!(sse_resp["status"], 200);
    assert!(sse_resp["body"]
        .as_str()
        .unwrap_or("")
        .contains("data: /custom/colab-cron/mcp"));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
