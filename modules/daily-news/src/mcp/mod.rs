//! Model Context Protocol (MCP) tool execution adapter.
//!
//! Follows Clean Architecture Interface Adapters layer:
//! Decouples incoming MCP tool calls (`/tools/call`) from application use-cases,
//! enforces strict fail-closed boundary validation, and formats standard MCP
//! Content responses for connected AI agents.

mod tools;

pub use crate::mcp_schema::get_mcp_tools_list;
pub use tools::dispatch_mcp_tool;

use crate::rpc::make_json_resp;
use crate::service::DailyNewsService;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpContentItem {
    #[serde(rename = "type")]
    pub content_type: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpToolResponse {
    pub content: Vec<McpContentItem>,
    #[serde(
        default,
        rename = "isError",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub is_error: bool,
    #[serde(
        default,
        rename = "is_error",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub is_error_compat: bool,
}

impl McpToolResponse {
    pub fn success(text: String) -> Self {
        Self {
            content: vec![McpContentItem {
                content_type: "text".to_string(),
                text,
            }],
            is_error: false,
            is_error_compat: false,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            content: vec![McpContentItem {
                content_type: "text".to_string(),
                text: message.into(),
            }],
            is_error: true,
            is_error_compat: true,
        }
    }
}

fn handle_single_jsonrpc_request(
    service: &DailyNewsService,
    base_dir: &Path,
    body: &Value,
) -> Option<Value> {
    if !body.is_object() {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": {
                "code": -32600,
                "message": "Invalid Request: expected object"
            }
        }));
    }

    let valid_id = match body.get("id") {
        None => None,
        Some(v) if v.is_string() || v.is_number() || v.is_null() => Some(v.clone()),
        Some(_) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: 'id' must be a string, number, or null"
                }
            }));
        }
    };
    let err_id = valid_id.clone().unwrap_or(Value::Null);

    if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": err_id,
            "error": {
                "code": -32600,
                "message": "Invalid Request: 'jsonrpc' must be '2.0'"
            }
        }));
    }

    let method = match body.get("method").and_then(Value::as_str).map(str::trim) {
        Some(m) if !m.is_empty() => m,
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": err_id,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: 'method' must be a non-empty string"
                }
            }));
        }
    };

    if let Some(params) = body.get("params") {
        if !params.is_object() && !params.is_array() {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": err_id,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: 'params' must be an object or array"
                }
            }));
        }
    }

    // Per JSON-RPC 2.0, requests without an 'id' member are notifications: no response body.
    let id = valid_id?;

    const SUPPORTED_MCP_VERSIONS: &[&str] = &[
        "2026-07-28",
        "2025-11-25",
        "2025-06-18",
        "2025-03-26",
        "2024-11-05",
        "2024-10-07",
    ];

    // Validate protocolVersion in _meta if provided (stateless MCP 2026-07-28 request metadata)
    // Checks canonical "io.modelcontextprotocol/protocolVersion" key followed by legacy fallback.
    let meta_version = body
        .get("_meta")
        .and_then(|m| {
            m.get("io.modelcontextprotocol/protocolVersion")
                .or_else(|| m.get("protocolVersion"))
        })
        .or_else(|| {
            body.get("params")
                .and_then(|p| p.get("_meta"))
                .and_then(|m| {
                    m.get("io.modelcontextprotocol/protocolVersion")
                        .or_else(|| m.get("protocolVersion"))
                })
        })
        .and_then(|v| v.as_str());

    if let Some(meta_ver) = meta_version {
        if !SUPPORTED_MCP_VERSIONS.contains(&meta_ver) {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32602,
                    "message": format!("Unsupported MCP protocolVersion: '{meta_ver}'. Supported versions: 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05, 2024-10-07")
                }
            }));
        }
    }

    match method {
        "initialize" => {
            let requested_ver = body["params"]["protocolVersion"]
                .as_str()
                .unwrap_or("2024-11-05");
            let negotiated = match requested_ver {
                v if SUPPORTED_MCP_VERSIONS.contains(&v) => v,
                _ => "2024-11-05",
            };
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false },
                        "logging": {}
                    },
                    "serverInfo": {
                        "name": "daily-news",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }))
        }
        "server/discover" | "discovery" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "resultType": "complete",
                "supportedVersions": SUPPORTED_MCP_VERSIONS,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "_meta": {
                    "io.modelcontextprotocol/serverInfo": {
                        "name": "daily-news",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                },
                "ttlMs": 3600000,
                "cacheScope": "public"
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "resources/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "resources": []
            }
        })),
        "resources/templates/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "resourceTemplates": []
            }
        })),
        "prompts/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "prompts": []
            }
        })),
        "prompts/get" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32602,
                "message": "Prompt not found"
            }
        })),
        m if m.starts_with("notifications/") || m == "initialized" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "logging/setLevel" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "roots/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "roots": []
            }
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": get_mcp_tools_list()
            }
        })),
        "tools/call" => {
            let params = &body["params"];
            let tool_name = params["name"]
                .as_str()
                .or_else(|| body["name"].as_str())
                .unwrap_or("")
                .trim();

            if tool_name.is_empty() {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32602,
                        "message": "Missing required parameter 'name' in tools/call params"
                    }
                }));
            }

            let arguments = params
                .get("arguments")
                .or_else(|| body.get("arguments"))
                .unwrap_or(params);

            let result = dispatch_mcp_tool(service, base_dir, tool_name, arguments);
            let meta = params.get("_meta").or_else(|| body.get("_meta"));
            let mut result_obj = json!({
                "content": result.content,
                "isError": result.is_error
            });
            if let Some(m) = meta {
                result_obj["_meta"] = m.clone();
            }
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result_obj
            }))
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: '{other}'")
            }
        })),
    }
}

pub fn handle_jsonrpc_mcp_request(
    service: &DailyNewsService,
    base_dir: &Path,
    body: &Value,
) -> Value {
    if let Some(batch) = body.as_array() {
        if batch.is_empty() {
            let err_res = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: empty batch"
                }
            });
            return make_json_resp(400, err_res);
        }

        let mut responses = Vec::new();
        for item in batch {
            if let Some(res) = handle_single_jsonrpc_request(service, base_dir, item) {
                responses.push(res);
            }
        }
        if responses.is_empty() {
            make_json_resp(204, Value::Null)
        } else {
            make_json_resp(200, Value::Array(responses))
        }
    } else {
        match handle_single_jsonrpc_request(service, base_dir, body) {
            Some(res) => {
                let status = if res.get("error").is_some() {
                    let code = res["error"]["code"].as_i64().unwrap_or(0);
                    if code == -32601 {
                        404
                    } else {
                        400
                    }
                } else {
                    200
                };
                make_json_resp(status, res)
            }
            None => make_json_resp(204, Value::Null),
        }
    }
}

pub fn handle_mcp_tool_request(
    service: &DailyNewsService,
    base_dir: &Path,
    body: &Value,
    header_tool: Option<&str>,
) -> Value {
    if body.is_array() || body.get("jsonrpc").is_some() {
        return handle_jsonrpc_mcp_request(service, base_dir, body);
    }

    let tool_name = header_tool
        .or_else(|| body["name"].as_str())
        .or_else(|| body["tool"].as_str())
        .or_else(|| body["params"]["name"].as_str())
        .or_else(|| {
            body["method"]
                .as_str()
                .and_then(|m| m.strip_prefix("tools/"))
        })
        .unwrap_or("")
        .trim();

    if tool_name.is_empty() {
        let resp = McpToolResponse::error("Missing tool name in MCP request payload or header");
        return make_json_resp(400, json!(resp));
    }

    let arguments = body
        .get("arguments")
        .or_else(|| body["params"].get("arguments"))
        .or_else(|| body.get("params"))
        .unwrap_or(body);

    let result = dispatch_mcp_tool(service, base_dir, tool_name, arguments);
    let status = if result.is_error { 400 } else { 200 };
    make_json_resp(status, json!(result))
}
