//! Interface Adapters: MCP Tool Registry & Dispatch (`tools/list`, `tools/call`).

use crate::domain::{DomainError, MODULE_ID};
use crate::rpc::{
    execute_bootstrap_session_op, execute_create_task_op, execute_delete_task_op,
    execute_get_conversation_op, execute_import_har_op, execute_list_conversations_op,
    execute_list_tasks_op, execute_update_task_op, extract_thread_mode_param, make_empty_resp,
    make_json_resp, to_json_val,
};
use crate::service::GeminiWebService;
use serde_json::{json, Value};

pub fn get_mcp_tools_list() -> Value {
    json!([
        {
            "name": "create_task",
            "description": "Create a new Gemini Web task in the module's SQLite 'task' table.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "prompt": { "type": "string" },
                    "model": { "type": "string" },
                    "conversation_id": { "type": "string" },
                    "thread_mode": { "type": "string", "enum": ["auto", "new", "continue"] },
                    "new_thread": { "type": "boolean" },
                    "authuser": { "type": "integer" },
                    "run_immediately": { "type": "boolean" }
                },
                "required": ["prompt"]
            }
        },
        {
            "name": "list_tasks",
            "description": "List tasks from the SQLite 'task' table.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "get_task",
            "description": "Get a single task by ID from the SQLite 'task' table.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        },
        {
            "name": "update_task_status",
            "description": "Update task status, title, prompt, model, and optional output fields.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "status": { "type": "string" },
                    "title": { "type": "string" },
                    "prompt": { "type": "string" },
                    "model": { "type": "string" },
                    "result_text": { "type": "string" },
                    "conversation_id": { "type": "string" },
                    "response_id": { "type": "string" },
                    "error_message": { "type": "string" }
                },
                "required": ["id"]
            }
        },
        {
            "name": "delete_task",
            "description": "Delete a task by ID from the SQLite 'task' table.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        },
        {
            "name": "run_task",
            "description": "Execute a pending/failed task against Gemini Web and persist the result.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        },
        {
            "name": "send_prompt",
            "description": "Send a prompt to Gemini Web (creating and running a task row).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string" },
                    "model": { "type": "string" },
                    "conversation_id": { "type": "string" },
                    "thread_mode": { "type": "string", "enum": ["auto", "new", "continue"] },
                    "new_thread": { "type": "boolean" }
                },
                "required": ["prompt"]
            }
        },
        {
            "name": "import_har_session",
            "description": "Import session metadata and captured turns from a Gemini Web .har file or inline JSON.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "har_path": { "type": "string" },
                    "har_content": { "type": "string" },
                    "seed_tasks": { "type": "boolean" }
                }
            }
        },
        {
            "name": "bootstrap_session",
            "description": "1-step setup: paste a raw Cookie header, Copy-as-cURL command, or Netscape cookies.txt (or omit input to test current session) to auto-fetch SNlM0e/build_label and verify login.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "input": { "type": "string" },
                    "authuser": { "type": "integer" },
                    "verify_live": { "type": "boolean" }
                }
            }
        },
        {
            "name": "list_conversations",
            "description": "List recent Gemini Web conversations via batchexecute (MaZiqc).",
            "inputSchema": {
                "type": "object",
                "properties": { "limit": { "type": "integer" } }
            }
        },
        {
            "name": "get_conversation",
            "description": "Get turns for a Gemini Web conversation ID via batchexecute (hNvQHb).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "conversation_id": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["conversation_id"]
            }
        }
    ])
}

const SUPPORTED_MCP_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

pub fn handle_mcp_tool_request(
    service: &GeminiWebService,
    body: &Value,
    header_tool: Option<&str>,
) -> Value {
    if let Some(batch) = body.as_array() {
        if batch.is_empty() {
            return make_json_resp(
                400,
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Invalid Request: empty batch" }
                }),
            );
        }
        let mut responses = Vec::with_capacity(batch.len());
        for item in batch {
            if item.get("method").is_some() && item.get("id").is_none() {
                continue;
            }
            let single = handle_mcp_tool_request(service, item, header_tool);
            if let Some(raw_body) = single.get("body").and_then(Value::as_str) {
                if let Ok(val) = serde_json::from_str::<Value>(raw_body) {
                    responses.push(val);
                }
            }
        }
        if responses.is_empty() {
            return make_empty_resp(202);
        }
        return make_json_resp(200, Value::Array(responses));
    }

    if let Some(method) = body.get("method").and_then(Value::as_str) {
        let Some(id) = body.get("id").cloned() else {
            // JSON-RPC 2.0 notification (id omitted): return HTTP 202 Accepted with empty body.
            return make_empty_resp(202);
        };
        return match method {
            "initialize" => {
                let requested = body
                    .get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .unwrap_or("2024-11-05");
                let negotiated = if SUPPORTED_MCP_VERSIONS.contains(&requested) {
                    requested
                } else {
                    "2024-11-05"
                };
                make_json_resp(
                    200,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": negotiated,
                            "serverInfo": { "name": MODULE_ID, "version": env!("CARGO_PKG_VERSION") },
                            "capabilities": { "tools": {} }
                        }
                    }),
                )
            }
            "notifications/initialized" | "initialized" | "ping" => {
                make_json_resp(200, json!({ "jsonrpc": "2.0", "id": id, "result": {} }))
            }
            m if m.starts_with("notifications/") => {
                make_json_resp(200, json!({ "jsonrpc": "2.0", "id": id, "result": {} }))
            }
            "tools/list" => make_json_resp(
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": get_mcp_tools_list() }
                }),
            ),
            "tools/call" => {
                let params = body.get("params").unwrap_or(&Value::Null);
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .or(header_tool)
                    .unwrap_or("");
                let args = params.get("arguments").unwrap_or(params);
                let result = execute_tool(service, name, args);
                make_json_resp(200, json!({ "jsonrpc": "2.0", "id": id, "result": result }))
            }
            _ => make_json_resp(
                400,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("Unsupported MCP method: {method}") }
                }),
            ),
        };
    }

    let tool_name = body
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| body.get("tool").and_then(Value::as_str))
        .or(header_tool)
        .unwrap_or("");
    let args = body
        .get("arguments")
        .or_else(|| body.get("args"))
        .unwrap_or(body);

    make_json_resp(200, execute_tool(service, tool_name, args))
}

fn execute_tool(service: &GeminiWebService, raw_name: &str, args: &Value) -> Value {
    let tool = raw_name
        .strip_prefix("gemini-web-module__")
        .or_else(|| raw_name.strip_prefix("gemini_web_module__"))
        .unwrap_or(raw_name)
        .trim();

    let id_arg = || {
        args.get("id")
            .or_else(|| args.get("task_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
    };
    let res: Result<Value, DomainError> = match tool {
        "create_task" => execute_create_task_op(service, args).and_then(to_json_val),
        "list_tasks" => execute_list_tasks_op(service, args),
        "get_task" => service.get_task(id_arg()).and_then(to_json_val),
        "update_task_status" | "update_task" => {
            execute_update_task_op(service, args).and_then(to_json_val)
        }
        "delete_task" => execute_delete_task_op(service, args),
        "run_task" => service.run_task(id_arg()).and_then(to_json_val),
        "cancel_task" => service.cancel_task(id_arg()).and_then(to_json_val),
        "send_prompt" | "chat" => {
            let prompt = args.get("prompt").and_then(Value::as_str).unwrap_or("");
            let model = args
                .get("model")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            let conv_id = args
                .get("conversation_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            extract_thread_mode_param(args)
                .and_then(|mode| service.send_prompt_with_mode(prompt, model, conv_id, mode))
                .and_then(to_json_val)
        }
        "import_har_session" => execute_import_har_op(service, args).and_then(to_json_val),
        "bootstrap_session" => execute_bootstrap_session_op(service, args).and_then(to_json_val),
        "list_conversations" => execute_list_conversations_op(service, args),
        "get_conversation" => execute_get_conversation_op(service, args),
        _ => Err(DomainError::Validation(format!(
            "Unknown MCP tool '{raw_name}'"
        ))),
    };

    format_mcp_outcome(res)
}

fn format_mcp_outcome(res: Result<Value, DomainError>) -> Value {
    match res {
        Ok(val) => {
            let is_failed_task = val
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| s == "failed");
            let mut out = json!({
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                }]
            });
            if is_failed_task {
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("isError".to_string(), Value::Bool(true));
                }
            }
            out
        }
        Err(err) => json!({
            "isError": true,
            "content": [{
                "type": "text",
                "text": err.to_string()
            }]
        }),
    }
}
