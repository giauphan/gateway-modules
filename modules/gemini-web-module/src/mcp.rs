//! Interface Adapters: MCP Tool Registry & Dispatch (`tools/list`, `tools/call`).

use crate::domain::{CreateTaskInput, DomainError, UpdateTaskInput, MODULE_ID};
use crate::rpc::make_json_resp;
use crate::service::GeminiWebService;
use serde_json::{json, Value};
use std::path::Path;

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
            "description": "Update task status and optional output fields.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "status": { "type": "string" },
                    "result_text": { "type": "string" },
                    "conversation_id": { "type": "string" },
                    "response_id": { "type": "string" },
                    "error_message": { "type": "string" }
                },
                "required": ["id", "status"]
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
                    "conversation_id": { "type": "string" }
                },
                "required": ["prompt"]
            }
        },
        {
            "name": "import_har_session",
            "description": "Import session metadata and captured turns from a Gemini Web .har file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "har_path": { "type": "string" },
                    "seed_tasks": { "type": "boolean" }
                },
                "required": ["har_path"]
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

pub fn handle_mcp_tool_request(
    service: &GeminiWebService,
    body: &Value,
    header_tool: Option<&str>,
) -> Value {
    if let Some(method) = body.get("method").and_then(Value::as_str) {
        let id = body.get("id").cloned().unwrap_or(Value::Null);
        return match method {
            "initialize" => make_json_resp(
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "serverInfo": { "name": MODULE_ID, "version": env!("CARGO_PKG_VERSION") },
                        "capabilities": { "tools": {} }
                    }
                }),
            ),
            "notifications/initialized" | "initialized" => {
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

    let res: Result<Value, DomainError> = match tool {
        "create_task" => {
            let prompt = args
                .get("prompt")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let input = CreateTaskInput {
                title: args
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                prompt,
                model: args
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                conversation_id: args
                    .get("conversation_id")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                authuser: args.get("authuser").and_then(Value::as_i64),
                metadata_json: args
                    .get("metadata_json")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            let run_now = args
                .get("run_immediately")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            service.create_task(&input).and_then(|t| {
                let final_task = if run_now { service.run_task(&t.id)? } else { t };
                serde_json::to_value(final_task)
                    .map_err(|e| DomainError::Storage(format!("Serialize error: {e}")))
            })
        }
        "list_tasks" => {
            let status = args.get("status").and_then(Value::as_str);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(50);
            service
                .list_tasks(status, limit)
                .map(|tasks| json!({ "tasks": tasks, "count": tasks.len() }))
        }
        "get_task" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or("");
            service.get_task(id).and_then(|t| {
                serde_json::to_value(t)
                    .map_err(|e| DomainError::Storage(format!("Serialize error: {e}")))
            })
        }
        "update_task_status" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or("");
            let patch = UpdateTaskInput {
                status: args
                    .get("status")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                title: args
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                conversation_id: args
                    .get("conversation_id")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                response_id: args
                    .get("response_id")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                result_text: args
                    .get("result_text")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                error_message: args
                    .get("error_message")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                metadata_json: None,
            };
            service.update_task(id, &patch).and_then(|t| {
                serde_json::to_value(t)
                    .map_err(|e| DomainError::Storage(format!("Serialize error: {e}")))
            })
        }
        "delete_task" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or("");
            service
                .delete_task(id)
                .map(|deleted| json!({ "id": id, "deleted": deleted }))
        }
        "run_task" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or("");
            service.run_task(id).and_then(|t| {
                serde_json::to_value(t)
                    .map_err(|e| DomainError::Storage(format!("Serialize error: {e}")))
            })
        }
        "send_prompt" => {
            let prompt = args.get("prompt").and_then(Value::as_str).unwrap_or("");
            let model = args.get("model").and_then(Value::as_str);
            let conv_id = args.get("conversation_id").and_then(Value::as_str);
            service.send_prompt(prompt, model, conv_id).and_then(|t| {
                serde_json::to_value(t)
                    .map_err(|e| DomainError::Storage(format!("Serialize error: {e}")))
            })
        }
        "import_har_session" => {
            let har_path = args.get("har_path").and_then(Value::as_str).unwrap_or("");
            let seed_tasks = args
                .get("seed_tasks")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            service
                .import_har(Path::new(har_path), seed_tasks)
                .and_then(|s| {
                    serde_json::to_value(s)
                        .map_err(|e| DomainError::Storage(format!("Serialize error: {e}")))
                })
        }
        "list_conversations" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(26);
            service
                .list_conversations(limit)
                .map(|items| json!({ "conversations": items, "count": items.len() }))
        }
        "get_conversation" => {
            let cid = args
                .get("conversation_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(10);
            service.get_conversation(cid, limit).map(
                |turns| json!({ "conversation_id": cid, "turns": turns, "count": turns.len() }),
            )
        }
        _ => Err(DomainError::Validation(format!(
            "Unknown MCP tool '{raw_name}'"
        ))),
    };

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
