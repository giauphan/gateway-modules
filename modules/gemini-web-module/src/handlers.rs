//! Interface Adapters: HTTP / JSON-RPC Route Dispatcher.

use crate::domain::{
    CreateTaskInput, DomainError, GeminiConfig, UpdateTaskInput, DEFAULT_MODEL, MODULE_ID,
    PHYSICAL_TABLE_TASK,
};
use crate::mcp::{get_mcp_tools_list, handle_mcp_tool_request};
use crate::rpc::{extract_header, make_html_resp, make_json_resp, try_parse_request_body};
use crate::service::GeminiWebService;
use crate::ui::render_dashboard_html;
use serde_json::{json, Value};
use std::path::Path;

pub fn handle_request(req: &Value, service: &GeminiWebService) -> Value {
    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("/");
    let (path_only, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    let route = strip_mount_prefix(path_only);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("GET");
    let mount = extract_mount_prefix(path_only);
    let header_tool = extract_header(req, "x-mcp-tool");

    let body = match try_parse_request_body(req, query) {
        Ok(b) => b,
        Err(e) => return make_json_resp(400, json!({ "error": e })),
    };

    match route {
        "/health" | "/" => {
            let task_count = service.count_tasks().unwrap_or(0);
            let cfg = service.load_config();
            make_json_resp(
                200,
                json!({
                    "status": "healthy",
                    "module": MODULE_ID,
                    "version": env!("CARGO_PKG_VERSION"),
                    "table": PHYSICAL_TABLE_TASK,
                    "task_count": task_count,
                    "authuser": cfg.authuser,
                    "cookie_configured": !cfg.cookie.trim().is_empty(),
                    "at_token_configured": !cfg.at_token.trim().is_empty()
                }),
            )
        }
        "/v1/models" | "/models" => {
            let cfg = service.load_config();
            let mut models = vec![DEFAULT_MODEL, "gemini-2.5-pro", "gemini-2.5-flash"];
            if !cfg.default_model.trim().is_empty() && !models.contains(&cfg.default_model.trim()) {
                models.insert(0, cfg.default_model.trim());
            }
            let data: Vec<Value> = models
                .into_iter()
                .map(|m| json!({ "id": m, "object": "model", "owned_by": "google-gemini-web" }))
                .collect();
            make_json_resp(200, json!({ "object": "list", "data": data }))
        }
        "/v1/chat/completions" | "/chat/completions" => handle_chat_completions(service, &body),
        "/tasks" | "/tasks/list" => {
            let status = body.get("status").and_then(Value::as_str);
            let limit = body
                .get("limit")
                .and_then(Value::as_u64)
                .or_else(|| {
                    body.get("limit")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<u64>().ok())
                })
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(50);
            match service.list_tasks(status, limit) {
                Ok(tasks) => make_json_resp(200, json!({ "tasks": tasks, "count": tasks.len() })),
                Err(e) => domain_err_resp(e),
            }
        }
        "/tasks/create" => handle_create_task(service, &body),
        "/tasks/get" => {
            let id = body.get("id").and_then(Value::as_str).unwrap_or("");
            match service.get_task(id) {
                Ok(t) => make_json_resp(200, json!(t)),
                Err(e) => domain_err_resp(e),
            }
        }
        "/tasks/update" => handle_update_task(service, &body),
        "/tasks/delete" => {
            let id = body.get("id").and_then(Value::as_str).unwrap_or("");
            match service.delete_task(id) {
                Ok(deleted) => make_json_resp(200, json!({ "id": id, "deleted": deleted })),
                Err(e) => domain_err_resp(e),
            }
        }
        "/tasks/run" => {
            let id = body.get("id").and_then(Value::as_str).unwrap_or("");
            match service.run_task(id) {
                Ok(t) => make_json_resp(200, json!(t)),
                Err(e) => domain_err_resp(e),
            }
        }
        "/har/import" => {
            let har_path = body.get("har_path").and_then(Value::as_str).unwrap_or("");
            let seed_tasks = body
                .get("seed_tasks")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            match service.import_har(Path::new(har_path), seed_tasks) {
                Ok(summary) => make_json_resp(200, json!(summary)),
                Err(e) => domain_err_resp(e),
            }
        }
        "/conversations" => {
            let limit = body
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(26);
            match service.list_conversations(limit) {
                Ok(items) => {
                    make_json_resp(200, json!({ "conversations": items, "count": items.len() }))
                }
                Err(e) => domain_err_resp(e),
            }
        }
        "/conversations/get" => {
            let cid = body
                .get("conversation_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let limit = body
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(10);
            match service.get_conversation(cid, limit) {
                Ok(turns) => make_json_resp(
                    200,
                    json!({ "conversation_id": cid, "turns": turns, "count": turns.len() }),
                ),
                Err(e) => domain_err_resp(e),
            }
        }
        "/config" => handle_config(service, method, &body),
        "/ui" => {
            let cfg = service.load_config();
            let tasks = service.list_tasks(None, 50).unwrap_or_default();
            let html = render_dashboard_html(&mount, &cfg, &tasks);
            make_html_resp(200, &html)
        }
        "/mcp" | "/api/v1/mcp" | "/tools/call" | "/api/v1/tools/call" => {
            if method.eq_ignore_ascii_case("GET") {
                make_json_resp(200, json!({ "tools": get_mcp_tools_list() }))
            } else {
                handle_mcp_tool_request(service, &body, header_tool.as_deref())
            }
        }
        "/mcp/sse" | "/sse" => {
            if method.eq_ignore_ascii_case("GET") {
                json!({
                    "status": 200,
                    "headers": {
                        "content-type": "text/event-stream",
                        "cache-control": "no-cache",
                        "x-module-engine": "rust-native"
                    },
                    "body": format!("event: endpoint\ndata: {mount}/mcp\n\n")
                })
            } else {
                handle_mcp_tool_request(service, &body, header_tool.as_deref())
            }
        }
        _ => make_json_resp(404, json!({ "error": format!("Route not found: {route}") })),
    }
}

fn handle_chat_completions(service: &GeminiWebService, body: &Value) -> Value {
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let conv_id = body.get("conversation_id").and_then(Value::as_str);

    let prompt = body
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|msgs| {
            msgs.iter().rev().find_map(|m| {
                if m.get("role").and_then(Value::as_str) == Some("user") {
                    m.get("content").and_then(Value::as_str).map(str::to_string)
                } else {
                    None
                }
            })
        })
        .or_else(|| {
            body.get("prompt")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();

    if prompt.trim().is_empty() {
        return make_json_resp(400, json!({ "error": "Missing user message or prompt" }));
    }

    match service.send_prompt(&prompt, model, conv_id) {
        Ok(task) => {
            if let Some(err) = task.error_message.as_deref().filter(|s| !s.is_empty()) {
                return make_json_resp(502, json!({ "error": err, "task": task }));
            }
            let content = task.result_text.clone().unwrap_or_default();
            make_json_resp(
                200,
                json!({
                    "id": task.id,
                    "object": "chat.completion",
                    "model": task.model,
                    "conversation_id": task.conversation_id,
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": content },
                        "finish_reason": "stop"
                    }]
                }),
            )
        }
        Err(e) => domain_err_resp(e),
    }
}

fn handle_create_task(service: &GeminiWebService, body: &Value) -> Value {
    let prompt = body
        .get("prompt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let input = CreateTaskInput {
        title: body
            .get("title")
            .and_then(Value::as_str)
            .map(str::to_string),
        prompt,
        model: body
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_string),
        conversation_id: body
            .get("conversation_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        authuser: body.get("authuser").and_then(Value::as_i64),
        metadata_json: body
            .get("metadata_json")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    let run_now = body
        .get("run_immediately")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    match service.create_task(&input) {
        Ok(task) => {
            if run_now {
                match service.run_task(&task.id) {
                    Ok(done) => make_json_resp(200, json!(done)),
                    Err(e) => domain_err_resp(e),
                }
            } else {
                make_json_resp(200, json!(task))
            }
        }
        Err(e) => domain_err_resp(e),
    }
}

fn handle_update_task(service: &GeminiWebService, body: &Value) -> Value {
    let id = body.get("id").and_then(Value::as_str).unwrap_or("");
    let patch = UpdateTaskInput {
        status: body
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_string),
        title: body
            .get("title")
            .and_then(Value::as_str)
            .map(str::to_string),
        conversation_id: body
            .get("conversation_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        response_id: body
            .get("response_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        result_text: body
            .get("result_text")
            .and_then(Value::as_str)
            .map(str::to_string),
        error_message: body
            .get("error_message")
            .and_then(Value::as_str)
            .map(str::to_string),
        metadata_json: body
            .get("metadata_json")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    match service.update_task(id, &patch) {
        Ok(t) => make_json_resp(200, json!(t)),
        Err(e) => domain_err_resp(e),
    }
}

fn handle_config(service: &GeminiWebService, method: &str, body: &Value) -> Value {
    if method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("PUT") {
        let mut cfg = service.load_config();
        if let Some(v) = body.get("authuser").and_then(Value::as_i64) {
            cfg.authuser = v;
        }
        if let Some(v) = body.get("default_model").and_then(Value::as_str) {
            cfg.default_model = v.trim().to_string();
        }
        if let Some(v) = body.get("base_url").and_then(Value::as_str) {
            cfg.base_url = v.trim().to_string();
        }
        if let Some(v) = body.get("process_session_url").and_then(Value::as_str) {
            cfg.process_session_url = v.trim().to_string();
        }
        if let Some(v) = body.get("build_label").and_then(Value::as_str) {
            cfg.build_label = v.trim().to_string();
        }
        if let Some(v) = body.get("at_token").and_then(Value::as_str) {
            if !v.trim().is_empty() {
                cfg.at_token = v.trim().to_string();
            }
        }
        if let Some(v) = body.get("cookie").and_then(Value::as_str) {
            if !v.trim().is_empty() {
                cfg.cookie = v.trim().to_string();
            }
        }
        if let Some(v) = body.get("api_key").and_then(Value::as_str) {
            if !v.trim().is_empty() {
                cfg.api_key = v.trim().to_string();
            }
        }
        if let Some(v) = body.get("timeout_secs").and_then(Value::as_u64) {
            cfg.timeout_secs = v;
        }
        if let Err(e) = service.save_config(&cfg) {
            return domain_err_resp(e);
        }
    }
    let cfg = service.load_config();
    make_json_resp(200, redacted_config_json(&cfg))
}

fn redacted_config_json(cfg: &GeminiConfig) -> Value {
    json!({
        "authuser": cfg.authuser,
        "default_model": cfg.default_model,
        "base_url": cfg.base_url,
        "process_session_url": cfg.process_session_url,
        "build_label": cfg.build_label,
        "at_token_configured": !cfg.at_token.is_empty(),
        "cookie_configured": !cfg.cookie.is_empty(),
        "api_key_configured": !cfg.api_key.is_empty(),
        "timeout_secs": cfg.timeout_secs
    })
}

fn domain_err_resp(err: DomainError) -> Value {
    let status = match err {
        DomainError::Validation(_) => 400,
        DomainError::NotFound(_) => 404,
        DomainError::Storage(_) => 500,
        DomainError::Upstream(_) => 502,
    };
    make_json_resp(status, json!({ "error": err.to_string() }))
}

fn strip_mount_prefix(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/custom/gemini-web") {
        if rest.is_empty() {
            "/"
        } else {
            rest
        }
    } else {
        path
    }
}

fn extract_mount_prefix(path: &str) -> String {
    if path.starts_with("/custom/gemini-web") {
        "/custom/gemini-web".to_string()
    } else {
        String::new()
    }
}
