//! Interface Adapters: HTTP / JSON-RPC Route Dispatcher.

use crate::domain::{
    extract_sapisid_from_cookie, validate_base_origin, DomainError, GeminiConfig, DEFAULT_MODEL,
    MODULE_ID, PHYSICAL_TABLE_TASK,
};
use crate::mcp::{get_mcp_tools_list, handle_mcp_tool_request};
use crate::rpc::{
    execute_create_task_op, execute_delete_task_op, execute_get_conversation_op,
    execute_import_har_op, execute_list_conversations_op, execute_list_tasks_op,
    execute_update_task_op, extract_header, extract_i64_param, extract_u64_param, make_html_resp,
    make_json_resp, make_method_not_allowed_resp, to_json_val, try_parse_request_body,
};
use crate::service::GeminiWebService;
use crate::ui::render_dashboard_html;
use serde::Serialize;
use serde_json::{json, Value};

const MOUNT_PREFIX: &str = "/custom/gemini-web";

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

    let is_post = method.eq_ignore_ascii_case("POST");
    let is_delete = method.eq_ignore_ascii_case("DELETE");

    match route {
        "/health" | "/" => handle_health(service),
        "/v1/models" | "/models" => handle_models(service),
        "/v1/chat/completions" | "/chat/completions" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_chat_completions(service, &body)
        }
        "/tasks" | "/tasks/list" => respond_result(execute_list_tasks_op(service, &body)),
        "/tasks/create" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            respond_serializable(execute_create_task_op(service, &body))
        }
        "/tasks/get" => {
            let id = body.get("id").and_then(Value::as_str).unwrap_or("");
            respond_serializable(service.get_task(id))
        }
        "/tasks/update" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            respond_serializable(execute_update_task_op(service, &body))
        }
        "/tasks/delete" => {
            if !is_post && !is_delete {
                return make_method_not_allowed_resp("POST, DELETE");
            }
            respond_result(execute_delete_task_op(service, &body))
        }
        "/tasks/run" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            let id = body.get("id").and_then(Value::as_str).unwrap_or("");
            respond_serializable(service.run_task(id))
        }
        "/har/import" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            respond_serializable(execute_import_har_op(service, &body))
        }
        "/conversations" => respond_result(execute_list_conversations_op(service, &body)),
        "/conversations/get" => respond_result(execute_get_conversation_op(service, &body)),
        "/config" => handle_config(service, method, &body),
        "/ui" => {
            let cfg = service.load_config();
            let tasks = service.list_tasks(None, 50).unwrap_or_default();
            let html = render_dashboard_html(&mount, &cfg, &tasks);
            make_html_resp(200, &html)
        }
        "/tools/call" | "/api/v1/tools/call" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_mcp_tool_request(service, &body, header_tool.as_deref())
        }
        "/mcp" | "/api/v1/mcp" => {
            if method.eq_ignore_ascii_case("GET") {
                make_json_resp(200, json!({ "tools": get_mcp_tools_list() }))
            } else if is_post {
                handle_mcp_tool_request(service, &body, header_tool.as_deref())
            } else {
                make_method_not_allowed_resp("GET, POST")
            }
        }
        "/mcp/sse" | "/sse" => {
            handle_mcp_sse(service, method, &mount, &body, header_tool.as_deref())
        }
        _ => make_json_resp(404, json!({ "error": format!("Route not found: {route}") })),
    }
}

fn handle_health(service: &GeminiWebService) -> Value {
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

fn handle_models(service: &GeminiWebService) -> Value {
    let cfg = service.load_config();
    let mut models = vec![DEFAULT_MODEL, "gemini-2.5-pro", "gemini-2.5-flash"];
    let configured = cfg.default_model.trim();
    if !configured.is_empty() && !models.contains(&configured) {
        models.insert(0, configured);
    }
    let data: Vec<Value> = models
        .into_iter()
        .map(|m| json!({ "id": m, "object": "model", "owned_by": "google-gemini-web" }))
        .collect();
    make_json_resp(200, json!({ "object": "list", "data": data }))
}

fn handle_mcp_sse(
    service: &GeminiWebService,
    method: &str,
    mount: &str,
    body: &Value,
    header_tool: Option<&str>,
) -> Value {
    if method.eq_ignore_ascii_case("GET") {
        json!({
            "status": 200,
            "headers": {
                "content-type": "text/event-stream",
                "cache-control": "no-cache",
                "x-content-type-options": "nosniff",
                "x-module-engine": "rust-native"
            },
            "body": format!("event: endpoint\ndata: {mount}/mcp\n\n")
        })
    } else if method.eq_ignore_ascii_case("POST") {
        handle_mcp_tool_request(service, body, header_tool)
    } else {
        make_method_not_allowed_resp("GET, POST")
    }
}

fn handle_chat_completions(service: &GeminiWebService, body: &Value) -> Value {
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let conv_id = body
        .get("conversation_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let prompt = extract_chat_prompt(body);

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

fn extract_chat_prompt(body: &Value) -> String {
    body.get("messages")
        .and_then(Value::as_array)
        .and_then(|msgs| {
            msgs.iter().rev().find_map(|m| {
                (m.get("role").and_then(Value::as_str) == Some("user"))
                    .then(|| m.get("content").and_then(Value::as_str).map(str::to_string))
                    .flatten()
            })
        })
        .or_else(|| {
            body.get("prompt")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default()
}

fn handle_config(service: &GeminiWebService, method: &str, body: &Value) -> Value {
    if method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("PUT") {
        let mut cfg = service.load_config();
        apply_config_patch(&mut cfg, body);
        if let Err(e) = service.save_config(&cfg) {
            return domain_err_resp(e);
        }
    } else if !method.eq_ignore_ascii_case("GET") {
        return make_method_not_allowed_resp("GET, POST, PUT");
    }
    let cfg = service.load_config();
    make_json_resp(200, redacted_config_json(&cfg))
}

fn apply_config_patch(cfg: &mut GeminiConfig, body: &Value) {
    if let Some(v) = extract_i64_param(body, "authuser") {
        cfg.authuser = v;
    }
    set_trimmed_str(body, "default_model", &mut cfg.default_model);
    if let Some(raw_base) = body.get("base_url").and_then(Value::as_str) {
        let trimmed = raw_base.trim();
        cfg.base_url = validate_base_origin(trimmed).unwrap_or_else(|_| trimmed.to_string());
    }
    set_trimmed_str(body, "process_session_url", &mut cfg.process_session_url);
    set_trimmed_str(body, "build_label", &mut cfg.build_label);
    set_non_empty_str(body, "at_token", &mut cfg.at_token);
    set_non_empty_str(body, "api_key", &mut cfg.api_key);
    if set_non_empty_str(body, "cookie", &mut cfg.cookie) {
        cfg.sapisid = extract_sapisid_from_cookie(&cfg.cookie).unwrap_or_default();
    }
    set_non_empty_str(body, "sapisid", &mut cfg.sapisid);
    if let Some(v) = extract_u64_param(body, "timeout_secs") {
        cfg.timeout_secs = v;
    }
}

fn set_trimmed_str(body: &Value, key: &str, target: &mut String) {
    if let Some(v) = body.get(key).and_then(Value::as_str) {
        *target = v.trim().to_string();
    }
}

fn set_non_empty_str(body: &Value, key: &str, target: &mut String) -> bool {
    if let Some(v) = body.get(key).and_then(Value::as_str) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            *target = trimmed.to_string();
            return true;
        }
    }
    false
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
        "sapisid_configured": !cfg.sapisid.is_empty(),
        "api_key_configured": !cfg.api_key.is_empty(),
        "timeout_secs": cfg.timeout_secs
    })
}

fn respond_serializable<T: Serialize>(res: Result<T, DomainError>) -> Value {
    respond_result(res.and_then(to_json_val))
}

fn respond_result(res: Result<Value, DomainError>) -> Value {
    match res {
        Ok(val) => make_json_resp(200, val),
        Err(err) => domain_err_resp(err),
    }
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

pub fn strip_mount_prefix(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix(MOUNT_PREFIX) {
        if rest.is_empty() {
            return "/";
        }
        if rest.starts_with('/') {
            return rest;
        }
    }
    path
}

pub fn extract_mount_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(MOUNT_PREFIX) {
        if rest.is_empty() || rest.starts_with('/') {
            return MOUNT_PREFIX.to_string();
        }
    }
    String::new()
}
