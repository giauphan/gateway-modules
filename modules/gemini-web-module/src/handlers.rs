//! Interface Adapters: HTTP / JSON-RPC Route Dispatcher.

use crate::domain::{
    extract_sapisid_from_cookie, mask_proxy_url, mask_secret_preview, summarize_cookie_preview,
    validate_base_origin, DomainError, GeminiConfig, DEFAULT_MODEL, GATEWAY_MOUNT_PREFIX,
    MODULE_ID, MOUNT_PREFIX, PHYSICAL_TABLE_TASK,
};
use crate::mcp::{get_mcp_tools_list, handle_mcp_tool_request};
use crate::rpc::{
    execute_bootstrap_session_op, execute_create_task_op, execute_delete_task_op,
    execute_get_conversation_op, execute_import_har_op, execute_list_conversations_op,
    execute_list_tasks_op, execute_update_task_op, extract_header, extract_i64_param,
    extract_thread_mode_param, extract_u64_param, make_html_resp, make_json_resp,
    make_method_not_allowed_resp, to_json_val, try_parse_request_body, wants_html,
};
use crate::service::GeminiWebService;
use crate::ui::render_dashboard_html_with_tab;
use serde::Serialize;
use serde_json::{json, Value};

pub fn handle_request(req: &Value, service: &GeminiWebService) -> Value {
    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("/");
    let (path_only, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    let stripped = strip_mount_prefix(path_only);
    let route = normalize_route(stripped);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("GET");
    let mount = extract_mount_prefix(path_only);
    let header_tool = extract_header(req, "x-mcp-tool");

    let body = match try_parse_request_body(req, query) {
        Ok(b) => b,
        Err(e) => return make_json_resp(400, json!({ "error": e })),
    };

    let is_get = method.eq_ignore_ascii_case("GET");
    let is_post = method.eq_ignore_ascii_case("POST");
    let is_put = method.eq_ignore_ascii_case("PUT");
    let is_patch = method.eq_ignore_ascii_case("PATCH");
    let is_delete = method.eq_ignore_ascii_case("DELETE");

    if let Some(tool) = header_tool.as_deref().filter(|s| !s.trim().is_empty()) {
        if !is_post {
            return make_method_not_allowed_resp("POST");
        }
        return handle_mcp_tool_request(service, &body, Some(tool));
    }

    match route {
        "/" => {
            if is_get && wants_html(req, query) {
                render_ui_response(service, &mount, select_ui_tab(route, &body))
            } else {
                handle_health(service)
            }
        }
        "/health" | "/v1/health" | "/status" | "/v1/status" => handle_health(service),
        "/v1/models" | "/models" => handle_models(service),
        "/v1/chat/completions" | "/chat/completions" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_chat_completions(service, &body)
        }
        "/tasks/list" => respond_result(execute_list_tasks_op(service, &body)),
        "/tasks" => handle_tasks_root(service, method, &body),
        "/tasks/create" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            respond_serializable(execute_create_task_op(service, &body))
        }
        "/tasks/get" => {
            let id = extract_task_id(&body);
            respond_serializable(service.get_task(id))
        }
        "/tasks/update" => {
            if !is_post && !is_put && !is_patch {
                return make_method_not_allowed_resp("POST, PUT, PATCH");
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
            let id = extract_task_id(&body);
            respond_serializable(service.run_task(id))
        }
        "/tasks/cancel" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            let id = extract_task_id(&body);
            respond_serializable(service.cancel_task(id))
        }
        "/tasks/ui" | "/ui" | "/settings" | "/config-page" | "/v1/config-page" => {
            render_ui_response(service, &mount, select_ui_tab(route, &body))
        }
        "/har/import" | "/config/har" | "/v1/config/har" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            respond_serializable(execute_import_har_op(service, &body))
        }
        "/session/bootstrap" | "/session/test" | "/config/bootstrap" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            respond_serializable(execute_bootstrap_session_op(service, &body))
        }
        "/conversations" | "/conversations/list" => {
            respond_result(execute_list_conversations_op(service, &body))
        }
        "/conversations/get" => respond_result(execute_get_conversation_op(service, &body)),
        "/config" | "/v1/config" => handle_config(req, query, service, method, &mount, &body),
        "/tools/list" | "/v1/tools/list" | "/api/v1/tools/list" => {
            make_json_resp(200, json!({ "tools": get_mcp_tools_list() }))
        }
        "/tools/call" | "/v1/tools/call" | "/api/v1/tools/call" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_mcp_tool_request(service, &body, None)
        }
        "/mcp" | "/v1/mcp" | "/api/v1/mcp" => {
            if is_get {
                make_json_resp(200, json!({ "tools": get_mcp_tools_list() }))
            } else if is_post {
                handle_mcp_tool_request(service, &body, None)
            } else {
                make_method_not_allowed_resp("GET, POST")
            }
        }
        "/mcp/sse" | "/sse" => handle_mcp_sse(service, method, &mount, &body),
        _ => {
            if let Some(rest_task_resp) =
                handle_restful_task_subroute(service, route, method, &body)
            {
                return rest_task_resp;
            }
            make_json_resp(404, json!({ "error": format!("Route not found: {route}") }))
        }
    }
}

fn select_ui_tab<'a>(route: &str, body: &'a Value) -> &'a str {
    if let Some(tab) = body.get("tab").and_then(Value::as_str) {
        match tab.trim().to_ascii_lowercase().as_str() {
            "session" | "har" | "config" => return "session",
            "conversations" | "conv" => return "conversations",
            _ => return "tasks",
        }
    }
    if route == "/settings" || route == "/config-page" || route == "/v1/config-page" {
        "session"
    } else {
        "tasks"
    }
}

fn render_ui_response(service: &GeminiWebService, mount: &str, active_tab: &str) -> Value {
    let cfg = service.load_config();
    let tasks = service.list_tasks(None, 50).unwrap_or_default();
    let effective_mount = if mount.is_empty() {
        MOUNT_PREFIX
    } else {
        mount
    };
    let html = render_dashboard_html_with_tab(effective_mount, &cfg, &tasks, active_tab);
    make_html_resp(200, &html)
}

fn extract_task_id(body: &Value) -> &str {
    body.get("id")
        .or_else(|| body.get("task_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn handle_tasks_root(service: &GeminiWebService, method: &str, body: &Value) -> Value {
    if method.eq_ignore_ascii_case("GET") {
        return respond_result(execute_list_tasks_op(service, body));
    }
    if method.eq_ignore_ascii_case("POST") {
        let action = body
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match action.as_str() {
            "create" => return respond_serializable(execute_create_task_op(service, body)),
            "run" => return respond_serializable(service.run_task(extract_task_id(body))),
            "cancel" => return respond_serializable(service.cancel_task(extract_task_id(body))),
            "update" => return respond_serializable(execute_update_task_op(service, body)),
            "delete" => return respond_result(execute_delete_task_op(service, body)),
            "list" => return respond_result(execute_list_tasks_op(service, body)),
            _ => {}
        }
        let has_prompt = body
            .get("prompt")
            .or_else(|| body.get("command"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if has_prompt {
            return respond_serializable(execute_create_task_op(service, body));
        }
        return respond_result(execute_list_tasks_op(service, body));
    }
    make_method_not_allowed_resp("GET, POST")
}

fn handle_restful_task_subroute(
    service: &GeminiWebService,
    route: &str,
    method: &str,
    body: &Value,
) -> Option<Value> {
    let tail = route.strip_prefix("/tasks/")?;
    if tail.is_empty() {
        return None;
    }
    let (task_id, sub_action) = match tail.split_once('/') {
        Some((id_part, act)) => (id_part.trim(), Some(act.trim())),
        None => (tail.trim(), None),
    };
    if task_id.is_empty() {
        return None;
    }
    let mut enriched = body.clone();
    if let Some(map) = enriched.as_object_mut() {
        map.insert("id".to_string(), Value::String(task_id.to_string()));
    }
    match sub_action {
        None => {
            if method.eq_ignore_ascii_case("GET") {
                Some(respond_serializable(service.get_task(task_id)))
            } else if method.eq_ignore_ascii_case("PUT") || method.eq_ignore_ascii_case("PATCH") {
                Some(respond_serializable(execute_update_task_op(
                    service, &enriched,
                )))
            } else if method.eq_ignore_ascii_case("DELETE") {
                Some(respond_result(execute_delete_task_op(service, &enriched)))
            } else {
                Some(make_method_not_allowed_resp("GET, PUT, PATCH, DELETE"))
            }
        }
        Some("run") => {
            if method.eq_ignore_ascii_case("POST") {
                Some(respond_serializable(service.run_task(task_id)))
            } else {
                Some(make_method_not_allowed_resp("POST"))
            }
        }
        Some("cancel") => {
            if method.eq_ignore_ascii_case("POST") {
                Some(respond_serializable(service.cancel_task(task_id)))
            } else {
                Some(make_method_not_allowed_resp("POST"))
            }
        }
        Some("update") => {
            if method.eq_ignore_ascii_case("POST")
                || method.eq_ignore_ascii_case("PUT")
                || method.eq_ignore_ascii_case("PATCH")
            {
                Some(respond_serializable(execute_update_task_op(
                    service, &enriched,
                )))
            } else {
                Some(make_method_not_allowed_resp("POST, PUT, PATCH"))
            }
        }
        Some("delete") => {
            if method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("DELETE") {
                Some(respond_result(execute_delete_task_op(service, &enriched)))
            } else {
                Some(make_method_not_allowed_resp("POST, DELETE"))
            }
        }
        _ => None,
    }
}

fn handle_health(service: &GeminiWebService) -> Value {
    let task_count = service.count_tasks().unwrap_or(0);
    let cfg = service.load_config();
    make_json_resp(
        200,
        json!({
            "status": "healthy",
            "ok": true,
            "healthy": true,
            "module": MODULE_ID,
            "version": env!("CARGO_PKG_VERSION"),
            "namespace": MOUNT_PREFIX,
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

fn handle_mcp_sse(service: &GeminiWebService, method: &str, mount: &str, body: &Value) -> Value {
    if method.eq_ignore_ascii_case("GET") {
        let base = if mount.is_empty() {
            MOUNT_PREFIX
        } else {
            mount
        };
        json!({
            "status": 200,
            "headers": {
                "content-type": "text/event-stream",
                "cache-control": "no-cache",
                "x-content-type-options": "nosniff",
                "x-module-engine": "rust-native"
            },
            "body": format!("event: endpoint\ndata: {base}/mcp\n\n")
        })
    } else if method.eq_ignore_ascii_case("POST") {
        handle_mcp_tool_request(service, body, None)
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
    let thread_mode = match extract_thread_mode_param(body) {
        Ok(m) => m,
        Err(e) => return domain_err_resp(e),
    };
    let prompt = extract_chat_prompt(body);

    if prompt.trim().is_empty() {
        return make_json_resp(400, json!({ "error": "Missing user message or prompt" }));
    }

    match service.send_prompt_with_mode(&prompt, model, conv_id, thread_mode) {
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

fn handle_config(
    req: &Value,
    query: &str,
    service: &GeminiWebService,
    method: &str,
    mount: &str,
    body: &Value,
) -> Value {
    if method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("PUT") {
        let mut cfg = service.load_config();
        apply_config_patch(&mut cfg, body);
        if let Err(e) = service.save_config(&cfg) {
            return domain_err_resp(e);
        }
    } else if method.eq_ignore_ascii_case("GET") {
        if wants_html(req, query) {
            return render_ui_response(service, mount, select_ui_tab("/config", body));
        }
    } else {
        return make_method_not_allowed_resp("GET, POST, PUT");
    }
    let cfg = service.load_config();
    let task_count = service.count_tasks().unwrap_or(0);
    make_json_resp(200, redacted_config_json(&cfg, task_count))
}

fn apply_config_patch(cfg: &mut GeminiConfig, body: &Value) {
    if let Some(v) = extract_i64_param(body, "authuser") {
        cfg.authuser = v;
    }
    set_non_empty_str(body, "default_model", &mut cfg.default_model);
    if let Some(raw_base) = body.get("base_url").and_then(Value::as_str) {
        let trimmed = raw_base.trim();
        cfg.base_url = validate_base_origin(trimmed).unwrap_or_else(|_| trimmed.to_string());
    }
    set_non_empty_str(body, "process_session_url", &mut cfg.process_session_url);
    set_non_empty_str(body, "build_label", &mut cfg.build_label);
    set_non_empty_str(body, "at_token", &mut cfg.at_token);
    set_non_empty_str(body, "api_key", &mut cfg.api_key);
    if set_non_empty_str(body, "cookie", &mut cfg.cookie) {
        cfg.sapisid = extract_sapisid_from_cookie(&cfg.cookie).unwrap_or_default();
    }
    set_non_empty_str(body, "sapisid", &mut cfg.sapisid);
    if let Some(v) = extract_u64_param(body, "timeout_secs") {
        cfg.timeout_secs = v;
    }
    if let Some(raw_proxy) = body.get("proxy_url").and_then(Value::as_str) {
        cfg.proxy_url = raw_proxy.trim().to_string();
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

fn redacted_config_json(cfg: &GeminiConfig, task_count: usize) -> Value {
    let (cookie_count, cookie_preview) = summarize_cookie_preview(&cfg.cookie);
    json!({
        "status": "ok",
        "authuser": cfg.authuser,
        "default_model": cfg.default_model,
        "base_url": cfg.base_url,
        "process_session_url": cfg.process_session_url,
        "build_label": cfg.build_label,
        "at_token_configured": !cfg.at_token.is_empty(),
        "at_token_preview": mask_secret_preview(&cfg.at_token),
        "cookie_configured": !cfg.cookie.is_empty(),
        "cookie_count": cookie_count,
        "cookie_preview": cookie_preview,
        "sapisid_configured": !cfg.sapisid.is_empty(),
        "api_key_configured": !cfg.api_key.is_empty(),
        "api_key_preview": mask_secret_preview(&cfg.api_key),
        "proxy_configured": !cfg.proxy_url.trim().is_empty(),
        "proxy_url": mask_proxy_url(&cfg.proxy_url),
        "task_count": task_count,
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

fn normalize_route(route: &str) -> &str {
    if route.is_empty() {
        return "/";
    }
    let trimmed = route.trim_end_matches('/');
    if trimmed.is_empty() {
        "/"
    } else {
        trimmed
    }
}

pub fn strip_mount_prefix(path: &str) -> &str {
    for prefix in [MOUNT_PREFIX, GATEWAY_MOUNT_PREFIX] {
        if let Some(rest) = path.strip_prefix(prefix) {
            if rest.is_empty() {
                return "/";
            }
            if rest.starts_with('/') {
                return rest;
            }
        }
    }
    path
}

pub fn extract_mount_prefix(path: &str) -> String {
    for prefix in [MOUNT_PREFIX, GATEWAY_MOUNT_PREFIX] {
        if let Some(rest) = path.strip_prefix(prefix) {
            if rest.is_empty() || rest.starts_with('/') {
                return prefix.to_string();
            }
        }
    }
    String::new()
}
