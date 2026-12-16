//! Interface Adapters: JSON-RPC Framing, Response Builders, Shared Parameter Parsers,
//! and Shared Action Dispatchers for HTTP and MCP Transports.

use crate::domain::{
    merge_thread_mode_into_metadata, CreateTaskInput, DomainError, GeminiTask, HarImportSummary,
    SessionBootstrapResult, ThreadMode, UpdateTaskInput, MODULE_ID,
};
use crate::service::GeminiWebService;
use crate::wire::percent_decode;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;

pub fn make_json_resp(status: u16, data: Value) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json",
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": serde_json::to_string(&data).unwrap_or_default()
    })
}

pub fn make_empty_resp(status: u16) -> Value {
    json!({
        "status": status,
        "headers": {
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": ""
    })
}

pub fn make_method_not_allowed_resp(allowed: &str) -> Value {
    let body = json!({
        "error": format!("Method not allowed. Allowed: {allowed}")
    });
    json!({
        "status": 405,
        "headers": {
            "content-type": "application/json",
            "allow": allowed,
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": serde_json::to_string(&body).unwrap_or_default()
    })
}

pub fn make_html_resp(status: u16, html: &str) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "text/html; charset=utf-8",
            "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'",
            "x-frame-options": "SAMEORIGIN",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": html
    })
}

pub fn try_parse_request_body(req: &Value, query: &str) -> Result<Value, String> {
    let mut body: Value = if let Some(b) = req.get("body").and_then(Value::as_str) {
        let trimmed = b.trim();
        if trimmed.is_empty() {
            json!({})
        } else {
            serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON request body: {e}"))?
        }
    } else if let Some(val) = req.get("body").filter(|v| v.is_object() || v.is_array()) {
        val.clone()
    } else {
        json!({})
    };

    if let Some(map) = body.as_object_mut() {
        if !query.trim().is_empty() {
            for pair in query.split('&') {
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                let k = percent_decode(raw_k.trim());
                let v = percent_decode(raw_v.trim());
                if !k.is_empty() && !map.contains_key(&k) {
                    map.insert(k, Value::String(v));
                }
            }
        }
        if let Some(req_q) = req.get("query").and_then(Value::as_object) {
            for (k, v) in req_q {
                if !k.is_empty() && !map.contains_key(k) {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
    }
    Ok(body)
}

pub fn extract_header(req: &Value, header_name: &str) -> Option<String> {
    let h = req.get("headers")?;
    if let Some(arr) = h.as_array() {
        for entry in arr {
            if let Some(pair) = entry.as_array() {
                if pair.len() == 2
                    && pair[0]
                        .as_str()
                        .is_some_and(|k| k.eq_ignore_ascii_case(header_name))
                {
                    return pair[1].as_str().map(str::to_string);
                }
            }
        }
    } else if let Some(map) = h.as_object() {
        for (k, v) in map {
            if k.eq_ignore_ascii_case(header_name) {
                return v.as_str().map(str::to_string);
            }
        }
    }
    None
}

pub fn wants_html(req: &Value, query: &str) -> bool {
    if query
        .split('&')
        .any(|p| p.eq_ignore_ascii_case("format=json"))
    {
        return false;
    }
    extract_header(req, "accept")
        .is_some_and(|accept| accept.to_ascii_lowercase().contains("text/html"))
}

/// Parses a `usize` parameter from either a JSON number or a query-string `Value::String`.
pub fn extract_usize_param(body: &Value, key: &str, default: usize) -> usize {
    body.get(key)
        .and_then(|v| {
            v.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<usize>().ok()))
        })
        .unwrap_or(default)
}

/// Parses an optional `u64` parameter from either a JSON number or a query-string `Value::String`.
pub fn extract_u64_param(body: &Value, key: &str) -> Option<u64> {
    body.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    })
}

/// Parses an optional `i64` parameter from either a JSON number or a query-string `Value::String`.
pub fn extract_i64_param(body: &Value, key: &str) -> Option<i64> {
    body.get(key).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })
}

/// Parses a `bool` parameter from either a JSON boolean or a query-string `Value::String`.
pub fn extract_bool_param(body: &Value, key: &str, default: bool) -> bool {
    body.get(key)
        .and_then(|v| {
            v.as_bool()
                .or_else(|| match v.as_str()?.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => Some(true),
                    "false" | "0" | "no" => Some(false),
                    _ => None,
                })
        })
        .unwrap_or(default)
}

fn opt_str_field(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_string)
}

pub fn to_json_val<T: Serialize>(item: T) -> Result<Value, DomainError> {
    serde_json::to_value(item).map_err(|e| DomainError::Storage(format!("Serialize error: {e}")))
}

pub fn extract_thread_mode_param(body: &Value) -> Result<ThreadMode, DomainError> {
    if extract_bool_param(body, "new_thread", false) {
        return Ok(ThreadMode::New);
    }
    match body.get("thread_mode").and_then(Value::as_str) {
        Some(raw) => ThreadMode::parse(raw),
        None => Ok(ThreadMode::Auto),
    }
}

pub fn execute_create_task_op(
    service: &GeminiWebService,
    args: &Value,
) -> Result<GeminiTask, DomainError> {
    let prompt = opt_str_field(args, "prompt")
        .or_else(|| opt_str_field(args, "command"))
        .unwrap_or_default();
    let thread_mode = extract_thread_mode_param(args)?;
    let conv_id = match thread_mode {
        ThreadMode::New => None,
        ThreadMode::Auto | ThreadMode::Continue => opt_str_field(args, "conversation_id"),
    };
    if thread_mode == ThreadMode::Continue
        && conv_id.as_deref().map(str::trim).unwrap_or("").is_empty()
    {
        return Err(DomainError::Validation(
            "thread_mode 'continue' requires a non-empty conversation_id".to_string(),
        ));
    }
    let metadata_json = match (opt_str_field(args, "metadata_json"), thread_mode) {
        (Some(raw), ThreadMode::Auto) => Some(raw),
        (Some(raw), mode) => Some(merge_thread_mode_into_metadata(&raw, mode)),
        (None, ThreadMode::Auto) => None,
        (None, mode) => Some(merge_thread_mode_into_metadata("{}", mode)),
    };
    let input = CreateTaskInput {
        title: opt_str_field(args, "title"),
        prompt,
        model: opt_str_field(args, "model"),
        conversation_id: conv_id,
        authuser: extract_i64_param(args, "authuser"),
        metadata_json,
    };
    let run_now = extract_bool_param(args, "run_immediately", false);
    let created = service.create_task(&input)?;
    if run_now {
        service.run_task(&created.id)
    } else {
        Ok(created)
    }
}

pub fn execute_list_tasks_op(
    service: &GeminiWebService,
    args: &Value,
) -> Result<Value, DomainError> {
    let status = args.get("status").and_then(Value::as_str);
    let limit = extract_usize_param(args, "limit", 50);
    let tasks = service.list_tasks(status, limit)?;
    Ok(json!({ "tasks": tasks, "count": tasks.len() }))
}

pub fn execute_update_task_op(
    service: &GeminiWebService,
    args: &Value,
) -> Result<GeminiTask, DomainError> {
    let id = args
        .get("id")
        .or_else(|| args.get("task_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let patch = UpdateTaskInput {
        status: opt_str_field(args, "status"),
        title: opt_str_field(args, "title"),
        prompt: opt_str_field(args, "prompt"),
        model: opt_str_field(args, "model"),
        authuser: extract_i64_param(args, "authuser"),
        conversation_id: opt_str_field(args, "conversation_id"),
        response_id: opt_str_field(args, "response_id"),
        result_text: opt_str_field(args, "result_text"),
        error_message: opt_str_field(args, "error_message"),
        metadata_json: opt_str_field(args, "metadata_json"),
    };
    service.update_task(id, &patch)
}

pub fn execute_delete_task_op(
    service: &GeminiWebService,
    args: &Value,
) -> Result<Value, DomainError> {
    let id = args
        .get("id")
        .or_else(|| args.get("task_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let deleted = service.delete_task(id)?;
    Ok(json!({ "id": id, "deleted": deleted }))
}

pub fn execute_import_har_op(
    service: &GeminiWebService,
    args: &Value,
) -> Result<HarImportSummary, DomainError> {
    let seed_tasks = extract_bool_param(args, "seed_tasks", true);
    for inline_key in ["har_content", "har_json", "har"] {
        if let Some(val) = args.get(inline_key) {
            if let Some(raw_str) = val.as_str().filter(|s| !s.trim().is_empty()) {
                return service.import_har_str(raw_str, seed_tasks);
            }
            if val.is_object() {
                let serialized = serde_json::to_string(val)
                    .map_err(|e| DomainError::Validation(format!("Invalid HAR object: {e}")))?;
                return service.import_har_str(&serialized, seed_tasks);
            }
        }
    }
    if args.get("log").is_some_and(Value::is_object) {
        let serialized = serde_json::to_string(args)
            .map_err(|e| DomainError::Validation(format!("Invalid HAR payload: {e}")))?;
        return service.import_har_str(&serialized, seed_tasks);
    }
    let har_path = args.get("har_path").and_then(Value::as_str).unwrap_or("");
    service.import_har(Path::new(har_path), seed_tasks)
}

pub fn execute_list_conversations_op(
    service: &GeminiWebService,
    args: &Value,
) -> Result<Value, DomainError> {
    let limit = extract_usize_param(args, "limit", 26);
    let items = service.list_conversations(limit)?;
    Ok(json!({ "conversations": items, "count": items.len() }))
}

pub fn execute_get_conversation_op(
    service: &GeminiWebService,
    args: &Value,
) -> Result<Value, DomainError> {
    let cid = args
        .get("conversation_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let limit = extract_usize_param(args, "limit", 10);
    let turns = service.get_conversation(cid, limit)?;
    Ok(json!({ "conversation_id": cid, "turns": turns, "count": turns.len() }))
}

pub fn execute_bootstrap_session_op(
    service: &GeminiWebService,
    args: &Value,
) -> Result<SessionBootstrapResult, DomainError> {
    let raw_input = args
        .get("input")
        .or_else(|| args.get("curl"))
        .or_else(|| args.get("cookie"))
        .and_then(Value::as_str);
    let authuser = extract_i64_param(args, "authuser");
    let verify_live = extract_bool_param(args, "verify_live", true);
    service.bootstrap_session(raw_input, authuser, verify_live)
}
