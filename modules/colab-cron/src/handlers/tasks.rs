//! Interface Adapters: `/tasks*` HTTP & JSON-RPC Route Handlers (`mod_colab_cron__task`).

use crate::domain::{ColabTask, CreateTaskInput, DomainError, UpdateTaskInput};
use crate::rpc::{
    domain_error_resp, extract_request_body, make_error_resp, make_json_resp,
    make_method_not_allowed_resp, parse_query_params,
};
use crate::service::ColabCronService;
use serde_json::{json, Value};

fn extract_merged_body(req: &Value, query_str: &str) -> Result<Value, Value> {
    let mut body = extract_request_body(req).map_err(|e| make_error_resp(400, &e))?;
    if let Some(obj) = body.as_object_mut() {
        if !query_str.is_empty() {
            for (k, v) in parse_query_params(query_str) {
                obj.entry(k).or_insert(v);
            }
        }
        if let Some(req_q) = req.get("query").and_then(Value::as_object) {
            for (k, v) in req_q {
                if !k.is_empty() {
                    obj.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
    }
    Ok(body)
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_string)
}

fn extract_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key)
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

fn extract_usize(args: &Value, key: &str, default: usize) -> usize {
    args.get(key)
        .and_then(|v| {
            v.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<usize>().ok()))
        })
        .unwrap_or(default)
}

fn extract_task_id(args: &Value) -> &str {
    args.get("id")
        .or_else(|| args.get("task_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// Parses and executes task creation (and optional immediate execution) from JSON arguments.
///
/// # Errors
/// Returns `DomainError` on validation, missing pipeline, duplicate ID, or persistence failure.
pub fn create_task_from_json(
    args: &Value,
    service: &ColabCronService,
) -> Result<ColabTask, DomainError> {
    let command = opt_str(args, "command").or_else(|| opt_str(args, "prompt"));
    let metadata_json = match args.get("metadata_json") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(obj @ Value::Object(_)) => Some(obj.to_string()),
        _ => None,
    };
    let input = CreateTaskInput {
        id: opt_str(args, "id"),
        title: opt_str(args, "title"),
        command,
        pipeline_id: opt_str(args, "pipeline_id"),
        required_gpu: opt_str(args, "required_gpu").or_else(|| opt_str(args, "gpu_type")),
        metadata_json,
    };
    let run_now = extract_bool(args, "run_immediately", false);
    let created = service.create_task(&input)?;
    if run_now {
        service.run_task(created.id.as_str())
    } else {
        Ok(created)
    }
}

/// Parses and executes a task update from JSON arguments.
///
/// # Errors
/// Returns `DomainError` if task is not found, status/fields are invalid, or persistence fails.
pub fn update_task_from_json(
    args: &Value,
    service: &ColabCronService,
) -> Result<ColabTask, DomainError> {
    let id = extract_task_id(args);
    let metadata_json = match args.get("metadata_json") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(obj @ Value::Object(_)) => Some(obj.to_string()),
        _ => None,
    };
    let patch = UpdateTaskInput {
        status: opt_str(args, "status"),
        title: opt_str(args, "title"),
        command: opt_str(args, "command").or_else(|| opt_str(args, "prompt")),
        pipeline_id: opt_str(args, "pipeline_id"),
        required_gpu: opt_str(args, "required_gpu").or_else(|| opt_str(args, "gpu_type")),
        run_id: opt_str(args, "run_id"),
        worker_id: opt_str(args, "worker_id"),
        result_text: opt_str(args, "result_text"),
        error_message: opt_str(args, "error_message"),
        metadata_json,
    };
    service.update_task(id, &patch)
}

/// Lists tasks using optional `status` and `limit` arguments.
///
/// # Errors
/// Returns `DomainError` on invalid status filter or lock failure.
pub fn list_tasks_from_json(
    args: &Value,
    service: &ColabCronService,
) -> Result<Value, DomainError> {
    let status = args.get("status").and_then(Value::as_str);
    let limit = extract_usize(args, "limit", 50);
    let tasks = service.list_tasks(status, limit)?;
    Ok(json!({ "tasks": tasks, "count": tasks.len() }))
}

fn respond_task(res: Result<ColabTask, DomainError>) -> Value {
    match res {
        Ok(task) => match serde_json::to_value(task) {
            Ok(v) => make_json_resp(200, &v),
            Err(e) => make_error_resp(500, &format!("serialize task failed: {e}")),
        },
        Err(err) => domain_error_resp(&err),
    }
}

fn respond_val(res: Result<Value, DomainError>) -> Value {
    match res {
        Ok(val) => make_json_resp(200, &val),
        Err(err) => domain_error_resp(&err),
    }
}

#[must_use]
pub fn handle_task_routes(
    req: &Value,
    route: &str,
    query_str: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if route != "/tasks" && !route.starts_with("/tasks/") {
        return None;
    }
    let body = match extract_merged_body(req, query_str) {
        Ok(b) => b,
        Err(err_resp) => return Some(err_resp),
    };

    match route {
        "/tasks/list" => Some(respond_val(list_tasks_from_json(&body, service))),
        "/tasks" => Some(handle_tasks_root(route, method, &body, service)),
        "/tasks/create" => {
            if method != "POST" {
                return Some(make_method_not_allowed_resp(route, method, &["POST"]));
            }
            Some(respond_task(create_task_from_json(&body, service)))
        }
        "/tasks/get" => Some(respond_task(service.get_task(extract_task_id(&body)))),
        "/tasks/update" => {
            if !matches!(method, "POST" | "PUT" | "PATCH") {
                return Some(make_method_not_allowed_resp(
                    route,
                    method,
                    &["POST", "PUT", "PATCH"],
                ));
            }
            Some(respond_task(update_task_from_json(&body, service)))
        }
        "/tasks/delete" => {
            if !matches!(method, "POST" | "DELETE") {
                return Some(make_method_not_allowed_resp(
                    route,
                    method,
                    &["POST", "DELETE"],
                ));
            }
            let id = extract_task_id(&body);
            Some(match service.delete_task(id) {
                Ok(deleted) => make_json_resp(200, &json!({ "id": id, "deleted": deleted })),
                Err(e) => domain_error_resp(&e),
            })
        }
        "/tasks/run" => {
            if method != "POST" {
                return Some(make_method_not_allowed_resp(route, method, &["POST"]));
            }
            Some(respond_task(service.run_task(extract_task_id(&body))))
        }
        "/tasks/cancel" => {
            if method != "POST" {
                return Some(make_method_not_allowed_resp(route, method, &["POST"]));
            }
            Some(respond_task(service.cancel_task(extract_task_id(&body))))
        }
        _ => handle_restful_task_subpath(route, method, &body, service),
    }
}

fn handle_tasks_root(route: &str, method: &str, body: &Value, service: &ColabCronService) -> Value {
    if method == "GET" {
        return respond_val(list_tasks_from_json(body, service));
    }
    if method == "POST" {
        let action = body
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match action.as_str() {
            "create" => return respond_task(create_task_from_json(body, service)),
            "run" => return respond_task(service.run_task(extract_task_id(body))),
            "cancel" => return respond_task(service.cancel_task(extract_task_id(body))),
            "update" => return respond_task(update_task_from_json(body, service)),
            "delete" => {
                let id = extract_task_id(body);
                return match service.delete_task(id) {
                    Ok(deleted) => make_json_resp(200, &json!({ "id": id, "deleted": deleted })),
                    Err(e) => domain_error_resp(&e),
                };
            }
            "list" => return respond_val(list_tasks_from_json(body, service)),
            _ => {}
        }
        let has_create_fields = ["command", "prompt", "pipeline_id"].iter().any(|k| {
            body.get(*k)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        });
        if has_create_fields {
            return respond_task(create_task_from_json(body, service));
        }
        return respond_val(list_tasks_from_json(body, service));
    }
    make_method_not_allowed_resp(route, method, &["GET", "POST"])
}

fn handle_restful_task_subpath(
    route: &str,
    method: &str,
    body: &Value,
    service: &ColabCronService,
) -> Option<Value> {
    let tail = route.strip_prefix("/tasks/")?;
    if tail.is_empty() {
        return None;
    }
    let (task_id, sub) = match tail.split_once('/') {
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
    match sub {
        None => match method {
            "GET" => Some(respond_task(service.get_task(task_id))),
            "PUT" | "PATCH" => Some(respond_task(update_task_from_json(&enriched, service))),
            "DELETE" => Some(match service.delete_task(task_id) {
                Ok(deleted) => make_json_resp(200, &json!({ "id": task_id, "deleted": deleted })),
                Err(e) => domain_error_resp(&e),
            }),
            _ => Some(make_method_not_allowed_resp(
                route,
                method,
                &["GET", "PUT", "PATCH", "DELETE"],
            )),
        },
        Some("run") => Some(if method == "POST" {
            respond_task(service.run_task(task_id))
        } else {
            make_method_not_allowed_resp(route, method, &["POST"])
        }),
        Some("cancel") => Some(if method == "POST" {
            respond_task(service.cancel_task(task_id))
        } else {
            make_method_not_allowed_resp(route, method, &["POST"])
        }),
        Some("update") => Some(if matches!(method, "POST" | "PUT" | "PATCH") {
            respond_task(update_task_from_json(&enriched, service))
        } else {
            make_method_not_allowed_resp(route, method, &["POST", "PUT", "PATCH"])
        }),
        Some("delete") => Some(if matches!(method, "POST" | "DELETE") {
            match service.delete_task(task_id) {
                Ok(deleted) => make_json_resp(200, &json!({ "id": task_id, "deleted": deleted })),
                Err(e) => domain_error_resp(&e),
            }
        } else {
            make_method_not_allowed_resp(route, method, &["POST", "DELETE"])
        }),
        _ => None,
    }
}
