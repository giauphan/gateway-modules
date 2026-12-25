//! Model Context Protocol (MCP) Tool Dispatcher.

mod account_tools;
mod task_tools;

use crate::domain::{format_utc_iso8601, CronExpression, TriggerSource, WorkerId, MODULE_ID};
use crate::handlers::pipelines::{upsert_cron_from_json, upsert_pipeline_from_json};
use crate::handlers::workers::register_worker_from_json;
use crate::rpc::{make_empty_resp, make_json_resp};
use crate::service::notebook_gen::{
    generate_colab_bootstrap_python, generate_colab_notebook_json, ColabBootstrapOptions,
};
use crate::service::ColabCronService;
use account_tools::dispatch_account_and_github_tools;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use task_tools::{dispatch_task_tools, get_task_mcp_tools_schema};

const SUPPORTED_MCP_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

static MANIFEST_TOOLS: OnceLock<Value> = OnceLock::new();

#[must_use]
pub fn get_mcp_tools_list() -> Value {
    MANIFEST_TOOLS
        .get_or_init(|| {
            let parsed = serde_json::from_str::<Value>(include_str!("../../module.json")).ok();
            if let Some(arr) = parsed
                .as_ref()
                .and_then(|v| v.get("tools"))
                .and_then(Value::as_array)
            {
                if !arr.is_empty() {
                    return Value::Array(arr.clone());
                }
            }
            Value::Array(get_task_mcp_tools_schema())
        })
        .clone()
}

fn contains_nul_byte(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains('\0'),
        Value::Array(arr) => arr.iter().any(contains_nul_byte),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains('\0') || contains_nul_byte(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn jsonrpc_err_obj(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn dispatch_single_jsonrpc(item: &Value, service: &ColabCronService) -> Option<(u16, Value)> {
    let Some(obj) = item.as_object() else {
        return Some((
            400,
            jsonrpc_err_obj(
                &Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ),
        ));
    };

    let valid_id = match obj.get("id") {
        None => None,
        Some(v) if v.is_string() || v.is_number() || v.is_null() => Some(v.clone()),
        Some(_) => {
            return Some((
                400,
                jsonrpc_err_obj(
                    &Value::Null,
                    -32600,
                    "Invalid Request: 'id' must be string, number, or null",
                ),
            ));
        }
    };
    let err_id = valid_id.clone().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some((
            400,
            jsonrpc_err_obj(&err_id, -32600, "Invalid Request: 'jsonrpc' must be '2.0'"),
        ));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty())
    else {
        return Some((
            400,
            jsonrpc_err_obj(
                &err_id,
                -32600,
                "Invalid Request: 'method' must be a non-empty string",
            ),
        ));
    };

    if let Some(params) = obj.get("params") {
        if !params.is_object() && !params.is_array() && !params.is_null() {
            return Some((
                400,
                jsonrpc_err_obj(
                    &err_id,
                    -32600,
                    "Invalid Request: 'params' must be an object or array",
                ),
            ));
        }
    }

    let id = valid_id?;
    Some(dispatch_jsonrpc_method(method, &id, obj, service))
}

fn dispatch_jsonrpc_method(
    method: &str,
    id: &Value,
    obj: &serde_json::Map<String, Value>,
    service: &ColabCronService,
) -> (u16, Value) {
    match method {
        "initialize" => {
            let requested = obj
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05");
            let negotiated = if SUPPORTED_MCP_VERSIONS.contains(&requested) {
                requested
            } else {
                "2024-11-05"
            };
            (
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": negotiated,
                        "serverInfo": { "name": MODULE_ID, "version": env!("CARGO_PKG_VERSION") },
                        "capabilities": {
                            "tools": { "listChanged": false },
                            "resources": { "subscribe": false, "listChanged": false },
                            "prompts": { "listChanged": false }
                        }
                    }
                }),
            )
        }
        "notifications/initialized" | "initialized" | "ping" => {
            (200, json!({ "jsonrpc": "2.0", "id": id, "result": {} }))
        }
        m if m.starts_with("notifications/") => {
            (200, json!({ "jsonrpc": "2.0", "id": id, "result": {} }))
        }
        "resources/list" => (
            200,
            json!({ "jsonrpc": "2.0", "id": id, "result": { "resources": [] } }),
        ),
        "resources/templates/list" => (
            200,
            json!({ "jsonrpc": "2.0", "id": id, "result": { "resourceTemplates": [] } }),
        ),
        "prompts/list" => (
            200,
            json!({ "jsonrpc": "2.0", "id": id, "result": { "prompts": [] } }),
        ),
        "tools/list" => (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": get_mcp_tools_list() }
            }),
        ),
        "tools/call" => dispatch_jsonrpc_tools_call(id, obj, service),
        _ => (
            400,
            jsonrpc_err_obj(id, -32601, &format!("Unsupported MCP method: {method}")),
        ),
    }
}

fn dispatch_jsonrpc_tools_call(
    id: &Value,
    obj: &serde_json::Map<String, Value>,
    service: &ColabCronService,
) -> (u16, Value) {
    let Some(params) = obj.get("params").and_then(Value::as_object) else {
        return (
            400,
            jsonrpc_err_obj(id, -32602, "Invalid params: 'params' must be a JSON object"),
        );
    };
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .map_or("", str::trim);
    if name.is_empty() || name.contains('\0') {
        return (
            400,
            jsonrpc_err_obj(id, -32602, "Invalid params: missing or invalid tool 'name'"),
        );
    }
    let empty_args = json!({});
    let args = match params.get("arguments") {
        None | Some(Value::Null) => &empty_args,
        Some(v) if v.is_object() => v,
        Some(_) => {
            return (
                400,
                jsonrpc_err_obj(
                    id,
                    -32602,
                    "Invalid params: 'arguments' must be a JSON object",
                ),
            );
        }
    };
    if contains_nul_byte(args) {
        return (
            400,
            jsonrpc_err_obj(id, -32602, "Invalid params: NUL bytes are prohibited"),
        );
    }
    let res = handle_mcp_tool_request(name, args, service);
    (200, json!({ "jsonrpc": "2.0", "id": id, "result": res }))
}

#[must_use]
pub fn handle_mcp_jsonrpc_or_tool(body: &Value, service: &ColabCronService) -> Value {
    if let Some(batch) = body.as_array() {
        if batch.is_empty() {
            return make_json_resp(
                400,
                &jsonrpc_err_obj(&Value::Null, -32600, "Invalid Request: empty batch"),
            );
        }
        let mut responses = Vec::with_capacity(batch.len());
        for item in batch {
            if let Some((_, resp_val)) = dispatch_single_jsonrpc(item, service) {
                responses.push(resp_val);
            }
        }
        if responses.is_empty() {
            return make_empty_resp(202);
        }
        return make_json_resp(200, &Value::Array(responses));
    }

    if body.get("jsonrpc").is_some() || body.get("method").is_some() {
        return match dispatch_single_jsonrpc(body, service) {
            Some((status, payload)) => make_json_resp(status, &payload),
            None => make_empty_resp(202),
        };
    }

    let tool_name = body.get("name").and_then(Value::as_str).unwrap_or("");
    let default_args = json!({});
    let args = body.get("arguments").unwrap_or(&default_args);
    if tool_name.contains('\0') || contains_nul_byte(args) {
        return make_json_resp(
            400,
            &make_mcp_err("NUL bytes are prohibited in MCP tool arguments"),
        );
    }
    make_json_resp(200, &handle_mcp_tool_request(tool_name, args, service))
}

#[must_use]
pub fn handle_mcp_tool_request(
    tool_name: &str,
    arguments: &Value,
    service: &ColabCronService,
) -> Value {
    let clean_tool = tool_name
        .strip_prefix("colab-cron__")
        .or_else(|| tool_name.strip_prefix("colab_cron__"))
        .unwrap_or(tool_name);
    if let Some(res) = dispatch_task_tools(clean_tool, arguments, service) {
        return res;
    }
    if let Some(res) = dispatch_worker_and_pipeline_tools(clean_tool, arguments, service) {
        return res;
    }
    if let Some(res) = dispatch_cron_and_run_tools(clean_tool, arguments, service) {
        return res;
    }
    if let Some(res) = dispatch_account_and_github_tools(clean_tool, arguments, service) {
        return res;
    }
    match clean_tool {
        "chat" => {
            let resp = crate::handlers::chat::handle_chat_completions(arguments, service);
            make_mcp_ok(&resp["body"])
        }
        "list_models" => {
            let resp = crate::handlers::chat::handle_models();
            make_mcp_ok(&resp["body"])
        }
        _ => make_mcp_err(&format!("Unknown MCP tool '{tool_name}'")),
    }
}

fn dispatch_worker_and_pipeline_tools(
    clean_tool: &str,
    arguments: &Value,
    service: &ColabCronService,
) -> Option<Value> {
    Some(match clean_tool {
        "register_worker" => match register_worker_from_json(arguments, service) {
            Ok(w) => make_mcp_ok(&json!({ "worker": w })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "list_workers" => match service.list_workers() {
            Ok(workers) => make_mcp_ok(&json!({ "count": workers.len(), "workers": workers })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "remove_worker" => {
            let id = arguments
                .get("worker_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.remove_worker(id) {
                Ok(()) => make_mcp_ok(&json!({ "removed": id })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "generate_colab_notebook" => tool_generate_notebook(arguments, service),
        "upsert_pipeline" => match upsert_pipeline_from_json(arguments, service) {
            Ok(p) => make_mcp_ok(&json!({ "pipeline": p })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "list_pipelines" => match service.list_pipelines() {
            Ok(pipelines) => {
                make_mcp_ok(&json!({ "count": pipelines.len(), "pipelines": pipelines }))
            }
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "delete_pipeline" => {
            let id = arguments
                .get("pipeline_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.delete_pipeline(id) {
                Ok(()) => make_mcp_ok(&json!({ "deleted": id })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "trigger_pipeline" => tool_trigger_pipeline(arguments, service),
        _ => return None,
    })
}

fn dispatch_cron_and_run_tools(
    clean_tool: &str,
    arguments: &Value,
    service: &ColabCronService,
) -> Option<Value> {
    Some(match clean_tool {
        "upsert_cron_job" => match upsert_cron_from_json(arguments, service) {
            Ok(c) => make_mcp_ok(&json!({ "cron_job": c })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "list_cron_jobs" => match service.list_cron_jobs() {
            Ok(cron_jobs) => {
                make_mcp_ok(&json!({ "count": cron_jobs.len(), "cron_jobs": cron_jobs }))
            }
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "toggle_cron_job" => {
            let id = arguments
                .get("cron_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let enabled = arguments
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            match service.toggle_cron_job(id, enabled) {
                Ok(c) => make_mcp_ok(&json!({ "cron_job": c })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "evaluate_cron_schedule" => tool_evaluate_cron(arguments),
        "list_runs" => {
            let pid = arguments.get("pipeline_id").and_then(Value::as_str);
            let status = arguments.get("status").and_then(Value::as_str);
            let limit =
                usize::try_from(arguments.get("limit").and_then(Value::as_u64).unwrap_or(25))
                    .unwrap_or(25);
            match service.list_runs(pid, status, limit) {
                Ok(runs) => make_mcp_ok(&json!({ "count": runs.len(), "runs": runs })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "get_run_logs" => {
            let run_id = arguments
                .get("run_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.get_run(run_id) {
                Ok(run) => make_mcp_ok(&json!({ "run": run })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "cancel_run" => {
            let run_id = arguments
                .get("run_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.cancel_run(run_id) {
                Ok(run) => make_mcp_ok(&json!({ "run": run })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "dispatch_tick" => match service.tick() {
            Ok(report) => make_mcp_ok(&json!({ "report": report })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "set_secret" => {
            let name = arguments.get("name").and_then(Value::as_str).unwrap_or("");
            let value = arguments.get("value").and_then(Value::as_str).unwrap_or("");
            match service.set_secret(name, value) {
                Ok(meta) => make_mcp_ok(&json!({ "secret": meta })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "list_secrets" => match service.list_secrets() {
            Ok(secrets) => make_mcp_ok(&json!({ "count": secrets.len(), "secrets": secrets })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "get_cluster_metrics" => match service.get_metrics() {
            Ok(metrics) => make_mcp_ok(&json!({ "metrics": metrics })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        _ => return None,
    })
}

fn tool_generate_notebook(arguments: &Value, service: &ColabCronService) -> Value {
    let cfg = match service.get_config() {
        Ok(c) => c,
        Err(e) => return make_mcp_err(&e.to_string()),
    };
    let raw_wid = arguments
        .get("worker_id")
        .and_then(Value::as_str)
        .unwrap_or("colab-worker-1");
    let worker_id = match WorkerId::parse(raw_wid) {
        Ok(w) => w,
        Err(e) => return make_mcp_err(&e.to_string()),
    };
    let orch_url = arguments
        .get("orchestrator_url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(if cfg.public_orchestrator_url.is_empty() {
            "http://127.0.0.1:3190"
        } else {
            cfg.public_orchestrator_url.as_str()
        });
    let labels: Vec<String> = arguments
        .get("labels")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["colab".to_string(), "gpu".to_string()]);
    let account_label = arguments
        .get("account_label")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("google-acct");
    let mount_drive = arguments
        .get("mount_drive_cache")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let opts = ColabBootstrapOptions {
        worker_id: worker_id.as_str(),
        orchestrator_url: orch_url,
        auth_token: cfg.worker_registration_token.as_deref(),
        account_label,
        labels: &labels,
        mount_drive_cache: mount_drive,
        max_session_secs: cfg.default_max_session_secs,
    };

    let notebook = generate_colab_notebook_json(&opts);
    let bootstrap_py = generate_colab_bootstrap_python(&opts);
    let one_liner = format!(
        "!curl -sSL \"{}/bootstrap.py?worker_id={}\" | python3 -",
        orch_url.trim_end_matches('/'),
        worker_id
    );
    make_mcp_ok(&json!({
        "worker_id": worker_id,
        "one_line_colab_cell": one_liner,
        "notebook_ipynb": notebook,
        "bootstrap_python": bootstrap_py
    }))
}

fn tool_trigger_pipeline(arguments: &Value, service: &ColabCronService) -> Value {
    let pid = arguments
        .get("pipeline_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let branch = arguments
        .get("branch")
        .and_then(Value::as_str)
        .map(str::to_string);
    let commit_sha = arguments
        .get("commit_sha")
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut inputs = BTreeMap::new();
    if let Some(obj) = arguments.get("inputs").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                inputs.insert(k.clone(), s.to_string());
            } else {
                inputs.insert(k.clone(), v.to_string());
            }
        }
    }
    match service.trigger_pipeline(
        pid,
        TriggerSource::Manual {
            actor: "mcp".to_string(),
        },
        branch,
        commit_sha,
        inputs,
    ) {
        Ok(run) => make_mcp_ok(&json!({ "run": run })),
        Err(e) => make_mcp_err(&e.to_string()),
    }
}

fn tool_evaluate_cron(arguments: &Value) -> Value {
    let expr = arguments
        .get("expression")
        .and_then(Value::as_str)
        .unwrap_or("");
    let count = usize::try_from(arguments.get("count").and_then(Value::as_u64).unwrap_or(5))
        .unwrap_or(5)
        .clamp(1, 20);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    match CronExpression::parse(expr).and_then(|c| c.next_n_fires(now, count)) {
        Ok(epochs) => {
            let utc: Vec<String> = epochs.iter().map(|&e| format_utc_iso8601(e)).collect();
            make_mcp_ok(&json!({
                "valid": true,
                "expression": expr,
                "next_epochs": epochs,
                "next_utc": utc
            }))
        }
        Err(e) => make_mcp_err(&e.to_string()),
    }
}

pub(super) fn make_mcp_ok(data: &Value) -> Value {
    let text = if let Some(s) = data.as_str() {
        s.to_string()
    } else {
        serde_json::to_string_pretty(data).unwrap_or_default()
    };
    json!({
        "content": [{
            "type": "text",
            "text": text
        }]
    })
}

pub(super) fn make_mcp_err(msg: &str) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": format!("Error: {msg}")
        }],
        "isError": true
    })
}
