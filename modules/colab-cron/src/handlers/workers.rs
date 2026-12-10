//! Interface Adapters: Colab Worker & Notebook Bootstrap Route Handlers.

use crate::domain::{GpuType, RegisterWorkerInput, TransportMode, WorkerHardwareStats, WorkerId};
use crate::rpc::{
    domain_error_resp, extract_request_body, extract_worker_token, make_error_resp, make_json_resp,
    make_text_resp, parse_query_params,
};
use crate::service::notebook_gen::{
    generate_colab_bootstrap_python, generate_colab_notebook_json, ColabBootstrapOptions,
};
use crate::service::ColabCronService;
use serde_json::{json, Value};

pub fn handle_register_worker(req: &Value, service: &ColabCronService) -> Value {
    let token = extract_worker_token(req);
    if let Err(e) = service.authorize_worker_token(token) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    match register_worker_from_json(&body, service) {
        Ok(w) => make_json_resp(200, &json!({ "status": "ok", "worker": w })),
        Err(e) => domain_error_resp(&e),
    }
}

/// Parses JSON payload and registers/updates a Colab worker.
///
/// # Errors
/// Returns `DomainError` on missing fields, invalid ID, or SSRF block.
pub fn register_worker_from_json(
    body: &Value,
    service: &ColabCronService,
) -> Result<crate::domain::ColabWorker, crate::domain::DomainError> {
    let raw_id = body
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| crate::domain::DomainError::Validation("missing 'id'".to_string()))?;
    let id = WorkerId::parse(raw_id)?;
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(raw_id)
        .to_string();
    let account_label = body
        .get("account_label")
        .and_then(Value::as_str)
        .unwrap_or("default-account")
        .to_string();
    let gpu_type = body
        .get("gpu_type")
        .and_then(Value::as_str)
        .map_or(GpuType::Cpu, GpuType::parse_lossy);
    let transport_mode = match body.get("transport_mode").and_then(Value::as_str) {
        Some("push_tunnel") => TransportMode::PushTunnel,
        _ => TransportMode::PullAgent,
    };
    let endpoint_url = body
        .get("endpoint_url")
        .and_then(Value::as_str)
        .map(str::to_string);
    let labels: Vec<String> = body
        .get("labels")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        });
    let priority =
        u32::try_from(body.get("priority").and_then(Value::as_u64).unwrap_or(10)).unwrap_or(10);
    let max_concurrent_jobs = u32::try_from(
        body.get("max_concurrent_jobs")
            .and_then(Value::as_u64)
            .unwrap_or(1),
    )
    .unwrap_or(1);
    let max_session_secs = body
        .get("max_session_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    service.register_worker(RegisterWorkerInput {
        id,
        name,
        account_label,
        gpu_type,
        transport_mode,
        endpoint_url,
        labels,
        priority,
        max_concurrent_jobs,
        max_session_secs,
        allow_private_endpoints: false,
    })
}

pub fn handle_list_workers(service: &ColabCronService) -> Value {
    match service.list_workers() {
        Ok(workers) => make_json_resp(200, &json!({ "count": workers.len(), "workers": workers })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_remove_worker(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("worker_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.remove_worker(id) {
        Ok(()) => make_json_resp(200, &json!({ "status": "removed", "worker_id": id })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_heartbeat_worker(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_worker_token(extract_worker_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("worker_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let hw = body
        .get("hardware")
        .and_then(|v| serde_json::from_value::<WorkerHardwareStats>(v.clone()).ok());
    let reset_session = body
        .get("reset_session")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    match service.heartbeat_worker(id, hw, reset_session) {
        Ok(w) => make_json_resp(200, &json!({ "status": "ok", "worker": w })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_colab_artifact_generation(
    query_str: &str,
    as_notebook: bool,
    service: &ColabCronService,
) -> Value {
    let q = parse_query_params(query_str);
    let cfg = match service.get_config() {
        Ok(c) => c,
        Err(e) => return domain_error_resp(&e),
    };

    let raw_wid = q
        .get("worker_id")
        .and_then(Value::as_str)
        .unwrap_or("colab-worker-1");
    let worker_id = match WorkerId::parse(raw_wid) {
        Ok(w) => w,
        Err(e) => return domain_error_resp(&e),
    };
    let account_label = q
        .get("account_label")
        .and_then(Value::as_str)
        .unwrap_or("google-acct-1");
    let orch_url = q
        .get("orchestrator_url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(if cfg.public_orchestrator_url.is_empty() {
            "http://127.0.0.1:3190"
        } else {
            cfg.public_orchestrator_url.as_str()
        });
    let labels: Vec<String> = q
        .get("labels")
        .and_then(Value::as_str)
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["colab".to_string(), "gpu".to_string()]);
    let mount_drive_cache = q
        .get("mount_drive_cache")
        .and_then(Value::as_str)
        .is_none_or(|v| v != "false" && v != "0");

    let opts = ColabBootstrapOptions {
        worker_id: worker_id.as_str(),
        orchestrator_url: orch_url,
        auth_token: cfg.worker_registration_token.as_deref(),
        account_label,
        labels: &labels,
        mount_drive_cache,
        max_session_secs: cfg.default_max_session_secs,
    };

    if as_notebook {
        let nb = generate_colab_notebook_json(&opts);
        make_json_resp(200, &nb)
    } else {
        let py = generate_colab_bootstrap_python(&opts);
        make_text_resp(200, "text/x-python; charset=utf-8", &py)
    }
}
