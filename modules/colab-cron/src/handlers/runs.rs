//! Interface Adapters: Worker Job Polling, Logs, Completion, Runs, Secrets, Artifacts & GitHub Webhooks.

use crate::domain::{TriggerSource, WorkerHardwareStats};
use crate::rpc::{
    domain_error_resp, extract_bearer_token, extract_header_value, extract_raw_body_str,
    extract_request_body, make_error_resp, make_json_resp, parse_query_params,
};
use crate::service::ColabCronService;
use crate::transport::crypto::{decode_base64, verify_github_signature};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn handle_poll_job(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_worker_token(extract_bearer_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let worker_id = body
        .get("worker_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let hw = body
        .get("hardware")
        .and_then(|v| serde_json::from_value::<WorkerHardwareStats>(v.clone()).ok());

    match service.poll_next_job(worker_id, hw) {
        Ok(Some(job)) => make_json_resp(200, &json!({ "job": job })),
        Ok(None) => make_json_resp(200, &json!({ "job": null })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_ingest_logs(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_worker_token(extract_bearer_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let run_id = body.get("run_id").and_then(Value::as_str).unwrap_or("");
    let exec_id = body.get("exec_id").and_then(Value::as_str).unwrap_or("");
    let stream = body
        .get("stream")
        .and_then(Value::as_str)
        .unwrap_or("stdout");
    let lines: Vec<String> = body
        .get("lines")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        });

    match service.ingest_job_logs(run_id, exec_id, stream, &lines) {
        Ok(appended) => make_json_resp(200, &json!({ "status": "ok", "appended": appended })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_complete_job(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_worker_token(extract_bearer_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let run_id = body.get("run_id").and_then(Value::as_str).unwrap_or("");
    let exec_id = body.get("exec_id").and_then(Value::as_str).unwrap_or("");
    let worker_id = body.get("worker_id").and_then(Value::as_str);
    let succeeded = body
        .get("succeeded")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let exit_code = body
        .get("exit_code")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok());
    let failure_reason = body.get("failure_reason").and_then(Value::as_str);
    let lines: Vec<String> = body
        .get("logs")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        });

    match service.complete_job(
        run_id,
        exec_id,
        worker_id,
        succeeded,
        exit_code,
        &lines,
        failure_reason,
    ) {
        Ok(run) => make_json_resp(200, &json!({ "status": "ok", "run": run })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_list_runs(req: &Value, query_str: &str, service: &ColabCronService) -> Value {
    let mut body = extract_request_body(req).unwrap_or_else(|_| json!({}));
    if !query_str.is_empty() {
        let q = parse_query_params(query_str);
        if let Some(obj) = body.as_object_mut() {
            for (k, v) in q {
                obj.entry(k).or_insert(v);
            }
        }
    }
    let pid = body.get("pipeline_id").and_then(Value::as_str);
    let status = body.get("status").and_then(Value::as_str);
    let limit =
        usize::try_from(body.get("limit").and_then(Value::as_u64).unwrap_or(25)).unwrap_or(25);
    match service.list_runs(pid, status, limit) {
        Ok(runs) => make_json_resp(200, &json!({ "count": runs.len(), "runs": runs })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_get_run(req: &Value, query_str: &str, service: &ColabCronService) -> Value {
    let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
    let q = parse_query_params(query_str);
    let run_id = body
        .get("run_id")
        .or_else(|| q.get("run_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.get_run(run_id) {
        Ok(run) => make_json_resp(200, &json!({ "run": run })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_cancel_run(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let run_id = body.get("run_id").and_then(Value::as_str).unwrap_or("");
    match service.cancel_run(run_id) {
        Ok(run) => make_json_resp(200, &json!({ "status": "cancelled", "run": run })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_upload_artifact(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_worker_token(extract_bearer_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let run_id = body.get("run_id").and_then(Value::as_str).unwrap_or("");
    let exec_id = body.get("exec_id").and_then(Value::as_str).unwrap_or("");
    let name = body.get("name").and_then(Value::as_str).unwrap_or("");
    let b64 = body
        .get("content_base64")
        .and_then(Value::as_str)
        .unwrap_or("");
    let bytes = match decode_base64(b64) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };

    match service.register_artifact(run_id, exec_id, name, &bytes) {
        Ok(art) => make_json_resp(200, &json!({ "status": "ok", "artifact": art })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_set_secret(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let name = body.get("name").and_then(Value::as_str).unwrap_or("");
    let value = body.get("value").and_then(Value::as_str).unwrap_or("");
    match service.set_secret(name, value) {
        Ok(meta) => make_json_resp(200, &json!({ "status": "ok", "secret": meta })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_list_secrets(service: &ColabCronService) -> Value {
    match service.list_secrets() {
        Ok(secrets) => make_json_resp(200, &json!({ "count": secrets.len(), "secrets": secrets })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_delete_secret(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let name = body.get("name").and_then(Value::as_str).unwrap_or("");
    match service.delete_secret(name) {
        Ok(()) => make_json_resp(200, &json!({ "status": "deleted", "name": name })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_github_webhook(req: &Value, query_str: &str, service: &ColabCronService) -> Value {
    let q = parse_query_params(query_str);
    let raw_body = extract_raw_body_str(req);
    let body: Value = match serde_json::from_str(&raw_body) {
        Ok(v) => v,
        Err(e) => return make_error_resp(400, &format!("invalid webhook JSON: {e}")),
    };

    let branch_opt = body
        .get("ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("refs/heads/"))
        .map(str::to_string);
    let repo_full_name = body
        .get("repository")
        .and_then(|r| r.get("full_name"))
        .and_then(Value::as_str);

    let matched_link = branch_opt.as_deref().and_then(|br| {
        repo_full_name.and_then(|repo| {
            service
                .resolve_github_link_for_repo(repo, br)
                .ok()
                .flatten()
        })
    });

    let pipeline_id = q
        .get("pipeline_id")
        .or_else(|| body.get("pipeline_id"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            matched_link
                .as_ref()
                .map(|l| l.pipeline_id.as_str().to_string())
        })
        .unwrap_or_default();

    let bound_link = matched_link
        .as_ref()
        .filter(|l| l.pipeline_id.as_str() == pipeline_id);

    let pipeline = match service.get_pipeline(&pipeline_id) {
        Ok(p) => p,
        Err(e) => return domain_error_resp(&e),
    };

    if let Some(sn) = bound_link.and_then(|l| l.webhook_secret_name.as_ref()) {
        let Some(secret_val) = service.get_secret_value(sn).ok().flatten() else {
            return make_error_resp(401, "linked webhook secret not configured");
        };
        let sig = extract_header_value(req, "x-hub-signature-256").unwrap_or("");
        if !verify_github_signature(&secret_val, raw_body.as_bytes(), sig) {
            return make_error_resp(401, "invalid or missing X-Hub-Signature-256");
        }
    } else if let Some(ref secret_ref) = pipeline.webhook_secret_ref {
        let sig = extract_header_value(req, "x-hub-signature-256").unwrap_or("");
        let secret_val = std::env::var(secret_ref).unwrap_or_default();
        if secret_val.is_empty() || !verify_github_signature(&secret_val, raw_body.as_bytes(), sig)
        {
            return make_error_resp(401, "invalid or missing X-Hub-Signature-256");
        }
    }

    let event = extract_header_value(req, "x-github-event")
        .unwrap_or("push")
        .to_string();
    let commit_sha = body
        .get("after")
        .or_else(|| body.get("head_commit").and_then(|c| c.get("id")))
        .and_then(Value::as_str)
        .map(str::to_string);

    match service.trigger_pipeline(
        &pipeline_id,
        TriggerSource::Webhook {
            provider: "github".to_string(),
            event,
        },
        branch_opt,
        commit_sha,
        BTreeMap::new(),
    ) {
        Ok(run) => {
            let (provisioned, provision_err) = if let Some(link) = bound_link {
                match service.auto_provision_for_github_link(link) {
                    Ok(opt) => (opt, None),
                    Err(e) => (None, Some(e.to_string())),
                }
            } else {
                (None, None)
            };
            make_json_resp(
                200,
                &json!({
                    "status": "triggered",
                    "run": run,
                    "auto_provisioned": provisioned.map(|(acc, rt)| json!({ "account_id": acc, "runtime": rt })),
                    "auto_provision_error": provision_err
                }),
            )
        }
        Err(e) => domain_error_resp(&e),
    }
}
