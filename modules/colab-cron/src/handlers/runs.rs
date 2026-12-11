//! Interface Adapters: Worker Job Polling, Logs, Completion, Runs, Secrets, Artifacts & GitHub Webhooks.

use crate::domain::{GitHubRepoLink, Pipeline, SecretName, TriggerSource, WorkerHardwareStats};
use crate::rpc::{
    domain_error_resp, extract_header_value, extract_raw_body_str, extract_request_body,
    extract_worker_token, make_error_resp, make_json_resp, parse_query_params,
};
use crate::service::ColabCronService;
use crate::transport::crypto::{decode_base64, verify_github_signature};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Allowed environment variable prefix for `Pipeline::webhook_secret_ref` fallback lookups.
pub const WEBHOOK_SECRET_ENV_PREFIX: &str = "COLAB_CRON_WEBHOOK_SECRET_";

pub fn handle_poll_job(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_worker_token(extract_worker_token(req)) {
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
    if let Err(e) = service.authorize_worker_token(extract_worker_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let run_id = body.get("run_id").and_then(Value::as_str).unwrap_or("");
    let exec_id = body.get("exec_id").and_then(Value::as_str).unwrap_or("");
    let worker_id = body
        .get("worker_id")
        .and_then(Value::as_str)
        .or_else(|| extract_header_value(req, "x-worker-id"));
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

    match service.ingest_job_logs(run_id, exec_id, worker_id, stream, &lines) {
        Ok(appended) => make_json_resp(200, &json!({ "status": "ok", "appended": appended })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_complete_job(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_worker_token(extract_worker_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let run_id = body.get("run_id").and_then(Value::as_str).unwrap_or("");
    let exec_id = body.get("exec_id").and_then(Value::as_str).unwrap_or("");
    let worker_id = body
        .get("worker_id")
        .and_then(Value::as_str)
        .or_else(|| extract_header_value(req, "x-worker-id"));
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
    if let Err(e) = service.authorize_worker_token(extract_worker_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let run_id = body.get("run_id").and_then(Value::as_str).unwrap_or("");
    let exec_id = body.get("exec_id").and_then(Value::as_str).unwrap_or("");
    let worker_id = body
        .get("worker_id")
        .and_then(Value::as_str)
        .or_else(|| extract_header_value(req, "x-worker-id"));
    let name = body.get("name").and_then(Value::as_str).unwrap_or("");
    let b64 = body
        .get("content_base64")
        .and_then(Value::as_str)
        .unwrap_or("");
    let bytes = match decode_base64(b64) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };

    match service.register_artifact(run_id, exec_id, worker_id, name, &bytes) {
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

    let event = extract_header_value(req, "x-github-event")
        .unwrap_or("push")
        .trim()
        .to_ascii_lowercase();
    let explicit_pid = q
        .get("pipeline_id")
        .or_else(|| body.get("pipeline_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let repo_full_name = body
        .get("repository")
        .and_then(|r| r.get("full_name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let branch_opt = body
        .get("ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("refs/heads/"))
        .filter(|b| !b.is_empty());

    let (pipeline, bound_link) =
        match resolve_webhook_target(explicit_pid, repo_full_name, branch_opt, service) {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };

    let sig = extract_header_value(req, "x-hub-signature-256").unwrap_or("");
    if let Err(err_msg) = verify_webhook_hmac(
        &pipeline,
        bound_link.as_ref(),
        raw_body.as_bytes(),
        sig,
        service,
    ) {
        return make_error_resp(401, err_msg);
    }

    if let Some(skip_resp) = check_webhook_skip(&event, &body, branch_opt, bound_link.as_ref()) {
        return skip_resp;
    }
    let Some(branch) = branch_opt else {
        return make_json_resp(
            200,
            &json!({ "status": "skipped", "skipped": true, "reason": "non-branch ref" }),
        );
    };

    let commit_sha = body
        .get("after")
        .or_else(|| body.get("head_commit").and_then(|c| c.get("id")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !s.bytes().all(|b| b == b'0'))
        .map(str::to_string);

    let run = match service.trigger_pipeline(
        pipeline.id.as_str(),
        TriggerSource::Webhook {
            provider: "github".to_string(),
            event,
        },
        Some(branch.to_string()),
        commit_sha,
        BTreeMap::new(),
    ) {
        Ok(r) => r,
        Err(e) => return domain_error_resp(&e),
    };

    let (auto_provisioned, auto_provision_error) = match bound_link.as_ref() {
        Some(link) => match service.auto_provision_for_github_link(link) {
            Ok(Some((acc, rt))) => (Some(json!({ "account_id": acc, "runtime": rt })), None),
            Ok(None) => (None, None),
            Err(e) => (None, Some(e.to_string())),
        },
        None => (None, None),
    };

    make_json_resp(
        200,
        &json!({
            "status": "triggered",
            "run": run,
            "auto_provisioned": auto_provisioned,
            "auto_provision_error": auto_provision_error
        }),
    )
}

fn resolve_webhook_target(
    explicit_pid: Option<&str>,
    repo_full_name: Option<&str>,
    branch_opt: Option<&str>,
    service: &ColabCronService,
) -> Result<(Pipeline, Option<GitHubRepoLink>), Value> {
    let repo_links = repo_full_name
        .and_then(|repo| service.find_github_links_for_repo(repo).ok())
        .unwrap_or_default();

    if let Some(req_pid) = explicit_pid {
        let pipeline = service
            .get_pipeline(req_pid)
            .map_err(|e| domain_error_resp(&e))?;
        let matching_link = repo_links
            .iter()
            .find(|l| {
                l.pipeline_id == pipeline.id && branch_opt.is_none_or(|br| l.matches_branch(br))
            })
            .or_else(|| repo_links.iter().find(|l| l.pipeline_id == pipeline.id))
            .cloned();
        return Ok((pipeline, matching_link));
    }

    let candidate_link = branch_opt
        .and_then(|br| repo_links.iter().find(|l| l.matches_branch(br)).cloned())
        .or_else(|| repo_links.into_iter().next())
        .ok_or_else(|| make_error_resp(401, "missing pipeline_id or matching GitHub repo link"))?;

    let pipeline = service
        .get_pipeline(candidate_link.pipeline_id.as_str())
        .map_err(|e| domain_error_resp(&e))?;
    Ok((pipeline, Some(candidate_link)))
}

fn is_allowed_webhook_secret_env(name: &str) -> bool {
    name.starts_with(WEBHOOK_SECRET_ENV_PREFIX)
        && name.len() > WEBHOOK_SECRET_ENV_PREFIX.len()
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn verify_webhook_hmac<'a>(
    pipeline: &Pipeline,
    bound_link: Option<&GitHubRepoLink>,
    raw_body: &[u8],
    sig_header: &str,
    service: &ColabCronService,
) -> Result<(), &'a str> {
    let expected_secret =
        if let Some(secret_name) = bound_link.and_then(|l| l.webhook_secret_name.as_ref()) {
            service
                .get_secret_value(secret_name)
                .ok()
                .flatten()
                .filter(|s| !s.is_empty())
                .ok_or("linked webhook secret not configured")?
        } else if let Some(secret_ref) = pipeline
            .webhook_secret_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            SecretName::parse(secret_ref)
                .ok()
                .and_then(|sn| service.get_secret_value(&sn).ok().flatten())
                .or_else(|| {
                    is_allowed_webhook_secret_env(secret_ref)
                        .then(|| std::env::var(secret_ref).ok())
                        .flatten()
                })
                .filter(|s| !s.is_empty())
                .ok_or("pipeline webhook secret not configured")?
        } else {
            return Err("webhook secret is required but not configured");
        };

    if !verify_github_signature(&expected_secret, raw_body, sig_header) {
        return Err("invalid or missing X-Hub-Signature-256");
    }
    Ok(())
}

fn check_webhook_skip(
    event: &str,
    body: &Value,
    branch_opt: Option<&str>,
    bound_link: Option<&GitHubRepoLink>,
) -> Option<Value> {
    if event == "ping" {
        return Some(make_json_resp(
            200,
            &json!({ "status": "pong", "skipped": true, "reason": "ping event" }),
        ));
    }
    if event != "push" {
        return Some(make_json_resp(
            200,
            &json!({ "status": "skipped", "skipped": true, "reason": format!("unsupported event '{event}'") }),
        ));
    }
    if body.get("deleted").and_then(Value::as_bool) == Some(true) {
        return Some(make_json_resp(
            200,
            &json!({ "status": "skipped", "skipped": true, "reason": "branch deletion event" }),
        ));
    }
    let Some(branch) = branch_opt else {
        return Some(make_json_resp(
            200,
            &json!({ "status": "skipped", "skipped": true, "reason": "non-branch ref" }),
        ));
    };
    if let Some(link) = bound_link {
        if !link.matches_branch(branch) {
            return Some(make_json_resp(
                200,
                &json!({ "status": "skipped", "skipped": true, "reason": "branch filtered out" }),
            ));
        }
    }
    None
}
