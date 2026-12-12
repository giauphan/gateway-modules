//! Interface Adapters: 1-Click GitHub Actions Self-Hosted Runner HTTP Handlers.

use crate::domain::GpuType;
use crate::rpc::{domain_error_resp, extract_request_body, make_error_resp, make_json_resp};
use crate::service::gh_runner_multi::{parse_multi_repo_bulk_text, MultiRepoRunnerEntry};
use crate::service::gh_runner_ops::GitHubRunnerSpec;
use crate::service::ColabCronService;
use serde_json::{json, Value};

pub(crate) fn parse_runner_spec(body: &Value) -> GitHubRunnerSpec {
    let repo_full_name = body
        .get("repo_full_name")
        .or_else(|| body.get("repo"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let runner_name = body
        .get("runner_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let labels = match body.get("labels") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    };
    let ephemeral = body
        .get("ephemeral")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let gpu = body
        .get("gpu")
        .or_else(|| body.get("preferred_gpu"))
        .and_then(Value::as_str)
        .map_or(GpuType::T4, GpuType::parse_lossy);
    let account_id = body
        .get("account_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let github_secret_name = body
        .get("github_secret_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("GITHUB_TOKEN")
        .to_string();
    let registration_token = body
        .get("registration_token")
        .or_else(|| body.get("runner_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    GitHubRunnerSpec {
        repo_full_name,
        runner_name,
        labels,
        ephemeral,
        gpu,
        account_id,
        github_secret_name,
        registration_token,
    }
}

pub fn handle_gh_runner_token(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let spec = parse_runner_spec(&body);
    match service.create_github_runner_token(&spec.repo_full_name, &spec.github_secret_name) {
        Ok(tok) => make_json_resp(
            200,
            &json!({
                "status": "ok",
                "repo_full_name": spec.repo_full_name,
                "token": tok.token,
                "expires_at": tok.expires_at
            }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_gh_runner_list(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let spec = parse_runner_spec(&body);
    match service.list_github_repo_runners(&spec.repo_full_name, &spec.github_secret_name) {
        Ok(runners) => make_json_resp(
            200,
            &json!({
                "status": "ok",
                "count": runners.len(),
                "runners": runners
            }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_gh_runner_generate(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let spec = parse_runner_spec(&body);
    match service.generate_github_runner_bundle(&spec) {
        Ok(bundle) => make_json_resp(200, &json!({ "status": "ok", "bundle": bundle })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_gh_runner_launch(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let spec = parse_runner_spec(&body);
    let auto_provision = body
        .get("auto_provision")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match service.launch_github_runner_on_colab(&spec, auto_provision) {
        Ok(res) => make_json_resp(200, &json!({ "status": "ok", "launch": res })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_gh_runner_launch_batch(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let spec = parse_runner_spec(&body);
    let count = body
        .get("count")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(2);
    let auto_provision = body
        .get("auto_provision")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match service.launch_github_runner_batch(&spec, count, auto_provision) {
        Ok(res) => make_json_resp(200, &json!({ "status": "ok", "batch": res })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_gh_runner_launch_multi(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let base_spec = parse_runner_spec(&body);
    let auto_provision = body
        .get("auto_provision")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let entries: Vec<MultiRepoRunnerEntry> =
        if let Some(arr) = body.get("entries").and_then(Value::as_array) {
            arr.iter()
                .map(|item| MultiRepoRunnerEntry {
                    repo_full_name: item
                        .get("repo_full_name")
                        .or_else(|| item.get("repo"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    registration_token: item
                        .get("registration_token")
                        .or_else(|| item.get("token"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    count: item
                        .get("count")
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(1),
                    runner_name: item
                        .get("runner_name")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                })
                .collect()
        } else {
            let bulk = body.get("bulk_text").and_then(Value::as_str).unwrap_or("");
            match parse_multi_repo_bulk_text(bulk) {
                Ok(list) => list,
                Err(e) => return domain_error_resp(&e),
            }
        };

    match service.launch_github_runner_multi(&entries, &base_spec, auto_provision) {
        Ok(res) => make_json_resp(200, &json!({ "status": "ok", "batch": res })),
        Err(e) => domain_error_resp(&e),
    }
}
