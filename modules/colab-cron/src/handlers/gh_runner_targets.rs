//! Interface Adapters: HTTP Handlers for Saved GitHub Actions Runner Targets (SQLite CRUD).

use crate::domain::MAX_TARGET_RUNNERS;
use crate::handlers::gh_runners::parse_runner_spec;
use crate::handlers::require_methods;
use crate::rpc::{domain_error_resp, extract_request_body, make_error_resp, make_json_resp};
use crate::service::gh_runner_multi::parse_multi_repo_bulk_text;
use crate::service::gh_runner_targets::SaveRunnerTargetInput;
use crate::service::ColabCronService;
use serde_json::{json, Value};

pub fn route(
    req: &Value,
    clean_path: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path.ends_with("/github-runners/targets") && method == "GET"
        || clean_path.ends_with("/github-runners/targets/list")
    {
        return Some(handle_list_targets(req, service));
    }
    if clean_path.ends_with("/github-runners/targets/upsert") {
        return Some(
            require_methods(method, &["POST", "PUT"], clean_path)
                .unwrap_or_else(|| handle_upsert_target(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/targets/bulk-upsert") {
        return Some(
            require_methods(method, &["POST", "PUT"], clean_path)
                .unwrap_or_else(|| handle_bulk_upsert_targets(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/targets/delete") {
        return Some(
            require_methods(method, &["POST", "DELETE"], clean_path)
                .unwrap_or_else(|| handle_delete_target(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/targets/launch") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| handle_launch_target(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/targets/launch-all") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| handle_launch_all_targets(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/targets/toggle-keepalive") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| handle_toggle_keepalive(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/targets/heal") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| handle_heal_targets(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/sessions/cleanup") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| handle_cleanup_sessions(req, service, false)),
        );
    }
    if clean_path.ends_with("/github-runners/prune-offline") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| handle_cleanup_sessions(req, service, true)),
        );
    }
    None
}

fn handle_list_targets(req: &Value, service: &ColabCronService) -> Value {
    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("");
    let raw_query = req.get("query").and_then(Value::as_str).unwrap_or("");
    let want_live = raw_path.contains("live=1")
        || raw_path.contains("live=true")
        || raw_query.contains("live=1")
        || raw_query.contains("live=true");
    let res = if want_live {
        service.list_saved_runner_targets_live()
    } else {
        service.list_saved_runner_targets()
    };
    match res {
        Ok(targets) => make_json_resp(200, &json!({ "status": "ok", "targets": targets })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_upsert_target(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let spec = parse_runner_spec(&body);
    let max_runners_u64 = u64::try_from(MAX_TARGET_RUNNERS).unwrap_or(32);
    let count = usize::try_from(
        body.get("count")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .clamp(1, max_runners_u64),
    )
    .unwrap_or(1);
    let id = body
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let allow_runner_rename = body
        .get("allow_runner_rename")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let input = SaveRunnerTargetInput {
        id,
        repo_full_name: spec.repo_full_name,
        runner_name: spec.runner_name,
        labels: spec.labels,
        gpu: spec.gpu,
        count,
        account_id: spec.account_id,
        ephemeral: spec.ephemeral,
        github_secret_name: spec.github_secret_name,
        registration_token: spec.registration_token,
        keep_alive: body.get("keep_alive").and_then(Value::as_bool),
        check_interval_secs: body.get("check_interval_secs").and_then(Value::as_u64),
    };
    match service.upsert_saved_runner_target_with_opts(&input, allow_runner_rename) {
        Ok(target) => make_json_resp(200, &json!({ "status": "ok", "target": target })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_bulk_upsert_targets(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let base_spec = parse_runner_spec(&body);
    let bulk_text = body
        .get("bulk_text")
        .or_else(|| body.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let entries = match parse_multi_repo_bulk_text(bulk_text) {
        Ok(e) => e,
        Err(e) => return domain_error_resp(&e),
    };
    match service.bulk_upsert_saved_runner_targets(&entries, &base_spec) {
        Ok(targets) => make_json_resp(
            200,
            &json!({
                "status": "ok",
                "saved": targets.len(),
                "targets": targets
            }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_delete_target(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("id")
        .or_else(|| body.get("target_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.delete_saved_runner_target(id) {
        Ok(removed) => make_json_resp(200, &json!({ "status": "ok", "removed": removed })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_launch_target(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("id")
        .or_else(|| body.get("target_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let override_token = body
        .get("registration_token")
        .or_else(|| body.get("runner_token"))
        .and_then(Value::as_str);
    let auto_provision = body
        .get("auto_provision")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match service.launch_saved_runner_target(id, override_token, auto_provision) {
        Ok(batch) => make_json_resp(
            200,
            &json!({
                "status": "ok",
                "repo_full_name": batch.repo_full_name,
                "count": batch.count,
                "launched": batch.launched,
                "message": batch.summary_message
            }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_launch_all_targets(req: &Value, service: &ColabCronService) -> Value {
    let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
    let auto_provision = body
        .get("auto_provision")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match service.launch_all_saved_runner_targets(auto_provision) {
        Ok(batch) => make_json_resp(
            200,
            &json!({
                "status": "ok",
                "repo_full_name": batch.repo_full_name,
                "count": batch.count,
                "launched": batch.launched,
                "message": batch.summary_message
            }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_toggle_keepalive(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("id")
        .or_else(|| body.get("target_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let keep_alive = body
        .get("keep_alive")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let interval = body.get("check_interval_secs").and_then(Value::as_u64);
    match service.toggle_saved_runner_keep_alive(id, keep_alive, interval) {
        Ok(target) => make_json_resp(200, &json!({ "status": "ok", "target": target })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_heal_targets(req: &Value, service: &ColabCronService) -> Value {
    let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
    let force = body.get("force").and_then(Value::as_bool).unwrap_or(true);
    match service.reconcile_saved_runner_targets(force) {
        Ok(report) => make_json_resp(200, &json!({ "status": "ok", "report": report })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_cleanup_sessions(
    req: &Value,
    service: &ColabCronService,
    default_github_only: bool,
) -> Value {
    let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
    let prune_offline = body
        .get("prune_offline_named")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let github_only = body
        .get("github_only")
        .and_then(Value::as_bool)
        .unwrap_or(default_github_only);
    let extra_repo_str = body
        .get("repo_full_name")
        .or_else(|| body.get("repo"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let secret_name = body
        .get("github_secret_name")
        .and_then(Value::as_str)
        .unwrap_or("GITHUB_TOKEN");
    let extra_repo = extra_repo_str.map(|r| (r, secret_name));
    match service.cleanup_colab_sessions_with_extra_repo(prune_offline, extra_repo, github_only) {
        Ok(report) => make_json_resp(200, &json!({ "status": "ok", "report": report })),
        Err(e) => domain_error_resp(&e),
    }
}
