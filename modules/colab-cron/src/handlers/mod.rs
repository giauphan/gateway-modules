//! Interface Adapters: Primary Request Router & Dispatcher.

pub mod chat;
pub mod colab_accounts;
pub mod oauth;
pub mod pipelines;
pub mod runs;
pub mod workers;

use crate::mcp::handle_mcp_tool_request;
use crate::rpc::{
    domain_error_resp, extract_header_value, extract_request_body, make_error_resp, make_json_resp,
    make_text_resp,
};
use crate::service::ColabCronService;
use serde_json::{json, Value};

#[must_use]
pub fn handle_request(req: &Value, service: &ColabCronService) -> Value {
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("/");
    let (path_only, query_str) = match raw_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_path, ""),
    };
    let clean_path = path_only.trim_end_matches('/');

    if let Some(resp) = handle_mcp_route(req, clean_path, service) {
        return resp;
    }
    if let Some(resp) = handle_core_route(req, clean_path, &method, service) {
        return resp;
    }
    if let Some(resp) = handle_domain_routes(req, clean_path, query_str, &method, service) {
        return resp;
    }

    make_error_resp(404, &format!("Not Found: {method} {raw_path}"))
}

fn handle_mcp_route(req: &Value, clean_path: &str, service: &ColabCronService) -> Option<Value> {
    if let Some(tool_name) = extract_header_value(req, "x-mcp-tool") {
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        let args = body.get("arguments").unwrap_or(&body);
        return Some(make_json_resp(
            200,
            &handle_mcp_tool_request(tool_name, args, service),
        ));
    }

    if clean_path == "/tools/call" || clean_path.ends_with("/tools/call") {
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        let tool_name = body.get("name").and_then(Value::as_str).unwrap_or("");
        let default_args = json!({});
        let args = body.get("arguments").unwrap_or(&default_args);
        return Some(make_json_resp(
            200,
            &handle_mcp_tool_request(tool_name, args, service),
        ));
    }

    None
}

fn handle_core_route(
    req: &Value,
    clean_path: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path == "/health" || clean_path.ends_with("/health") {
        return Some(make_json_resp(
            200,
            &json!({
                "status": "healthy",
                "module": "colab-cron",
                "version": env!("CARGO_PKG_VERSION")
            }),
        ));
    }

    if clean_path == "/config" || clean_path.ends_with("/config") {
        if method == "POST" || method == "PUT" {
            let body = match extract_request_body(req) {
                Ok(b) => b,
                Err(e) => return Some(make_error_resp(400, &e)),
            };
            return Some(match service.update_config(&body) {
                Ok(cfg) => make_json_resp(
                    200,
                    &json!({ "status": "ok", "config": redact_config(&cfg) }),
                ),
                Err(e) => domain_error_resp(&e),
            });
        }
        return Some(match service.get_config() {
            Ok(cfg) => make_json_resp(200, &json!({ "config": redact_config(&cfg) })),
            Err(e) => domain_error_resp(&e),
        });
    }

    if clean_path.is_empty() || clean_path == "/ui" || clean_path.ends_with("/ui") {
        let html = crate::ui::render_dashboard_html(service);
        return Some(make_text_resp(200, "text/html; charset=utf-8", &html));
    }

    if clean_path == "/models" || clean_path == "/v1/models" || clean_path.ends_with("/models") {
        return Some(chat::handle_models());
    }

    if clean_path == "/chat/completions"
        || clean_path == "/v1/chat/completions"
        || clean_path.ends_with("/chat/completions")
    {
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        return Some(chat::handle_chat_completions(&body, service));
    }

    None
}

fn handle_account_and_github_routes(
    req: &Value,
    clean_path: &str,
    query_str: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path.ends_with("/oauth/start") {
        return Some(oauth::handle_oauth_start(req, service));
    }
    if clean_path.ends_with("/oauth/callback") {
        return Some(oauth::handle_oauth_callback(query_str, service));
    }
    if clean_path.ends_with("/accounts/refresh") {
        return Some(oauth::handle_refresh_account(req, service));
    }
    if clean_path.ends_with("/accounts/import-cli") {
        return Some(oauth::handle_import_cli_profiles(service));
    }
    if clean_path.ends_with("/accounts/token") {
        return Some(oauth::handle_export_account_token(req, service));
    }
    if clean_path.ends_with("/accounts/upsert") {
        return Some(colab_accounts::handle_upsert_account(req, service));
    }
    if clean_path.ends_with("/accounts/list")
        || (clean_path.ends_with("/accounts") && method == "GET")
    {
        return Some(colab_accounts::handle_list_accounts(service));
    }
    if clean_path.ends_with("/accounts/delete") {
        return Some(colab_accounts::handle_delete_account(req, service));
    }
    if clean_path.ends_with("/accounts/verify") {
        return Some(colab_accounts::handle_verify_account(req, service));
    }
    if clean_path.ends_with("/accounts/runtimes/provision") {
        return Some(colab_accounts::handle_provision_runtime(req, service));
    }
    if clean_path.ends_with("/accounts/runtimes/list") {
        return Some(colab_accounts::handle_list_account_runtimes(req, service));
    }
    if clean_path.ends_with("/accounts/runtimes/delete") {
        return Some(colab_accounts::handle_delete_account_runtime(req, service));
    }
    if clean_path.ends_with("/github-links/upsert") {
        return Some(colab_accounts::handle_upsert_github_link(req, service));
    }
    if clean_path.ends_with("/github-links/list")
        || (clean_path.ends_with("/github-links") && method == "GET")
    {
        return Some(colab_accounts::handle_list_github_links(service));
    }
    if clean_path.ends_with("/github-links/delete") {
        return Some(colab_accounts::handle_delete_github_link(req, service));
    }
    None
}

fn handle_domain_routes(
    req: &Value,
    clean_path: &str,
    query_str: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if let Some(resp) =
        handle_account_and_github_routes(req, clean_path, query_str, method, service)
    {
        return Some(resp);
    }
    if let Some(resp) = handle_worker_routes(req, clean_path, query_str, method, service) {
        return Some(resp);
    }

    // Pipeline & Cron endpoints
    if clean_path.ends_with("/pipelines/upsert") {
        return Some(pipelines::handle_upsert_pipeline(req, service));
    }
    if clean_path.ends_with("/pipelines/list")
        || (clean_path.ends_with("/pipelines") && method == "GET")
    {
        return Some(pipelines::handle_list_pipelines(service));
    }
    if clean_path.ends_with("/pipelines/delete") {
        return Some(pipelines::handle_delete_pipeline(req, service));
    }
    if clean_path.ends_with("/pipelines/trigger") {
        return Some(pipelines::handle_trigger_pipeline(req, service));
    }
    if clean_path.ends_with("/cron/upsert") {
        return Some(pipelines::handle_upsert_cron(req, service));
    }
    if clean_path.ends_with("/cron/list") || (clean_path.ends_with("/cron") && method == "GET") {
        return Some(pipelines::handle_list_cron(service));
    }
    if clean_path.ends_with("/cron/toggle") {
        return Some(pipelines::handle_toggle_cron(req, service));
    }
    if clean_path.ends_with("/cron/delete") {
        return Some(pipelines::handle_delete_cron(req, service));
    }
    if clean_path.ends_with("/cron/evaluate") {
        return Some(pipelines::handle_evaluate_cron(req));
    }
    if clean_path.ends_with("/tick") {
        return Some(pipelines::handle_tick(service));
    }

    // Runner, Runs, Artifacts, Secrets, Webhooks, Metrics
    if clean_path.ends_with("/jobs/poll") {
        return Some(runs::handle_poll_job(req, service));
    }
    if clean_path.ends_with("/jobs/log") || clean_path.ends_with("/jobs/logs") {
        return Some(runs::handle_ingest_logs(req, service));
    }
    if clean_path.ends_with("/jobs/complete") {
        return Some(runs::handle_complete_job(req, service));
    }
    if clean_path.ends_with("/runs/list") || (clean_path.ends_with("/runs") && method == "GET") {
        return Some(runs::handle_list_runs(req, query_str, service));
    }
    if clean_path.ends_with("/runs/get") || clean_path.ends_with("/runs/logs") {
        return Some(runs::handle_get_run(req, query_str, service));
    }
    if clean_path.ends_with("/runs/cancel") {
        return Some(runs::handle_cancel_run(req, service));
    }
    if clean_path.ends_with("/artifacts/upload") {
        return Some(runs::handle_upload_artifact(req, service));
    }
    if clean_path.ends_with("/secrets/set") {
        return Some(runs::handle_set_secret(req, service));
    }
    if clean_path.ends_with("/secrets/list") {
        return Some(runs::handle_list_secrets(service));
    }
    if clean_path.ends_with("/secrets/delete") {
        return Some(runs::handle_delete_secret(req, service));
    }
    if clean_path.ends_with("/webhooks/github") {
        return Some(runs::handle_github_webhook(req, query_str, service));
    }
    if clean_path.ends_with("/metrics") {
        return Some(match service.get_metrics() {
            Ok(m) => make_json_resp(200, &json!({ "metrics": m })),
            Err(e) => domain_error_resp(&e),
        });
    }

    None
}

fn handle_worker_routes(
    req: &Value,
    clean_path: &str,
    query_str: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path.ends_with("/workers/register") {
        return Some(workers::handle_register_worker(req, service));
    }
    if clean_path.ends_with("/workers/list")
        || (clean_path.ends_with("/workers") && method == "GET")
    {
        return Some(workers::handle_list_workers(service));
    }
    if clean_path.ends_with("/workers/remove") {
        return Some(workers::handle_remove_worker(req, service));
    }
    if clean_path.ends_with("/workers/heartbeat") {
        return Some(workers::handle_heartbeat_worker(req, service));
    }
    if clean_path.ends_with("/notebooks/colab-worker.ipynb") {
        return Some(workers::handle_colab_artifact_generation(
            query_str, true, service,
        ));
    }
    if clean_path.ends_with("/bootstrap.py") {
        return Some(workers::handle_colab_artifact_generation(
            query_str, false, service,
        ));
    }
    None
}

fn redact_config(cfg: &crate::ports::ClusterConfig) -> Value {
    let mut v = serde_json::to_value(cfg).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        let has_worker_tok = cfg
            .worker_registration_token
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        let has_oauth_sec = cfg
            .oauth_client_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        obj.remove("worker_registration_token");
        obj.remove("oauth_client_secret");
        obj.insert(
            "has_worker_registration_token".to_string(),
            Value::Bool(has_worker_tok),
        );
        obj.insert(
            "has_oauth_client_secret".to_string(),
            Value::Bool(has_oauth_sec),
        );
    }
    v
}
