//! Interface Adapters: Primary Request Router & Transport-Aware Auth Dispatcher.

pub mod chat;
pub mod colab_accounts;
pub mod gh_runner_targets;
pub mod gh_runners;
pub mod oauth;
pub mod pipelines;
pub mod runs;
pub mod tasks;
pub mod workers;

use crate::domain::{MODULE_ID, PHYSICAL_TABLE_TASK};
use crate::mcp::{get_mcp_tools_list, handle_mcp_jsonrpc_or_tool, handle_mcp_tool_request};
use crate::rpc::{
    domain_error_resp, extract_admin_token, extract_header_value, extract_request_body,
    extract_worker_token, make_error_resp, make_html_resp, make_json_resp,
    make_method_not_allowed_resp, make_text_resp, parse_query_params, wants_html,
};
use crate::service::ColabCronService;
use serde_json::{json, Value};

const MOUNT_PREFIX: &str = "/custom/colab-cron";
const GATEWAY_MOUNT_PREFIX: &str = "/modules/colab-cron";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportOrigin {
    /// Trusted Toolcase Gateway `stdio-stream` pipe.
    GatewayStdio,
    /// Standalone TCP HTTP/1.1 listener (`http_server.rs`).
    DirectHttp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteAccess {
    Public,
    Worker,
    Admin,
}

#[must_use]
pub fn strip_mount_prefix(path: &str) -> &str {
    for prefix in [MOUNT_PREFIX, GATEWAY_MOUNT_PREFIX] {
        if let Some(rest) = path.strip_prefix(prefix) {
            if rest.is_empty() {
                return "";
            }
            if rest.starts_with('/') {
                return rest;
            }
        }
    }
    path
}

#[must_use]
pub fn handle_request(req: &Value, service: &ColabCronService) -> Value {
    handle_request_with_origin(req, service, TransportOrigin::GatewayStdio)
}

#[must_use]
pub fn handle_request_with_origin(
    req: &Value,
    service: &ColabCronService,
    origin: TransportOrigin,
) -> Value {
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if method == "OPTIONS" {
        return make_text_resp(204, "text/plain; charset=utf-8", "");
    }

    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("/");
    let (path_only, query_str) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    let stripped = strip_mount_prefix(path_only);
    let clean_path = stripped.trim_end_matches('/');

    if let Some(auth_err) = enforce_transport_auth(req, clean_path, &method, origin, service) {
        return auth_err;
    }

    if let Some(resp) = handle_mcp_route(req, clean_path, &method, service) {
        return resp;
    }
    if let Some(resp) = handle_core_route(req, clean_path, query_str, &method, origin, service) {
        return resp;
    }
    if let Some(resp) = handle_domain_routes(req, clean_path, query_str, &method, service) {
        return resp;
    }

    make_error_resp(404, &format!("Not Found: {method} {raw_path}"))
}

pub(crate) fn require_methods(method: &str, allowed: &[&str], clean_path: &str) -> Option<Value> {
    if allowed.contains(&method) {
        None
    } else {
        Some(make_method_not_allowed_resp(clean_path, method, allowed))
    }
}

fn classify_route_access(req: &Value, clean_path: &str, method: &str) -> RouteAccess {
    if extract_header_value(req, "x-mcp-tool").is_some() {
        return RouteAccess::Admin;
    }
    if clean_path == "/health"
        || clean_path.ends_with("/health")
        || clean_path.ends_with("/webhooks/github")
        || clean_path.ends_with("/oauth/callback")
        || (method == "GET" && matches!(clean_path, "" | "/ui" | "/tasks/ui"))
    {
        return RouteAccess::Public;
    }
    if clean_path.ends_with("/workers/register")
        || clean_path.ends_with("/workers/heartbeat")
        || clean_path.ends_with("/jobs/poll")
        || clean_path.ends_with("/jobs/log")
        || clean_path.ends_with("/jobs/logs")
        || clean_path.ends_with("/jobs/complete")
        || clean_path.ends_with("/artifacts/upload")
    {
        return RouteAccess::Worker;
    }
    RouteAccess::Admin
}

fn enforce_transport_auth(
    req: &Value,
    clean_path: &str,
    method: &str,
    origin: TransportOrigin,
    service: &ColabCronService,
) -> Option<Value> {
    match (origin, classify_route_access(req, clean_path, method)) {
        (_, RouteAccess::Public) | (TransportOrigin::GatewayStdio, RouteAccess::Admin) => None,
        (TransportOrigin::DirectHttp, RouteAccess::Worker) => service
            .authorize_worker_token_strict(extract_worker_token(req), true)
            .err()
            .map(|e| domain_error_resp(&e)),
        (TransportOrigin::GatewayStdio, RouteAccess::Worker) => service
            .authorize_worker_token_strict(extract_worker_token(req), false)
            .err()
            .map(|e| domain_error_resp(&e)),
        (TransportOrigin::DirectHttp, RouteAccess::Admin) => service
            .authorize_admin_token(extract_admin_token(req), true)
            .err()
            .map(|e| domain_error_resp(&e)),
    }
}

fn handle_mcp_route(
    req: &Value,
    clean_path: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if let Some(tool_name) = extract_header_value(req, "x-mcp-tool") {
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        let args = body.get("arguments").unwrap_or(&body);
        return Some(make_json_resp(
            200,
            &handle_mcp_tool_request(tool_name, args, service),
        ));
    }

    if clean_path == "/tools/list" || clean_path.ends_with("/tools/list") {
        return Some(make_json_resp(
            200,
            &json!({ "tools": get_mcp_tools_list() }),
        ));
    }

    if clean_path == "/tools/call" || clean_path.ends_with("/tools/call") {
        if let Some(err) = require_methods(method, &["POST"], clean_path) {
            return Some(err);
        }
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        let tool_name = body.get("name").and_then(Value::as_str).unwrap_or("");
        let default_args = json!({});
        let args = body.get("arguments").unwrap_or(&default_args);
        return Some(make_json_resp(
            200,
            &handle_mcp_tool_request(tool_name, args, service),
        ));
    }

    if matches!(
        clean_path,
        "/mcp/sse" | "/sse" | "/v1/mcp/sse" | "/api/v1/mcp/sse"
    ) {
        if let Some(err) = require_methods(method, &["GET"], clean_path) {
            return Some(err);
        }
        let raw_path = req
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("/custom/colab-cron/mcp/sse");
        let mount = raw_path
            .split_once('?')
            .map_or(raw_path, |(p, _)| p)
            .strip_suffix("/mcp/sse")
            .or_else(|| raw_path.strip_suffix("/sse"))
            .unwrap_or("/custom/colab-cron");
        return Some(crate::rpc::make_text_resp(
            200,
            "text/event-stream; charset=utf-8",
            &format!("event: endpoint\ndata: {mount}/mcp\n\n"),
        ));
    }

    if matches!(clean_path, "/mcp" | "/v1/mcp" | "/api/v1/mcp") {
        if method == "GET" {
            return Some(make_json_resp(
                200,
                &json!({ "tools": get_mcp_tools_list() }),
            ));
        }
        if method == "DELETE" {
            return Some(crate::rpc::make_empty_resp(204));
        }
        if method == "POST" {
            let body = match extract_request_body(req) {
                Ok(b) => b,
                Err(e) => {
                    return Some(make_json_resp(
                        400,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": format!("Parse error: {e}") }
                        }),
                    ));
                }
            };
            return Some(handle_mcp_jsonrpc_or_tool(&body, service));
        }
        return require_methods(method, &["GET", "POST", "DELETE"], clean_path);
    }

    None
}

fn resolve_initial_tab(clean_path: &str, query_str: &str) -> &'static str {
    let q = parse_query_params(query_str);
    if let Some(tab) = q.get("tab").and_then(Value::as_str) {
        return match tab.trim().to_ascii_lowercase().as_str() {
            "workers" | "pipelines" | "cron" => "workers",
            "accounts" | "github" => "accounts",
            "logs" | "secrets" => "logs",
            "all" => "all",
            _ => "tasks",
        };
    }
    if clean_path == "/tasks/ui" || clean_path.ends_with("/tasks/ui") {
        "tasks"
    } else {
        "all"
    }
}

fn render_dashboard_for_origin(
    req: &Value,
    origin: TransportOrigin,
    initial_tab: &str,
    service: &ColabCronService,
) -> Value {
    let include_cfg = origin == TransportOrigin::GatewayStdio
        || service
            .authorize_admin_token(extract_admin_token(req), true)
            .is_ok();
    let html = crate::ui::render_dashboard_html_opts(service, initial_tab, include_cfg);
    make_html_resp(200, &html)
}

fn handle_core_route(
    req: &Value,
    clean_path: &str,
    query_str: &str,
    method: &str,
    origin: TransportOrigin,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path == "/health" || clean_path.ends_with("/health") {
        let task_count = service.count_tasks().unwrap_or(0);
        return Some(make_json_resp(
            200,
            &json!({
                "status": "healthy",
                "ok": true,
                "healthy": true,
                "module": MODULE_ID,
                "version": env!("CARGO_PKG_VERSION"),
                "table": PHYSICAL_TABLE_TASK,
                "task_count": task_count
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
                Ok(cfg) => {
                    let (oauth_ready, oauth_source) = service.oauth_readiness();
                    make_json_resp(
                        200,
                        &json!({
                            "status": "ok",
                            "config": cfg.to_public_view(),
                            "oauth_ready": oauth_ready,
                            "oauth_source": oauth_source
                        }),
                    )
                }
                Err(e) => domain_error_resp(&e),
            });
        }
        if method == "GET" {
            if origin == TransportOrigin::GatewayStdio && wants_html(req, query_str) {
                let tab = resolve_initial_tab(clean_path, query_str);
                return Some(render_dashboard_for_origin(req, origin, tab, service));
            }
            return Some(match service.get_config() {
                Ok(cfg) => {
                    let (oauth_ready, oauth_source) = service.oauth_readiness();
                    make_json_resp(
                        200,
                        &json!({
                            "status": "ok",
                            "config": cfg.to_public_view(),
                            "oauth_ready": oauth_ready,
                            "oauth_source": oauth_source
                        }),
                    )
                }
                Err(e) => domain_error_resp(&e),
            });
        }
        return require_methods(method, &["GET", "POST", "PUT"], clean_path);
    }

    if clean_path.is_empty()
        || matches!(
            clean_path,
            "/ui" | "/tasks/ui" | "/settings" | "/config-page"
        )
        || clean_path.ends_with("/ui")
    {
        let tab = resolve_initial_tab(clean_path, query_str);
        return Some(render_dashboard_for_origin(req, origin, tab, service));
    }

    if clean_path == "/models" || clean_path == "/v1/models" || clean_path.ends_with("/models") {
        return Some(chat::handle_models());
    }

    if clean_path == "/chat/completions"
        || clean_path == "/v1/chat/completions"
        || clean_path.ends_with("/chat/completions")
    {
        if let Some(err) = require_methods(method, &["POST"], clean_path) {
            return Some(err);
        }
        let body = extract_request_body(req).unwrap_or_else(|_| json!({}));
        return Some(chat::handle_chat_completions(&body, service));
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
    tasks::handle_task_routes(req, clean_path, query_str, method, service)
        .or_else(|| handle_account_routes(req, clean_path, query_str, method, service))
        .or_else(|| handle_github_link_routes(req, clean_path, method, service))
        .or_else(|| handle_worker_routes(req, clean_path, query_str, method, service))
        .or_else(|| handle_pipeline_and_cron_routes(req, clean_path, method, service))
        .or_else(|| handle_run_and_secret_routes(req, clean_path, query_str, method, service))
}

fn handle_account_routes(
    req: &Value,
    clean_path: &str,
    query_str: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path.ends_with("/oauth/start") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| oauth::handle_oauth_start(req, service)),
        );
    }
    if clean_path.ends_with("/oauth/callback") {
        return Some(
            require_methods(method, &["GET"], clean_path)
                .unwrap_or_else(|| oauth::handle_oauth_callback(query_str, service)),
        );
    }
    if clean_path.ends_with("/oauth/exchange") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| oauth::handle_oauth_exchange(req, service)),
        );
    }
    if clean_path.ends_with("/oauth/status") {
        return Some(
            require_methods(method, &["GET"], clean_path)
                .unwrap_or_else(|| oauth::handle_oauth_status(query_str, service)),
        );
    }
    if clean_path.ends_with("/accounts/refresh") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| oauth::handle_refresh_account(req, service)),
        );
    }
    if clean_path.ends_with("/accounts/import-cli") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| oauth::handle_import_cli_profiles(service)),
        );
    }
    if clean_path.ends_with("/accounts/token") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| oauth::handle_export_account_token(req, service)),
        );
    }
    if clean_path.ends_with("/accounts/upsert") {
        return Some(
            require_methods(method, &["POST", "PUT"], clean_path)
                .unwrap_or_else(|| colab_accounts::handle_upsert_account(req, service)),
        );
    }
    if clean_path.ends_with("/accounts/list")
        || (clean_path.ends_with("/accounts") && method == "GET")
    {
        return Some(colab_accounts::handle_list_accounts(service));
    }
    if clean_path.ends_with("/accounts/delete") {
        return Some(
            require_methods(method, &["POST", "DELETE"], clean_path)
                .unwrap_or_else(|| colab_accounts::handle_delete_account(req, service)),
        );
    }
    if clean_path.ends_with("/accounts/verify") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| colab_accounts::handle_verify_account(req, service)),
        );
    }
    if clean_path.ends_with("/accounts/runtimes/provision") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| colab_accounts::handle_provision_runtime(req, service)),
        );
    }
    if clean_path.ends_with("/accounts/runtimes/list") {
        return Some(colab_accounts::handle_list_account_runtimes(req, service));
    }
    if clean_path.ends_with("/accounts/runtimes/delete") {
        return Some(
            require_methods(method, &["POST", "DELETE"], clean_path)
                .unwrap_or_else(|| colab_accounts::handle_delete_account_runtime(req, service)),
        );
    }
    None
}

fn handle_github_link_routes(
    req: &Value,
    clean_path: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path.ends_with("/github-links/upsert") {
        return Some(
            require_methods(method, &["POST", "PUT"], clean_path)
                .unwrap_or_else(|| colab_accounts::handle_upsert_github_link(req, service)),
        );
    }
    if clean_path.ends_with("/github-links/list")
        || (clean_path.ends_with("/github-links") && method == "GET")
    {
        return Some(colab_accounts::handle_list_github_links(service));
    }
    if clean_path.ends_with("/github-links/delete") {
        return Some(
            require_methods(method, &["POST", "DELETE"], clean_path)
                .unwrap_or_else(|| colab_accounts::handle_delete_github_link(req, service)),
        );
    }
    if let Some(resp) = gh_runner_targets::route(req, clean_path, method, service) {
        return Some(resp);
    }
    if clean_path.ends_with("/github-runners/token") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| gh_runners::handle_gh_runner_token(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/list") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| gh_runners::handle_gh_runner_list(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/generate") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| gh_runners::handle_gh_runner_generate(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/launch") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| gh_runners::handle_gh_runner_launch(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/launch-batch") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| gh_runners::handle_gh_runner_launch_batch(req, service)),
        );
    }
    if clean_path.ends_with("/github-runners/launch-multi") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| gh_runners::handle_gh_runner_launch_multi(req, service)),
        );
    }
    None
}

fn handle_pipeline_and_cron_routes(
    req: &Value,
    clean_path: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path.ends_with("/pipelines/upsert") {
        return Some(
            require_methods(method, &["POST", "PUT"], clean_path)
                .unwrap_or_else(|| pipelines::handle_upsert_pipeline(req, service)),
        );
    }
    if clean_path.ends_with("/pipelines/list")
        || (clean_path.ends_with("/pipelines") && method == "GET")
    {
        return Some(pipelines::handle_list_pipelines(service));
    }
    if clean_path.ends_with("/pipelines/delete") {
        return Some(
            require_methods(method, &["POST", "DELETE"], clean_path)
                .unwrap_or_else(|| pipelines::handle_delete_pipeline(req, service)),
        );
    }
    if clean_path.ends_with("/pipelines/trigger") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| pipelines::handle_trigger_pipeline(req, service)),
        );
    }
    if clean_path.ends_with("/cron/upsert") {
        return Some(
            require_methods(method, &["POST", "PUT"], clean_path)
                .unwrap_or_else(|| pipelines::handle_upsert_cron(req, service)),
        );
    }
    if clean_path.ends_with("/cron/list") || (clean_path.ends_with("/cron") && method == "GET") {
        return Some(pipelines::handle_list_cron(service));
    }
    if clean_path.ends_with("/cron/toggle") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| pipelines::handle_toggle_cron(req, service)),
        );
    }
    if clean_path.ends_with("/cron/delete") {
        return Some(
            require_methods(method, &["POST", "DELETE"], clean_path)
                .unwrap_or_else(|| pipelines::handle_delete_cron(req, service)),
        );
    }
    if clean_path.ends_with("/cron/evaluate") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| pipelines::handle_evaluate_cron(req)),
        );
    }
    if clean_path.ends_with("/tick") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| pipelines::handle_tick(service)),
        );
    }
    None
}

fn handle_run_and_secret_routes(
    req: &Value,
    clean_path: &str,
    query_str: &str,
    method: &str,
    service: &ColabCronService,
) -> Option<Value> {
    if clean_path.ends_with("/jobs/poll") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| runs::handle_poll_job(req, service)),
        );
    }
    if clean_path.ends_with("/jobs/log") || clean_path.ends_with("/jobs/logs") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| runs::handle_ingest_logs(req, service)),
        );
    }
    if clean_path.ends_with("/jobs/complete") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| runs::handle_complete_job(req, service)),
        );
    }
    if clean_path.ends_with("/runs/list") || (clean_path.ends_with("/runs") && method == "GET") {
        return Some(runs::handle_list_runs(req, query_str, service));
    }
    if clean_path.ends_with("/runs/get") || clean_path.ends_with("/runs/logs") {
        return Some(runs::handle_get_run(req, query_str, service));
    }
    if clean_path.ends_with("/runs/cancel") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| runs::handle_cancel_run(req, service)),
        );
    }
    if clean_path.ends_with("/artifacts/upload") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| runs::handle_upload_artifact(req, service)),
        );
    }
    if clean_path.ends_with("/secrets/set") {
        return Some(
            require_methods(method, &["POST", "PUT"], clean_path)
                .unwrap_or_else(|| runs::handle_set_secret(req, service)),
        );
    }
    if clean_path.ends_with("/secrets/list") {
        return Some(runs::handle_list_secrets(service));
    }
    if clean_path.ends_with("/secrets/delete") {
        return Some(
            require_methods(method, &["POST", "DELETE"], clean_path)
                .unwrap_or_else(|| runs::handle_delete_secret(req, service)),
        );
    }
    if clean_path.ends_with("/webhooks/github") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| runs::handle_github_webhook(req, query_str, service)),
        );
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
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| workers::handle_register_worker(req, service)),
        );
    }
    if clean_path.ends_with("/workers/list")
        || (clean_path.ends_with("/workers") && method == "GET")
    {
        return Some(workers::handle_list_workers(service));
    }
    if clean_path.ends_with("/workers/remove") {
        return Some(
            require_methods(method, &["POST", "DELETE"], clean_path)
                .unwrap_or_else(|| workers::handle_remove_worker(req, service)),
        );
    }
    if clean_path.ends_with("/workers/heartbeat") {
        return Some(
            require_methods(method, &["POST"], clean_path)
                .unwrap_or_else(|| workers::handle_heartbeat_worker(req, service)),
        );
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
