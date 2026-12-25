//! HTTP / `stdio-stream` request router and OAuth/Account/Drain/Alert/Config handlers.

pub mod routes_storage;

use serde_json::{json, Value};

use crate::domain::{MODULE_ID, MODULE_NAMESPACE};
use crate::rpc::{
    attach_request_id, domain_error_resp, extract_admin_token, extract_header_value,
    extract_json_body, html_escape, make_empty_resp, make_error_resp, make_html_resp,
    make_json_resp, parse_query_params,
};
use crate::service::{CenterDriveService, UpsertAccountInput};

pub fn handle_request(req: &Value, service: &CenterDriveService) -> Value {
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("/health");
    let (path_only, query_str) = match raw_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_path, ""),
    };
    let sub_path = strip_namespace(path_only);

    let resp = dispatch(&method, sub_path, query_str, req, service);
    attach_request_id(resp, req)
}

pub fn strip_namespace(path: &str) -> &str {
    if path == MODULE_NAMESPACE {
        return "/";
    }
    match path.strip_prefix(MODULE_NAMESPACE) {
        Some(rest) if rest.starts_with('/') => rest,
        _ => path,
    }
}

fn dispatch(
    method: &str,
    sub_path: &str,
    query_str: &str,
    req: &Value,
    service: &CenterDriveService,
) -> Value {
    if method == "OPTIONS" {
        return make_empty_resp(204);
    }

    match (method, sub_path) {
        ("GET", "/health") => handle_health(service),
        ("GET", "/" | "/ui") => make_html_resp(200, &crate::ui::render_console_html(service)),
        ("GET", "/docs") => make_html_resp(200, &crate::openapi::render_docs_html()),
        ("GET", "/openapi.json") => make_json_resp(200, &crate::openapi::build_openapi_spec()),
        ("GET", "/oauth/callback") => handle_oauth_callback(query_str, service),
        ("GET", "/oauth/status") => handle_oauth_status(query_str, service),
        _ => dispatch_protected(method, sub_path, query_str, req, service),
    }
}

fn dispatch_protected(
    method: &str,
    sub_path: &str,
    query_str: &str,
    req: &Value,
    service: &CenterDriveService,
) -> Value {
    if let Err(err) = service.check_admin_auth(extract_admin_token(req)) {
        return domain_error_resp(&err);
    }

    match (method, sub_path) {
        ("GET", "/config") => match service.get_public_config() {
            Ok(cfg) => make_json_resp(200, &json!({ "ok": true, "config": cfg })),
            Err(e) => domain_error_resp(&e),
        },
        ("POST", "/config") => match extract_json_body(req) {
            Ok(body) => match service.update_config(&body) {
                Ok(cfg) => make_json_resp(200, &json!({ "ok": true, "config": cfg })),
                Err(e) => domain_error_resp(&e),
            },
            Err(e) => domain_error_resp(&e),
        },
        ("POST", "/oauth/start") => handle_oauth_start(req, service),
        ("POST", "/oauth/exchange") => handle_oauth_exchange(req, service),
        ("GET", "/accounts") => handle_list_accounts(service),
        ("POST", "/accounts") => handle_account_upsert(req, service),
        ("POST", "/accounts/import-profiles") => handle_import_profiles(req, service),
        ("POST", "/accounts/sync") => handle_accounts_sync(req, service),
        ("POST", "/accounts/drain") => handle_account_drain(None, req, service),
        ("GET", "/accounts/alerts") => handle_list_alerts(service),
        ("POST", "/accounts/alerts/clear") => handle_clear_alerts(req, service),
        ("POST", "/accounts/refresh") => handle_account_refresh(req, service),
        ("POST", "/accounts/toggle") => handle_account_toggle(req, service),
        ("POST", "/accounts/delete") => handle_account_delete_body(req, service),
        ("POST", "/mcp") => match extract_json_body(req) {
            Ok(body) => {
                let (st, payload) = crate::mcp::handle_mcp_jsonrpc(&body, service);
                make_json_resp(st, &payload)
            }
            Err(e) => domain_error_resp(&e),
        },
        ("GET", "/tools/list") => make_json_resp(200, &crate::mcp::get_mcp_tools_list()),
        ("POST", "/tools/call") => match extract_json_body(req) {
            Ok(body) => {
                let (st, payload) = crate::mcp::handle_mcp_tool_call(&body, service);
                make_json_resp(st, &payload)
            }
            Err(e) => domain_error_resp(&e),
        },
        _ => dispatch_account_item_or_storage(method, sub_path, query_str, req, service),
    }
}

fn dispatch_account_item_or_storage(
    method: &str,
    sub_path: &str,
    query_str: &str,
    req: &Value,
    service: &CenterDriveService,
) -> Value {
    if let Some(rest) = sub_path.strip_prefix("/accounts/") {
        if method == "POST" {
            if let Some(acc_id) = rest.strip_suffix("/drain") {
                if !acc_id.is_empty() && !acc_id.contains('/') {
                    return handle_account_drain(Some(acc_id), req, service);
                }
            }
        }
        if method == "DELETE" && !rest.contains('/') {
            return match service.remove_account(rest) {
                Ok(removed) => make_json_resp(200, &json!({ "ok": true, "removed": removed })),
                Err(e) => domain_error_resp(&e),
            };
        }
    }
    routes_storage::dispatch_storage_routes(method, sub_path, query_str, req, service)
}

fn handle_health(service: &CenterDriveService) -> Value {
    let (oauth_ready, oauth_source) = service.oauth_readiness();
    let vault_encrypted = service.is_vault_encrypted();
    let alerts_count = service.list_quota_alerts().map_or(0, |a| a.len());
    match service.get_pool_stats() {
        Ok(pool) => make_json_resp(
            200,
            &json!({
                "ok": true,
                "status": "healthy",
                "module": MODULE_ID,
                "version": env!("CARGO_PKG_VERSION"),
                "vault_encrypted": vault_encrypted,
                "oauth_ready": oauth_ready,
                "oauth_source": oauth_source,
                "quota_alerts_count": alerts_count,
                "pool": pool,
            }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_list_accounts(service: &CenterDriveService) -> Value {
    let alerts = service.list_quota_alerts().unwrap_or_default();
    match service.list_accounts() {
        Ok(accounts) => make_json_resp(
            200,
            &json!({
                "ok": true,
                "count": accounts.len(),
                "accounts": accounts,
                "quota_alerts": alerts,
            }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_list_alerts(service: &CenterDriveService) -> Value {
    match service.list_quota_alerts() {
        Ok(alerts) => make_json_resp(
            200,
            &json!({ "ok": true, "count": alerts.len(), "alerts": alerts }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_clear_alerts(req: &Value, service: &CenterDriveService) -> Value {
    let body = extract_json_body(req).unwrap_or(Value::Null);
    let acc_id = body.get("account_id").and_then(Value::as_str);
    match service.clear_quota_alerts(acc_id) {
        Ok(cleared) => make_json_resp(200, &json!({ "ok": true, "cleared": cleared })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_account_drain(
    path_account_id: Option<&str>,
    req: &Value,
    service: &CenterDriveService,
) -> Value {
    let body = extract_json_body(req).unwrap_or(Value::Null);
    let acc_id = path_account_id
        .or_else(|| body.get("account_id").and_then(Value::as_str))
        .unwrap_or("");
    let max_moves = body
        .get("max_moves")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let dry_run = body
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let disable_source = body
        .get("disable_source")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let force_unpin = body
        .get("force_unpin")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    match service.drain_account(acc_id, max_moves, dry_run, disable_source, force_unpin) {
        Ok(report) => make_json_resp(200, &json!({ "ok": true, "report": report })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_oauth_start(req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let account_id = body.get("account_id").and_then(Value::as_str);
    let force_remote = body.get("flow_mode").and_then(Value::as_str).and_then(|m| {
        match m.trim().to_ascii_lowercase().as_str() {
            "remote" => Some(true),
            "popup" => Some(false),
            _ => None,
        }
    });
    let inferred = infer_callback_url(req, service);
    let redirect = body
        .get("redirect_uri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&inferred);

    match service.start_oauth_login(account_id, redirect, force_remote) {
        Ok(oauth) => make_json_resp(200, &json!({ "ok": true, "oauth": oauth })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_oauth_callback(query_str: &str, service: &CenterDriveService) -> Value {
    let params = parse_query_params(query_str);
    if let Some(err) = params.get("error") {
        let safe = html_escape(err);
        return make_html_resp(
            400,
            &format!("<!DOCTYPE html><html><body><h3>Google Drive OAuth Error</h3><p>{safe}</p></body></html>"),
        );
    }
    let state = params.get("state").map_or("", String::as_str);
    let code = params.get("code").map_or("", String::as_str);
    match service.complete_oauth_login(state, code) {
        Ok(acc) => {
            let safe_id = html_escape(acc.id.as_str());
            let safe_email = html_escape(&acc.email);
            let js_id = serde_json::to_string(acc.id.as_str()).unwrap_or_else(|_| "\"\"".into());
            let html = format!(
                "<!DOCTYPE html><html><body style=\"font-family:system-ui,sans-serif;background:#09090B;color:#F4F4F6;padding:28px;\">\
                <h2>Google Drive Account Connected</h2><p><b>{safe_email}</b> (<code>{safe_id}</code>) added to Center Drive Storage pool.</p>\
                <script>if(window.opener){{window.opener.postMessage({{type:'center_drive_oauth_done',account_id:{js_id}}},window.location.origin);}}setTimeout(()=>window.close(),1100);</script>\
                </body></html>"
            );
            make_html_resp(200, &html)
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_oauth_status(query_str: &str, service: &CenterDriveService) -> Value {
    let params = parse_query_params(query_str);
    let state = params.get("state").map_or("", String::as_str);
    match service.get_oauth_status(state) {
        Ok(val) => make_json_resp(200, &val),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_oauth_exchange(req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let state = body.get("state").and_then(Value::as_str).unwrap_or("");
    let code = body.get("code").and_then(Value::as_str).unwrap_or("");
    match service.complete_oauth_login(state, code) {
        Ok(acc) => make_json_resp(200, &json!({ "ok": true, "account": acc })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_account_upsert(req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let verify_default = body
        .get("verify_quota")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut input: UpsertAccountInput = match serde_json::from_value(body) {
        Ok(v) => v,
        Err(e) => {
            return make_error_resp(
                400,
                "invalid_request",
                &format!("invalid account body: {e}"),
            )
        }
    };
    input.verify_quota = verify_default;
    match service.upsert_account(input) {
        Ok(acc) => make_json_resp(200, &json!({ "ok": true, "account": acc })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_import_profiles(req: &Value, service: &CenterDriveService) -> Value {
    let verify = extract_json_body(req)
        .ok()
        .and_then(|b| b.get("verify_quota").and_then(Value::as_bool))
        .unwrap_or(true);
    match service.import_local_profiles_detailed(verify) {
        Ok((accounts, skipped)) => make_json_resp(
            200,
            &json!({
                "ok": true,
                "count": accounts.len(),
                "skipped_count": skipped.len(),
                "accounts": accounts,
                "skipped": skipped,
            }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_accounts_sync(req: &Value, service: &CenterDriveService) -> Value {
    let body = extract_json_body(req).unwrap_or(Value::Null);
    let target = body.get("account_id").and_then(Value::as_str);
    match service.sync_account_quotas(target) {
        Ok(accounts) => {
            let alerts = service.list_quota_alerts().unwrap_or_default();
            make_json_resp(
                200,
                &json!({
                    "ok": true,
                    "count": accounts.len(),
                    "accounts": accounts,
                    "quota_alerts": alerts,
                }),
            )
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_account_refresh(req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let id = body.get("account_id").and_then(Value::as_str).unwrap_or("");
    match service.refresh_account_token(id) {
        Ok(acc) => make_json_resp(200, &json!({ "ok": true, "account": acc })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_account_toggle(req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let id = body.get("account_id").and_then(Value::as_str).unwrap_or("");
    let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    match service.set_account_enabled(id, enabled) {
        Ok(acc) => make_json_resp(200, &json!({ "ok": true, "account": acc })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_account_delete_body(req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let id = body.get("account_id").and_then(Value::as_str).unwrap_or("");
    match service.remove_account(id) {
        Ok(removed) => make_json_resp(200, &json!({ "ok": true, "removed": removed })),
        Err(e) => domain_error_resp(&e),
    }
}

fn infer_callback_url(req: &Value, service: &CenterDriveService) -> String {
    if let Ok(cfg) = service.get_config() {
        let base = cfg.public_base_url.trim().trim_end_matches('/');
        if !base.is_empty() {
            return format!("{base}/oauth/callback");
        }
    }
    if let Some(host) = extract_header_value(req, "host") {
        let scheme = extract_header_value(req, "x-forwarded-proto").unwrap_or("http");
        return format!("{scheme}://{host}{MODULE_NAMESPACE}/oauth/callback");
    }
    format!("http://127.0.0.1:20129{MODULE_NAMESPACE}/oauth/callback")
}
