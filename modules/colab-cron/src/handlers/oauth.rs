//! Interface Adapters: Google `OAuth2` PKCE Login, Token Refresh, `colab-cli` Import, & Token Export.

use crate::domain::GpuType;
use crate::rpc::{
    domain_error_resp, extract_bearer_token, extract_header_value, extract_request_body,
    make_error_resp, make_json_resp, make_text_resp, parse_query_params,
};
use crate::service::ColabCronService;
use serde_json::{json, Value};

pub fn handle_oauth_start(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let account_id = body
        .get("account_id")
        .and_then(Value::as_str)
        .unwrap_or("acct-oauth-1");
    let preferred_gpu = body
        .get("preferred_gpu")
        .and_then(Value::as_str)
        .map_or(GpuType::T4, GpuType::parse_lossy);

    let default_redirect = infer_callback_url(req, service);
    let redirect_uri = body
        .get("redirect_uri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_redirect);

    match service.start_oauth_login(account_id, redirect_uri, preferred_gpu) {
        Ok(res) => make_json_resp(200, &json!({ "status": "ok", "oauth": res })),
        Err(e) => domain_error_resp(&e),
    }
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn handle_oauth_callback(query_str: &str, service: &ColabCronService) -> Value {
    let q = parse_query_params(query_str);
    if let Some(err) = q.get("error").and_then(Value::as_str) {
        let safe_err = escape_html(err);
        return make_text_resp(
            400,
            "text/html; charset=utf-8",
            &format!("<html><body><h3>Google OAuth Error</h3><p>{safe_err}</p></body></html>"),
        );
    }
    let state = q.get("state").and_then(Value::as_str).unwrap_or("");
    let code = q.get("code").and_then(Value::as_str).unwrap_or("");
    if state.is_empty() || code.is_empty() {
        return make_error_resp(400, "missing 'state' or 'code' query parameter");
    }

    match service.complete_oauth_callback(state, code) {
        Ok(acc) => {
            let safe_id = escape_html(acc.id.as_str());
            let safe_label = escape_html(acc.email.as_deref().unwrap_or(&acc.colab_profile));
            let html = format!(
                r#"<!DOCTYPE html><html><body style="font-family:sans-serif;background:#0b0f17;color:#e6edf7;padding:24px;">
<h2>✅ Google Colab Account Connected</h2>
<p>Account <b>{safe_id}</b> ({safe_label}) saved.</p>
<script>
if (window.opener) {{ window.opener.postMessage({{ type: 'colab_oauth_done', account_id: '{safe_id}' }}, '*'); }}
setTimeout(() => window.close(), 1200);
</script>
</body></html>"#,
            );
            make_text_resp(200, "text/html; charset=utf-8", &html)
        }
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_refresh_account(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let account_id = body.get("account_id").and_then(Value::as_str).unwrap_or("");
    match service.refresh_account_token(account_id) {
        Ok(acc) => make_json_resp(200, &json!({ "status": "refreshed", "account": acc })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_import_cli_profiles(service: &ColabCronService) -> Value {
    match service.import_colab_cli_profiles() {
        Ok(imported) => make_json_resp(
            200,
            &json!({ "status": "ok", "count": imported.len(), "accounts": imported }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_export_account_token(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_worker_token(extract_bearer_token(req)) {
        return domain_error_resp(&e);
    }
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let account_id = body.get("account_id").and_then(Value::as_str).unwrap_or("");
    match service.export_account_token_bundle(account_id) {
        Ok(bundle) => make_json_resp(200, &json!({ "status": "ok", "bundle": bundle })),
        Err(e) => domain_error_resp(&e),
    }
}

fn infer_callback_url(req: &Value, service: &ColabCronService) -> String {
    if let Ok(cfg) = service.get_config() {
        let pub_url = cfg.public_orchestrator_url.trim().trim_end_matches('/');
        if !pub_url.is_empty() {
            return format!("{pub_url}/oauth/callback");
        }
    }
    if let Some(host) = extract_header_value(req, "host") {
        let scheme = extract_header_value(req, "x-forwarded-proto").unwrap_or("http");
        return format!("{scheme}://{host}/oauth/callback");
    }
    "http://127.0.0.1:3190/oauth/callback".to_string()
}
