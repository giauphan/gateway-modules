//! Interface Adapters: Google `OAuth2` PKCE Login, Token Refresh, `colab-cli` Import, & Token Export.

use crate::domain::GpuType;
use crate::rpc::{
    domain_error_resp, extract_admin_token, extract_header_value, extract_request_body,
    html_escape, make_error_resp, make_json_resp, make_text_resp, parse_query_params,
};
use crate::service::ColabCronService;
use serde_json::{json, Value};

pub fn handle_oauth_start(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let explicit_id = body
        .get("account_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let auto_derive_id = explicit_id.is_none();
    let account_id = explicit_id.map_or_else(
        || {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            format!("acct-oauth-{ts}")
        },
        str::to_string,
    );
    let preferred_gpu = body
        .get("preferred_gpu")
        .and_then(Value::as_str)
        .map_or(GpuType::T4, GpuType::parse_lossy);
    let force_remote = body.get("flow_mode").and_then(Value::as_str).and_then(|m| {
        match m.trim().to_ascii_lowercase().as_str() {
            "remote" => Some(true),
            "popup" => Some(false),
            _ => None,
        }
    });

    let default_redirect = infer_callback_url(req, service);
    let redirect_uri = body
        .get("redirect_uri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_redirect);

    match service.start_oauth_login_with_options(
        &account_id,
        redirect_uri,
        preferred_gpu,
        auto_derive_id,
        force_remote,
    ) {
        Ok(res) => make_json_resp(200, &json!({ "status": "ok", "oauth": res })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_oauth_callback(query_str: &str, service: &ColabCronService) -> Value {
    let q = parse_query_params(query_str);
    if let Some(err) = q.get("error").and_then(Value::as_str) {
        let safe_err = html_escape(err);
        return make_text_resp(
            400,
            "text/html; charset=utf-8",
            &format!(
                "<!DOCTYPE html><html><body><h3>Google OAuth Error</h3><p>{safe_err}</p></body></html>"
            ),
        );
    }
    let state = q.get("state").and_then(Value::as_str).unwrap_or("");
    let code = q.get("code").and_then(Value::as_str).unwrap_or("");
    if state.is_empty() || code.is_empty() {
        return make_error_resp(400, "missing 'state' or 'code' query parameter");
    }

    match service.complete_oauth_callback(state, code) {
        Ok(acc) => {
            let safe_id = html_escape(acc.id.as_str());
            let safe_label = html_escape(acc.email.as_deref().unwrap_or(&acc.colab_profile));
            let js_account_id =
                serde_json::to_string(acc.id.as_str()).unwrap_or_else(|_| "\"\"".to_string());
            let html = format!(
                r#"<!DOCTYPE html><html><body style="font-family:sans-serif;background:#0b0f17;color:#e6edf7;padding:24px;">
<h2>✅ Google Colab Account Connected</h2>
<p>Account <b>{safe_id}</b> ({safe_label}) saved.</p>
<script>
if (window.opener) {{ window.opener.postMessage({{ type: 'colab_oauth_done', account_id: {js_account_id} }}, window.location.origin); }}
setTimeout(() => window.close(), 1200);
</script>
</body></html>"#
            );
            make_text_resp(200, "text/html; charset=utf-8", &html)
        }
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_oauth_status(query_str: &str, service: &ColabCronService) -> Value {
    let q = parse_query_params(query_str);
    let state = q.get("state").and_then(Value::as_str).map_or("", str::trim);
    if state.is_empty() {
        return make_error_resp(400, "missing 'state' query parameter");
    }
    match service.get_oauth_flow_status(state) {
        Ok(st) => make_json_resp(
            200,
            &json!({ "status": st.status, "account_id": st.account_id, "email": st.email }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_oauth_exchange(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let raw_state = body
        .get("state")
        .and_then(Value::as_str)
        .map_or("", str::trim);
    let raw_code = body
        .get("code")
        .and_then(Value::as_str)
        .map_or("", str::trim);
    let (state, code) = extract_oauth_state_and_code(raw_state, raw_code);
    if state.is_empty() || code.is_empty() {
        return make_error_resp(
            400,
            "missing authorization 'code' or OAuth 'state' — click Get Google Login Link first",
        );
    }
    match service.complete_oauth_callback(&state, &code) {
        Ok(acc) => make_json_resp(200, &json!({ "status": "ok", "account": acc })),
        Err(e) => domain_error_resp(&e),
    }
}

fn extract_oauth_state_and_code(raw_state: &str, raw_code: &str) -> (String, String) {
    let clean_code = raw_code.trim().trim_matches('"').trim_matches('\'').trim();
    if let Some((_, query)) = clean_code.split_once('?') {
        let q = parse_query_params(query);
        let parsed_code = q
            .get("code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| clean_code.to_string(), str::to_string);
        let parsed_state = if raw_state.is_empty() {
            q.get("state")
                .and_then(Value::as_str)
                .map_or("", str::trim)
                .to_string()
        } else {
            raw_state.to_string()
        };
        return (parsed_state, parsed_code);
    }
    (raw_state.to_string(), clean_code.to_string())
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
        Ok(imported) => {
            let hint = if imported.is_empty() {
                Some("No colab-cli profiles found in ~/.config/colab-cli. Use 'Login with Google (Link)' above or authenticate google-colab-cli first.")
            } else {
                None
            };
            make_json_resp(
                200,
                &json!({
                    "status": "ok",
                    "count": imported.len(),
                    "accounts": imported,
                    "hint": hint
                }),
            )
        }
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_export_account_token(req: &Value, service: &ColabCronService) -> Value {
    if let Err(e) = service.authorize_admin_token(extract_admin_token(req), true) {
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
