//! Interface Adapter: Toolcase Gateway `stdio-stream` HTTP/JSON-RPC route dispatcher.

use crate::domain::{DomainError, GATEWAY_MOUNT_PREFIX, MODULE_ID, MOUNT_PREFIX, SERVICE_NAME};
use crate::http_server::{ensure_background_http_server, evaluate_mcp_http_request};
use crate::ports::CommandRunner;
use crate::secret::save_config_file;
use crate::service::BridgeService;
use crate::ui::render_dashboard_html;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const BUNDLED_SETTINGS_JSON: &str = include_str!("../settings.json");

#[must_use]
pub fn make_json_resp(status: u16, data: &Value) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": serde_json::to_string(data).unwrap_or_default()
    })
}

#[must_use]
pub fn make_json_resp_with_headers(
    status: u16,
    data: Option<Value>,
    extra_headers: &[(&str, &str)],
) -> Value {
    let mut headers = Map::with_capacity(6 + extra_headers.len());
    headers.insert("cache-control".to_string(), json!("no-store"));
    headers.insert("x-content-type-options".to_string(), json!("nosniff"));
    headers.insert("x-module-engine".to_string(), json!("rust-native"));
    headers.insert("x-module-id".to_string(), json!(MODULE_ID));
    if data.is_some() {
        headers.insert(
            "content-type".to_string(),
            json!("application/json; charset=utf-8"),
        );
    }
    for (k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), json!(*v));
    }

    let body = match data {
        Some(v) => serde_json::to_string(&v).unwrap_or_default(),
        None => String::new(),
    };

    json!({
        "status": status,
        "headers": headers,
        "body": body
    })
}

#[must_use]
pub fn make_html_resp(status: u16, html: &str) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "text/html; charset=utf-8",
            "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'",
            "x-frame-options": "SAMEORIGIN",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": html
    })
}

#[must_use]
pub fn make_method_not_allowed_resp(allowed: &str) -> Value {
    make_json_resp_with_headers(
        405,
        Some(json!({ "error": format!("Method not allowed. Allowed: {allowed}") })),
        &[("allow", allowed)],
    )
}

/// Dispatches a single Toolcase Gateway `stdio-stream` JSON-RPC frame.
#[must_use]
pub fn handle_request<R: CommandRunner + 'static>(
    req: &Value,
    service: &Arc<BridgeService<R>>,
    base_dir: &Path,
) -> Value {
    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("/");
    let (path_only, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    let mount = extract_mount_prefix(path_only);
    let stripped = strip_mount_prefix(path_only);
    let route = normalize_route(stripped);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("GET");

    if route == "/mcp" || route.starts_with("/mcp/") {
        let auth = extract_header(req, "authorization");
        let raw_body = extract_raw_body_bytes(req);
        let (status, payload, extra) =
            evaluate_mcp_http_request(method, route, auth.as_deref(), &raw_body, service);
        return make_json_resp_with_headers(status, payload, &extra);
    }

    if let Some(tool_name) = extract_header(req, "x-mcp-tool").filter(|s| !s.trim().is_empty()) {
        if !method.eq_ignore_ascii_case("POST") {
            return make_method_not_allowed_resp("POST");
        }
        let body = match parse_json_body(req) {
            Ok(v) => v,
            Err(e) => return make_json_resp(400, &json!({ "error": e })),
        };
        return handle_gateway_tool_call(service, &body, Some(&tool_name));
    }

    let is_get = method.eq_ignore_ascii_case("GET");
    let is_post = method.eq_ignore_ascii_case("POST");

    match route {
        "/" => {
            if is_get && wants_html(req, query) {
                let cfg = service.config_snapshot();
                let sec = service.secret_snapshot();
                make_html_resp(200, &render_dashboard_html(&mount, &cfg, &sec))
            } else {
                handle_health(service)
            }
        }
        "/ui" => {
            if !is_get {
                return make_method_not_allowed_resp("GET");
            }
            let cfg = service.config_snapshot();
            let sec = service.secret_snapshot();
            make_html_resp(200, &render_dashboard_html(&mount, &cfg, &sec))
        }
        "/health" | "/healthz" | "/status" | "/v1/health" | "/v1/status" => handle_health(service),
        "/config" => {
            if is_get {
                make_json_resp(200, &service.redacted_config_json())
            } else if is_post {
                handle_update_config(req, service, base_dir)
            } else {
                make_method_not_allowed_resp("GET, POST")
            }
        }
        "/settings" => {
            if !is_get {
                return make_method_not_allowed_resp("GET");
            }
            let parsed: Value = serde_json::from_str(BUNDLED_SETTINGS_JSON)
                .unwrap_or_else(|_| json!({ "raw": BUNDLED_SETTINGS_JSON }));
            make_json_resp(200, &parsed)
        }
        "/cloudflare/status" | "/cloudflare/start" | "/cloudflare/stop" => {
            handle_cloudflare_route(route, method, query, req, service)
        }
        "/tools/list" => {
            if !is_get && !is_post {
                return make_method_not_allowed_resp("GET, POST");
            }
            make_json_resp(200, &json!({ "tools": service.tools_list_value() }))
        }
        "/tools/call" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            let body = match parse_json_body(req) {
                Ok(v) => v,
                Err(e) => return make_json_resp(400, &json!({ "error": e })),
            };
            handle_gateway_tool_call(service, &body, None)
        }
        _ => make_json_resp(
            404,
            &json!({ "error": format!("Route not found: {route}") }),
        ),
    }
}

fn handle_cloudflare_route<R: CommandRunner + 'static>(
    route: &str,
    method: &str,
    query: &str,
    req: &Value,
    service: &Arc<BridgeService<R>>,
) -> Value {
    match route {
        "/cloudflare/status" => {
            if !method.eq_ignore_ascii_case("GET") {
                return make_method_not_allowed_resp("GET");
            }
            let reveal = query
                .split('&')
                .any(|p| p == "reveal=1" || p == "reveal=true");
            let status = service.cloudflare_status(reveal);
            make_json_resp(200, &serde_json::to_value(status).unwrap_or_default())
        }
        "/cloudflare/start" => {
            if !method.eq_ignore_ascii_case("POST") {
                return make_method_not_allowed_resp("POST");
            }
            handle_cloudflare_start(req, service)
        }
        "/cloudflare/stop" => {
            if !method.eq_ignore_ascii_case("POST") {
                return make_method_not_allowed_resp("POST");
            }
            let status = service.stop_cloudflare_tunnel();
            make_json_resp(200, &serde_json::to_value(status).unwrap_or_default())
        }
        _ => make_json_resp(
            404,
            &json!({ "error": format!("Route not found: {route}") }),
        ),
    }
}

fn handle_cloudflare_start<R: CommandRunner + 'static>(
    req: &Value,
    service: &Arc<BridgeService<R>>,
) -> Value {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(e) => return make_json_resp(400, &json!({ "error": e })),
    };
    if let Err(e) = ensure_background_http_server(service) {
        return make_json_resp(500, &json!({ "error": e }));
    }
    let token = body.get("tunnel_token").and_then(Value::as_str);
    let hostname = body.get("public_hostname").and_then(Value::as_str);
    match service.start_cloudflare_tunnel(token, hostname) {
        Ok(status) => make_json_resp(200, &serde_json::to_value(status).unwrap_or_default()),
        Err(e) => make_json_resp(500, &json!({ "error": e })),
    }
}

fn handle_health<R: CommandRunner>(service: &BridgeService<R>) -> Value {
    let cf = service.cloudflare_status(false);
    make_json_resp(
        200,
        &json!({
            "ok": true,
            "status": "healthy",
            "module_id": MODULE_ID,
            "service": SERVICE_NAME,
            "version": env!("CARGO_PKG_VERSION"),
            "config": service.redacted_config_json(),
            "cloudflare": cf
        }),
    )
}

fn handle_update_config<R: CommandRunner>(
    req: &Value,
    service: &BridgeService<R>,
    base_dir: &Path,
) -> Value {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(e) => return make_json_resp(400, &json!({ "error": e })),
    };
    let Some(obj) = body.as_object() else {
        return make_json_resp(
            400,
            &json!({ "error": "Config payload must be a JSON object" }),
        );
    };

    let mut cfg = service.config_snapshot();
    if let Some(host) = obj.get("host").and_then(Value::as_str).map(str::trim) {
        if !host.is_empty() {
            cfg.host = host.to_string();
        }
    }
    if let Some(port) = obj.get("port").and_then(Value::as_u64) {
        if let Ok(p) = u16::try_from(port) {
            if p > 0 {
                cfg.port = p;
            }
        }
    }
    if let Some(bin) = obj.get("agy_bin").and_then(Value::as_str).map(str::trim) {
        if !bin.is_empty() {
            cfg.agy_bin = bin.to_string();
        }
    }
    if let Some(root) = obj
        .get("allowed_root")
        .and_then(Value::as_str)
        .map(str::trim)
    {
        if !root.is_empty() {
            let p = PathBuf::from(root);
            cfg.allowed_root = std::fs::canonicalize(&p).unwrap_or(p);
        }
    }
    if let Some(wd) = obj
        .get("default_workdir")
        .and_then(Value::as_str)
        .map(str::trim)
    {
        if !wd.is_empty() {
            let p = PathBuf::from(wd);
            cfg.default_workdir = std::fs::canonicalize(&p).unwrap_or(p);
        }
    }
    if let Some(max_chars) = obj.get("max_output_chars").and_then(Value::as_u64) {
        if let Ok(n) = usize::try_from(max_chars) {
            if n >= 500 {
                cfg.max_output_chars = n;
            }
        }
    }
    if let Some(def_t) = obj.get("default_timeout_sec").and_then(Value::as_u64) {
        if def_t >= 15 {
            cfg.default_timeout_sec = def_t;
        }
    }
    if let Some(max_t) = obj.get("max_timeout_sec").and_then(Value::as_u64) {
        if max_t >= 15 {
            cfg.max_timeout_sec = max_t;
        }
    }
    if let Some(allow_skip) = obj.get("allow_skip_permissions").and_then(Value::as_bool) {
        cfg.allow_skip_permissions = allow_skip;
    }
    apply_cloudflare_config_fields(obj, &mut cfg);

    let new_secret = obj
        .get("mcp_secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref sec) = new_secret {
        cfg.mcp_secret = Some(sec.clone());
    }

    if let Err(e) = save_config_file(base_dir, &cfg) {
        return make_json_resp(500, &json!({ "error": e }));
    }
    service.update_runtime_config(cfg, new_secret);
    make_json_resp(
        200,
        &json!({ "ok": true, "config": service.redacted_config_json() }),
    )
}

fn apply_cloudflare_config_fields(obj: &Map<String, Value>, cfg: &mut crate::domain::BridgeConfig) {
    if let Some(cf_bin) = obj
        .get("cloudflared_bin")
        .and_then(Value::as_str)
        .map(str::trim)
    {
        if !cf_bin.is_empty() {
            cfg.cloudflared_bin = cf_bin.to_string();
        }
    }
    if let Some(cf_token) = obj.get("cloudflare_tunnel_token").and_then(Value::as_str) {
        let trimmed = cf_token.trim();
        cfg.cloudflare_tunnel_token = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(cf_host) = obj
        .get("cloudflare_public_hostname")
        .and_then(Value::as_str)
    {
        let trimmed = cf_host.trim();
        cfg.cloudflare_public_hostname = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(cf_auto) = obj.get("cloudflare_auto_start").and_then(Value::as_bool) {
        cfg.cloudflare_auto_start = cf_auto;
    }
    if let Some(hosts_arr) = obj.get("ssh_allowed_hosts").and_then(Value::as_array) {
        cfg.ssh_allowed_hosts = hosts_arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    } else if let Some(hosts_str) = obj.get("ssh_allowed_hosts").and_then(Value::as_str) {
        cfg.ssh_allowed_hosts = hosts_str
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
}

fn handle_gateway_tool_call<R: CommandRunner>(
    service: &BridgeService<R>,
    body: &Value,
    header_tool: Option<&str>,
) -> Value {
    let raw_name = header_tool
        .or_else(|| body.get("name").and_then(Value::as_str))
        .unwrap_or("");
    let tool_name = raw_name
        .strip_prefix(&format!("{MODULE_ID}__"))
        .unwrap_or(raw_name);

    let arguments = if let Some(obj) = body.get("arguments").and_then(Value::as_object) {
        obj.clone()
    } else if header_tool.is_some() {
        body.as_object().cloned().unwrap_or_default()
    } else {
        Map::new()
    };

    match service.handle_tool_call(tool_name, &arguments) {
        Ok(result) => make_json_resp(200, &result),
        Err(DomainError::UnknownTool(msg)) => make_json_resp(404, &json!({ "error": msg })),
        Err(DomainError::InvalidParam(msg)) => make_json_resp(400, &json!({ "error": msg })),
        Err(DomainError::Execution(msg)) => make_json_resp(
            200,
            &json!({
                "isError": true,
                "content": [{ "type": "text", "text": format!("Execution error: {msg}") }]
            }),
        ),
    }
}

fn extract_raw_body_bytes(req: &Value) -> Vec<u8> {
    if let Some(s) = req.get("body").and_then(Value::as_str) {
        return s.as_bytes().to_vec();
    }
    if let Some(v) = req.get("body").filter(|v| !v.is_null()) {
        return serde_json::to_vec(v).unwrap_or_default();
    }
    Vec::new()
}

fn parse_json_body(req: &Value) -> Result<Value, String> {
    if let Some(s) = req.get("body").and_then(Value::as_str) {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(json!({}));
        }
        return serde_json::from_str(trimmed)
            .map_err(|e| format!("Invalid JSON request body: {e}"));
    }
    if let Some(obj) = req.get("body").filter(|v| v.is_object()) {
        return Ok(obj.clone());
    }
    Ok(json!({}))
}

fn extract_header(req: &Value, header_name: &str) -> Option<String> {
    let h = req.get("headers")?;
    if let Some(obj) = h.as_object() {
        for (k, v) in obj {
            if k.eq_ignore_ascii_case(header_name) {
                return v.as_str().map(str::to_string);
            }
        }
    } else if let Some(arr) = h.as_array() {
        for entry in arr {
            if let Some(pair) = entry.as_array() {
                if pair.len() == 2
                    && pair[0]
                        .as_str()
                        .is_some_and(|k| k.eq_ignore_ascii_case(header_name))
                {
                    return pair[1].as_str().map(str::to_string);
                }
            }
        }
    }
    None
}

fn wants_html(req: &Value, query: &str) -> bool {
    if query.split('&').any(|p| p == "format=json") {
        return false;
    }
    extract_header(req, "accept").is_some_and(|a| a.contains("text/html"))
}

fn strip_mount_prefix(path: &str) -> &str {
    for prefix in [MOUNT_PREFIX, GATEWAY_MOUNT_PREFIX] {
        if let Some(rest) = path.strip_prefix(prefix) {
            return if rest.is_empty() { "/" } else { rest };
        }
    }
    path
}

fn extract_mount_prefix(path: &str) -> String {
    for prefix in [MOUNT_PREFIX, GATEWAY_MOUNT_PREFIX] {
        if path.starts_with(prefix) {
            return prefix.to_string();
        }
    }
    MOUNT_PREFIX.to_string()
}

fn normalize_route(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/"
    } else {
        trimmed
    }
}
