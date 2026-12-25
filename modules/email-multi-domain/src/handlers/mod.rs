//! Interface Adapters: Primary Request Router & Least-Privilege Auth Dispatcher.

use crate::domain::extract::normalize_since_ms;
use crate::domain::{
    DomainError, DomainName, EmailAddress, MessageId, MAX_DIRECT_WAIT_SECS, MAX_STDIO_WAIT_SECS,
};
use crate::mcp::{get_mcp_tools_list, handle_mcp_jsonrpc_or_tool, handle_mcp_tool_request};
use crate::ports::{DeleteTarget, EmailListFilter, OtpLookupQuery};
use crate::rpc::{
    attach_request_id, domain_error_resp, extract_admin_token, extract_header_value,
    extract_inbound_token, extract_raw_body_bytes, extract_request_json_body, make_empty_resp,
    make_error_resp, make_html_resp, make_json_resp, make_method_not_allowed_resp, make_text_resp,
    parse_query_params, wants_html,
};
use crate::service::{
    extract_domains_from_json_value, parse_domain_tokens, EmailMultiDomainService,
};
use serde_json::{json, Value};

const MOUNT_PREFIX: &str = "/custom/email-multi-domain";
const GATEWAY_MOUNT_PREFIX: &str = "/modules/email-multi-domain";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportOrigin {
    GatewayStdio,
    DirectHttp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteAccess {
    Public,
    InboundWebhook,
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
pub fn handle_request(req: &Value, service: &EmailMultiDomainService) -> Value {
    handle_request_with_origin(req, service, TransportOrigin::GatewayStdio)
}

#[must_use]
pub fn handle_request_with_origin(
    req: &Value,
    service: &EmailMultiDomainService,
    origin: TransportOrigin,
) -> Value {
    let resp = dispatch_inner(req, service, origin);
    attach_request_id(resp, req)
}

fn dispatch_inner(
    req: &Value,
    service: &EmailMultiDomainService,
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
    let trimmed_slashes = stripped.trim_matches('/');
    let normalized_path = if trimmed_slashes.is_empty() {
        String::new()
    } else {
        format!("/{trimmed_slashes}")
    };
    let clean_path = normalized_path.as_str();
    let query = parse_query_params(query_str);

    if let Some(auth_err) = enforce_auth(req, clean_path, &method, &query, origin, service) {
        return auth_err;
    }

    if let Some(resp) = route_mcp(req, clean_path, &method, service) {
        return resp;
    }

    let wait_cap = match origin {
        TransportOrigin::GatewayStdio => MAX_STDIO_WAIT_SECS,
        TransportOrigin::DirectHttp => MAX_DIRECT_WAIT_SECS,
    };

    match clean_path {
        "" => handle_root_route(req, &method, &query, origin, service),
        "/health" => {
            require_methods(&method, &["GET"], clean_path).unwrap_or_else(|| handle_health(service))
        }
        "/ui" | "/settings" => {
            require_methods(&method, &["GET"], clean_path).unwrap_or_else(|| {
                let html = crate::ui::render_dashboard_html(service);
                make_html_resp(200, &html)
            })
        }
        "/new" | "/random" => require_methods(&method, &["GET"], clean_path)
            .unwrap_or_else(|| handle_generate_email(&query, service)),
        "/otp" => require_methods(&method, &["GET"], clean_path)
            .unwrap_or_else(|| handle_otp_lookup(&query, wait_cap, service)),
        "/mail" | "/messages" => match method.as_str() {
            "GET" => handle_list_or_get_mail(&query, wait_cap, service),
            "DELETE" => handle_delete_mail(req, &query, service),
            _ => make_method_not_allowed_resp(clean_path, &method, &["GET", "DELETE"]),
        },
        "/mail/delete" => require_methods(&method, &["POST", "DELETE"], clean_path)
            .unwrap_or_else(|| handle_delete_mail(req, &query, service)),
        "/inbound" | "/webhook/inbound" => require_methods(&method, &["POST"], clean_path)
            .unwrap_or_else(|| handle_inbound_webhook(req, &query, service)),
        "/domains" | "/domains/list" if method == "GET" => handle_list_domains(&query, service),
        "/domains" | "/domains/upsert" | "/domains/bulk" if method == "POST" || method == "PUT" => {
            handle_upsert_domains(req, service)
        }
        "/domains" if method == "DELETE" => handle_remove_domain(req, &query, service),
        "/domains/delete" => require_methods(&method, &["POST", "DELETE"], clean_path)
            .unwrap_or_else(|| handle_remove_domain(req, &query, service)),
        "/domains/test" => require_methods(&method, &["GET", "POST"], clean_path)
            .unwrap_or_else(|| handle_test_domain(req, &query, service)),
        "/domains" => {
            make_method_not_allowed_resp(clean_path, &method, &["GET", "POST", "PUT", "DELETE"])
        }
        "/config" => handle_config_route(req, &method, &query, origin, service),
        _ => make_error_resp(404, &format!("Not Found: {method} {raw_path}")),
    }
}

fn handle_root_route(
    req: &Value,
    method: &str,
    query: &serde_json::Map<String, Value>,
    origin: TransportOrigin,
    service: &EmailMultiDomainService,
) -> Value {
    if method != "GET" {
        return make_method_not_allowed_resp("/", method, &["GET"]);
    }
    if origin == TransportOrigin::GatewayStdio && wants_html(req, query) {
        let html = crate::ui::render_dashboard_html(service);
        make_html_resp(200, &html)
    } else {
        handle_health(service)
    }
}

fn classify_access(req: &Value, clean_path: &str, method: &str) -> RouteAccess {
    if extract_header_value(req, "x-mcp-tool").is_some() {
        return RouteAccess::Admin;
    }
    if clean_path == "/health"
        || (method == "GET" && matches!(clean_path, "" | "/ui" | "/settings"))
    {
        return RouteAccess::Public;
    }
    if matches!(clean_path, "/inbound" | "/webhook/inbound") && method == "POST" {
        return RouteAccess::InboundWebhook;
    }
    RouteAccess::Admin
}

fn enforce_auth(
    req: &Value,
    clean_path: &str,
    method: &str,
    query: &serde_json::Map<String, Value>,
    origin: TransportOrigin,
    service: &EmailMultiDomainService,
) -> Option<Value> {
    match (origin, classify_access(req, clean_path, method)) {
        (_, RouteAccess::Public) | (TransportOrigin::GatewayStdio, RouteAccess::Admin) => None,
        (TransportOrigin::GatewayStdio, RouteAccess::InboundWebhook) => {
            let tok = extract_inbound_token(req, query);
            if tok.is_some() {
                service
                    .authorize_inbound_token(tok.as_deref(), false)
                    .err()
                    .map(|e| domain_error_resp(&e))
            } else {
                None
            }
        }
        (TransportOrigin::DirectHttp, RouteAccess::InboundWebhook) => {
            let tok = extract_inbound_token(req, query);
            service
                .authorize_inbound_token(tok.as_deref(), true)
                .err()
                .map(|e| domain_error_resp(&e))
        }
        (TransportOrigin::DirectHttp, RouteAccess::Admin) => {
            let tok = extract_admin_token(req, query);
            service
                .authorize_admin_token(tok.as_deref())
                .err()
                .map(|e| domain_error_resp(&e))
        }
    }
}

fn require_methods(method: &str, allowed: &[&str], clean_path: &str) -> Option<Value> {
    if allowed.contains(&method) {
        None
    } else {
        Some(make_method_not_allowed_resp(clean_path, method, allowed))
    }
}

fn route_mcp(
    req: &Value,
    clean_path: &str,
    method: &str,
    service: &EmailMultiDomainService,
) -> Option<Value> {
    if let Some(tool_name) = extract_header_value(req, "x-mcp-tool") {
        let body = extract_request_json_body(req).unwrap_or_else(|_| json!({}));
        let args = body.get("arguments").unwrap_or(&body);
        return Some(make_json_resp(
            200,
            &handle_mcp_tool_request(tool_name, args, service),
        ));
    }
    if clean_path == "/tools/list" {
        return Some(make_json_resp(
            200,
            &json!({ "tools": get_mcp_tools_list() }),
        ));
    }
    if clean_path == "/tools/call" {
        if let Some(err) = require_methods(method, &["POST"], clean_path) {
            return Some(err);
        }
        let body = extract_request_json_body(req).unwrap_or_else(|_| json!({}));
        let tool_name = body.get("name").and_then(Value::as_str).unwrap_or("");
        let empty = json!({});
        let args = body.get("arguments").unwrap_or(&empty);
        return Some(make_json_resp(
            200,
            &handle_mcp_tool_request(tool_name, args, service),
        ));
    }
    if matches!(clean_path, "/mcp/sse" | "/sse") {
        if let Some(err) = require_methods(method, &["GET"], clean_path) {
            return Some(err);
        }
        return Some(make_text_resp(
            200,
            "text/event-stream; charset=utf-8",
            "event: endpoint\ndata: /custom/email-multi-domain/mcp\n\n",
        ));
    }
    if matches!(clean_path, "/mcp" | "/v1/mcp" | "/api/v1/mcp") {
        return Some(match method {
            "GET" => make_json_resp(200, &json!({ "tools": get_mcp_tools_list() })),
            "DELETE" => make_empty_resp(204),
            "POST" => match extract_request_json_body(req) {
                Ok(body) => handle_mcp_jsonrpc_or_tool(&body, service),
                Err(e) => make_json_resp(
                    400,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    }),
                ),
            },
            _ => make_method_not_allowed_resp(clean_path, method, &["GET", "POST", "DELETE"]),
        });
    }
    None
}

fn handle_health(service: &EmailMultiDomainService) -> Value {
    match service.status_snapshot() {
        Ok(snap) => make_json_resp(200, &snap),
        Err(e) => domain_error_resp(&e),
    }
}

fn qstr<'a>(q: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    q.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_domain_param(
    req: &Value,
    q: &serde_json::Map<String, Value>,
) -> (Value, Option<String>) {
    let body = extract_request_json_body(req).unwrap_or_else(|_| json!({}));
    let dom = qstr(q, "domain")
        .or_else(|| {
            body.get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string);
    (body, dom)
}

fn handle_generate_email(
    q: &serde_json::Map<String, Value>,
    service: &EmailMultiDomainService,
) -> Value {
    let dom = qstr(q, "domain").or_else(|| qstr(q, "domains"));
    let prefix = qstr(q, "prefix");
    let fmt = qstr(q, "format").unwrap_or("json");
    match service.generate_email(dom, prefix) {
        Ok((addr, chosen)) => {
            if fmt.eq_ignore_ascii_case("text") {
                make_text_resp(200, "text/plain; charset=utf-8", addr.as_str())
            } else {
                make_json_resp(
                    200,
                    &json!({
                        "ok": true,
                        "email": addr.as_str(),
                        "domain": chosen.as_str()
                    }),
                )
            }
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_otp_lookup(
    q: &serde_json::Map<String, Value>,
    wait_cap: u64,
    service: &EmailMultiDomainService,
) -> Value {
    let raw_to = qstr(q, "to").or_else(|| qstr(q, "email"));
    let raw_dom = qstr(q, "domain");
    if raw_to.is_none() && raw_dom.is_none() {
        return make_error_resp(400, "Missing 'to' (or 'domain') parameter");
    }
    let recipient = match raw_to.map(EmailAddress::parse).transpose() {
        Ok(r) => r,
        Err(e) => return domain_error_resp(&e),
    };
    let domain = match raw_dom.map(DomainName::parse).transpose() {
        Ok(d) => d,
        Err(e) => return domain_error_resp(&e),
    };

    let wait_secs = qstr(q, "wait")
        .and_then(|v| v.parse::<f64>().ok())
        .map_or(0_u64, |f| {
            if f <= 0.0 {
                0
            } else {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let secs = f.ceil() as u64;
                secs
            }
        });
    let unread_only = qstr(q, "unread").unwrap_or("1") != "0";
    let consume = qstr(q, "consume").unwrap_or("1") != "0";
    let since_ms = normalize_since_ms(qstr(q, "since"));
    let sender_filter = qstr(q, "sender")
        .or_else(|| qstr(q, "from"))
        .map(str::to_string);
    let fmt = qstr(q, "format").unwrap_or("json").to_ascii_lowercase();

    let lookup = OtpLookupQuery {
        recipient: recipient.clone(),
        domain,
        unread_only,
        consume,
        since_ms,
        sender_filter,
        wait_secs,
    };

    match service.wait_for_otp(&lookup, wait_cap) {
        Ok(Some(found)) => format_found_otp_response(&found, &fmt),
        Ok(None) => format_missing_otp_response(recipient.as_ref(), &fmt),
        Err(e) => domain_error_resp(&e),
    }
}

fn format_found_otp_response(found: &crate::domain::StoredEmail, fmt: &str) -> Value {
    if fmt == "text" {
        let otp = found.otp.as_deref().unwrap_or("");
        let status = if otp.is_empty() { 204 } else { 200 };
        make_text_resp(status, "text/plain; charset=utf-8", otp)
    } else if fmt == "link" {
        let link = found.verify_link.as_deref().unwrap_or("");
        let status = if link.is_empty() { 204 } else { 200 };
        make_text_resp(status, "text/plain; charset=utf-8", link)
    } else {
        make_json_resp(200, &found.to_otp_json())
    }
}

fn format_missing_otp_response(recipient: Option<&EmailAddress>, fmt: &str) -> Value {
    if fmt == "text" || fmt == "link" {
        make_text_resp(204, "text/plain; charset=utf-8", "")
    } else {
        make_json_resp(
            200,
            &json!({
                "ok": true,
                "found": false,
                "to": recipient.map(EmailAddress::as_str),
                "otp": Value::Null,
                "verify_link": Value::Null
            }),
        )
    }
}

fn handle_list_or_get_mail(
    q: &serde_json::Map<String, Value>,
    wait_cap: u64,
    service: &EmailMultiDomainService,
) -> Value {
    if let Some(id) = qstr(q, "id") {
        return match service.get_email(id) {
            Ok(Some(msg)) => make_json_resp(
                200,
                &json!({ "ok": true, "found": true, "message": msg.to_api_json(true) }),
            ),
            Ok(None) => make_json_resp(
                200,
                &json!({ "ok": true, "found": false, "message": Value::Null }),
            ),
            Err(e) => domain_error_resp(&e),
        };
    }

    let raw_to = qstr(q, "to").or_else(|| qstr(q, "email"));
    let raw_dom = qstr(q, "domain");
    let list_all = qstr(q, "all") == Some("1");
    if raw_to.is_none() && raw_dom.is_none() && !list_all {
        return make_error_resp(400, "Provide 'to', 'domain', 'id', or 'all=1'");
    }

    let recipient = match raw_to.map(EmailAddress::parse).transpose() {
        Ok(r) => r,
        Err(e) => return domain_error_resp(&e),
    };
    let domain = match raw_dom.map(DomainName::parse).transpose() {
        Ok(d) => d,
        Err(e) => return domain_error_resp(&e),
    };
    let include_html = qstr(q, "html") == Some("1");
    let unread_only = qstr(q, "unread") == Some("1");
    let since_ms = normalize_since_ms(qstr(q, "since"));
    let limit = qstr(q, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(20)
        .clamp(1, 100);
    let wait_secs = qstr(q, "wait")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let sender_filter = qstr(q, "sender")
        .or_else(|| qstr(q, "from"))
        .map(str::to_string);

    let filter = EmailListFilter {
        recipient,
        domain,
        sender_filter,
        unread_only,
        since_ms,
        limit,
    };

    match service.list_emails_with_wait(&filter, wait_secs, wait_cap) {
        Ok(rows) => {
            let items: Vec<Value> = rows.iter().map(|r| r.to_api_json(include_html)).collect();
            make_json_resp(
                200,
                &json!({ "ok": true, "count": items.len(), "messages": items }),
            )
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_delete_mail(
    req: &Value,
    q: &serde_json::Map<String, Value>,
    service: &EmailMultiDomainService,
) -> Value {
    let body = extract_request_json_body(req).unwrap_or_else(|_| json!({}));
    let id_opt = qstr(q, "id").or_else(|| {
        body.get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    let to_opt = qstr(q, "to").or_else(|| qstr(q, "email")).or_else(|| {
        body.get("to")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    let dom_opt = qstr(q, "domain").or_else(|| {
        body.get("domain")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    let expired_opt = qstr(q, "expired") == Some("1")
        || body.get("expired_only").and_then(Value::as_bool) == Some(true);

    let res = if let Some(raw_id) = id_opt {
        MessageId::parse(raw_id).and_then(|id| service.delete_emails(&DeleteTarget::ById(id)))
    } else if let Some(raw_to) = to_opt {
        EmailAddress::parse(raw_to)
            .and_then(|to| service.delete_emails(&DeleteTarget::ByRecipient(to)))
    } else if let Some(raw_dom) = dom_opt {
        DomainName::parse(raw_dom)
            .and_then(|dom| service.delete_emails(&DeleteTarget::ByDomain(dom)))
    } else if expired_opt {
        service.run_retention_cleanup()
    } else {
        Err(DomainError::Validation(
            "Provide 'id', 'to', 'domain', or 'expired=1' to delete".to_string(),
        ))
    };

    match res {
        Ok(deleted) => make_json_resp(200, &json!({ "ok": true, "deleted": deleted })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_inbound_webhook(
    req: &Value,
    q: &serde_json::Map<String, Value>,
    service: &EmailMultiDomainService,
) -> Value {
    let raw_bytes = extract_raw_body_bytes(req);
    let content_type = extract_header_value(req, "content-type").unwrap_or("application/json");
    let fallback_to = qstr(q, "to")
        .or_else(|| extract_header_value(req, "x-envelope-to"))
        .or_else(|| extract_header_value(req, "x-original-to"));

    match service.ingest_webhook(&raw_bytes, content_type, fallback_to) {
        Ok(stored) => {
            let ids: Vec<&str> = stored.iter().map(|s| s.id.as_str()).collect();
            make_json_resp(
                200,
                &json!({ "ok": true, "inserted": stored.len(), "ids": ids }),
            )
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_list_domains(
    q: &serde_json::Map<String, Value>,
    service: &EmailMultiDomainService,
) -> Value {
    let enabled_only = matches!(qstr(q, "enabled"), Some("1" | "true"))
        || matches!(qstr(q, "enabled_only"), Some("1" | "true"));
    match service.list_domains_with_guides(enabled_only) {
        Ok(pairs) => {
            let items: Vec<Value> = pairs
                .into_iter()
                .map(|(d, guide)| {
                    json!({
                        "domain": d.domain,
                        "enabled": d.enabled,
                        "catch_all": d.catch_all,
                        "note": d.note,
                        "emails_received": d.emails_received,
                        "unread_count": d.unread_count,
                        "last_received_at": d.last_received_at,
                        "created_at": d.created_at,
                        "dns": guide,
                    })
                })
                .collect();
            make_json_resp(
                200,
                &json!({ "ok": true, "count": items.len(), "domains": items }),
            )
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_upsert_domains(req: &Value, service: &EmailMultiDomainService) -> Value {
    let body = match extract_request_json_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let mut domains = Vec::new();
    if let Some(v) = body.get("domains") {
        match extract_domains_from_json_value(v) {
            Ok(list) => domains.extend(list),
            Err(e) => return domain_error_resp(&e),
        }
    }
    if let Some(raw_single) = body.get("domain").and_then(Value::as_str) {
        let parsed = parse_domain_tokens(raw_single);
        if parsed.is_empty() && !raw_single.trim().is_empty() {
            return make_error_resp(400, &format!("invalid domain '{raw_single}'"));
        }
        domains.extend(parsed);
    }
    let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    let note = body.get("note").and_then(Value::as_str).unwrap_or("");

    match service.add_domains(&domains, enabled, note) {
        Ok(pairs) => {
            let items: Vec<Value> = pairs
                .into_iter()
                .map(|(d, dns)| json!({ "domain": d, "dns": dns }))
                .collect();
            make_json_resp(
                200,
                &json!({ "ok": true, "count": items.len(), "domains": items }),
            )
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_remove_domain(
    req: &Value,
    q: &serde_json::Map<String, Value>,
    service: &EmailMultiDomainService,
) -> Value {
    let (body, dom) = extract_domain_param(req, q);
    let Some(raw_dom) = dom else {
        return make_error_resp(400, "Missing 'domain' parameter");
    };
    let purge = qstr(q, "purge_emails") == Some("1")
        || body.get("purge_emails").and_then(Value::as_bool) == Some(true);

    match service.remove_domain(&raw_dom, purge) {
        Ok(removed) => make_json_resp(
            200,
            &json!({ "ok": true, "domain": raw_dom, "removed": removed, "purged_emails": purge }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_test_domain(
    req: &Value,
    q: &serde_json::Map<String, Value>,
    service: &EmailMultiDomainService,
) -> Value {
    let (body, dom) = extract_domain_param(req, q);
    let Some(raw_dom) = dom else {
        return make_error_resp(400, "Missing 'domain' parameter");
    };
    let cleanup = match qstr(q, "cleanup") {
        Some("0" | "false") => false,
        Some(_) => true,
        None => body.get("cleanup").and_then(Value::as_bool).unwrap_or(true),
    };

    match service.test_domain(&raw_dom, cleanup, None) {
        Ok(report) => make_json_resp(200, &report),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_config_route(
    req: &Value,
    method: &str,
    q: &serde_json::Map<String, Value>,
    origin: TransportOrigin,
    service: &EmailMultiDomainService,
) -> Value {
    match method {
        "GET" => {
            if origin == TransportOrigin::GatewayStdio && wants_html(req, q) {
                let html = crate::ui::render_dashboard_html(service);
                return make_html_resp(200, &html);
            }
            match service.get_config() {
                Ok(cfg) => make_json_resp(
                    200,
                    &json!({ "ok": true, "status": "ok", "config": cfg.to_public_view() }),
                ),
                Err(e) => domain_error_resp(&e),
            }
        }
        "POST" | "PUT" => {
            let body = match extract_request_json_body(req) {
                Ok(b) => b,
                Err(e) => return make_error_resp(400, &e),
            };
            match service.update_config(&body) {
                Ok(cfg) => make_json_resp(
                    200,
                    &json!({ "ok": true, "status": "ok", "config": cfg.to_public_view() }),
                ),
                Err(e) => domain_error_resp(&e),
            }
        }
        _ => make_method_not_allowed_resp("/config", method, &["GET", "POST", "PUT"]),
    }
}
