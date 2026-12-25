//! Model Context Protocol (MCP) Typed JSON-RPC 2.0 & Tool Execution Adapter.

use crate::domain::extract::normalize_since_ms;
use crate::domain::{
    DomainName, EmailAddress, MessageId, StoredEmail, MAX_STDIO_WAIT_SECS, MODULE_ID,
};
use crate::ports::{DeleteTarget, EmailListFilter, OtpLookupQuery};
use crate::rpc::{make_empty_resp, make_json_resp};
use crate::service::{
    extract_domains_from_json_value, parse_domain_tokens, EmailMultiDomainService,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::OnceLock;

const NEGOTIABLE_PROTOCOLS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

static CACHED_TOOL_SCHEMAS: OnceLock<Value> = OnceLock::new();

#[must_use]
pub fn get_mcp_tools_list() -> Value {
    CACHED_TOOL_SCHEMAS
        .get_or_init(|| {
            serde_json::from_str::<Value>(include_str!("../../module.json"))
                .ok()
                .and_then(|manifest| manifest.get("tools").cloned())
                .filter(Value::is_array)
                .unwrap_or_else(|| Value::Array(Vec::new()))
        })
        .clone()
}

#[derive(Deserialize)]
struct RpcCallFrame {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: Option<String>,
    params: Option<Value>,
}

fn has_embedded_nul(node: &Value) -> bool {
    match node {
        Value::String(text) => text.contains('\0'),
        Value::Array(items) => items.iter().any(has_embedded_nul),
        Value::Object(entries) => entries
            .iter()
            .any(|(k, v)| k.contains('\0') || has_embedded_nul(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn rpc_error_reply(id: &Value, code: i32, msg: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": msg }
    })
}

fn rpc_ok_reply(id: &Value, result: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

#[must_use]
pub fn handle_mcp_jsonrpc_or_tool(body: &Value, service: &EmailMultiDomainService) -> Value {
    if let Some(items) = body.as_array() {
        return evaluate_rpc_batch(items, service);
    }
    if body.get("jsonrpc").is_some() || body.get("method").is_some() {
        return match evaluate_rpc_frame(body, service) {
            Some((http_code, payload)) => make_json_resp(http_code, &payload),
            None => make_empty_resp(202),
        };
    }

    let name = body.get("name").and_then(Value::as_str).unwrap_or("");
    let fallback = json!({});
    let arguments = body.get("arguments").unwrap_or(&fallback);
    if name.contains('\0') || has_embedded_nul(arguments) {
        return make_json_resp(
            400,
            &mcp_failure("NUL bytes are prohibited in MCP tool arguments"),
        );
    }
    make_json_resp(200, &handle_mcp_tool_request(name, arguments, service))
}

fn evaluate_rpc_batch(items: &[Value], service: &EmailMultiDomainService) -> Value {
    if items.is_empty() {
        return make_json_resp(
            400,
            &rpc_error_reply(&Value::Null, -32600, "Invalid Request: empty batch"),
        );
    }
    let replies: Vec<Value> = items
        .iter()
        .filter_map(|entry| evaluate_rpc_frame(entry, service).map(|(_, val)| val))
        .collect();
    if replies.is_empty() {
        make_empty_resp(202)
    } else {
        make_json_resp(200, &Value::Array(replies))
    }
}

fn evaluate_rpc_frame(raw: &Value, service: &EmailMultiDomainService) -> Option<(u16, Value)> {
    if !raw.is_object() {
        return Some((
            400,
            rpc_error_reply(
                &Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ),
        ));
    }
    let has_id_key = raw.get("id").is_some();
    let frame: RpcCallFrame = match serde_json::from_value(raw.clone()) {
        Ok(f) => f,
        Err(_) => {
            return Some((
                400,
                rpc_error_reply(&Value::Null, -32600, "Invalid Request envelope"),
            ));
        }
    };
    if let Some(ref id_v) = frame.id {
        if !id_v.is_string() && !id_v.is_number() && !id_v.is_null() {
            return Some((
                400,
                rpc_error_reply(&Value::Null, -32600, "Invalid Request: illegal 'id' type"),
            ));
        }
    }
    let reply_id = if has_id_key {
        frame.id.unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    if frame.jsonrpc.as_deref() != Some("2.0") {
        return Some((
            400,
            rpc_error_reply(
                &reply_id,
                -32600,
                "Invalid Request: jsonrpc must equal '2.0'",
            ),
        ));
    }
    let method = frame
        .method
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty());
    let Some(method_name) = method else {
        return Some((
            400,
            rpc_error_reply(&reply_id, -32600, "Invalid Request: missing method"),
        ));
    };
    if let Some(ref p) = frame.params {
        if !p.is_object() && !p.is_array() && !p.is_null() {
            return Some((
                400,
                rpc_error_reply(&reply_id, -32600, "Invalid Request: invalid params"),
            ));
        }
    }
    if !has_id_key {
        return None;
    }
    Some(route_rpc_method(
        method_name,
        &reply_id,
        frame.params.as_ref(),
        service,
    ))
}

fn route_rpc_method(
    method: &str,
    id: &Value,
    params: Option<&Value>,
    service: &EmailMultiDomainService,
) -> (u16, Value) {
    match method {
        "initialize" => {
            let client_ver = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05");
            let active_ver = if NEGOTIABLE_PROTOCOLS.contains(&client_ver) {
                client_ver
            } else {
                "2024-11-05"
            };
            (
                200,
                rpc_ok_reply(
                    id,
                    &json!({
                        "protocolVersion": active_ver,
                        "serverInfo": { "name": MODULE_ID, "version": env!("CARGO_PKG_VERSION") },
                        "capabilities": {
                            "tools": { "listChanged": false },
                            "resources": { "subscribe": false, "listChanged": false },
                            "prompts": { "listChanged": false }
                        }
                    }),
                ),
            )
        }
        "ping" | "initialized" => (200, rpc_ok_reply(id, &json!({}))),
        m if m.starts_with("notifications/") => (200, rpc_ok_reply(id, &json!({}))),
        "resources/list" => (200, rpc_ok_reply(id, &json!({ "resources": [] }))),
        "resources/templates/list" => (200, rpc_ok_reply(id, &json!({ "resourceTemplates": [] }))),
        "prompts/list" => (200, rpc_ok_reply(id, &json!({ "prompts": [] }))),
        "tools/list" => (
            200,
            rpc_ok_reply(id, &json!({ "tools": get_mcp_tools_list() })),
        ),
        "tools/call" => execute_rpc_tool_call(id, params, service),
        _ => (
            400,
            rpc_error_reply(id, -32601, &format!("Method not found: {method}")),
        ),
    }
}

fn execute_rpc_tool_call(
    id: &Value,
    params: Option<&Value>,
    service: &EmailMultiDomainService,
) -> (u16, Value) {
    let Some(map) = params.and_then(Value::as_object) else {
        return (
            400,
            rpc_error_reply(id, -32602, "Invalid params: object expected"),
        );
    };
    let Some(tool_name) = map
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
    else {
        return (
            400,
            rpc_error_reply(id, -32602, "Invalid params: missing or invalid tool name"),
        );
    };
    let default_obj = json!({});
    let args = match map.get("arguments") {
        None | Some(Value::Null) => &default_obj,
        Some(v) if v.is_object() => v,
        Some(_) => {
            return (
                400,
                rpc_error_reply(id, -32602, "Invalid params: arguments must be an object"),
            );
        }
    };
    if has_embedded_nul(args) {
        return (
            400,
            rpc_error_reply(id, -32602, "Invalid params: NUL bytes are prohibited"),
        );
    }
    (
        200,
        rpc_ok_reply(id, &handle_mcp_tool_request(tool_name, args, service)),
    )
}

#[must_use]
pub fn handle_mcp_tool_request(
    tool_name: &str,
    arguments: &Value,
    service: &EmailMultiDomainService,
) -> Value {
    if tool_name.contains('\0') || has_embedded_nul(arguments) {
        return mcp_failure("NUL bytes are prohibited in MCP tool arguments");
    }
    let clean = tool_name
        .strip_prefix("email-multi-domain__")
        .or_else(|| tool_name.strip_prefix("email_multi_domain__"))
        .unwrap_or(tool_name);

    match clean {
        "generate_email" => tool_generate_email(arguments, service),
        "wait_for_otp" => tool_wait_for_otp(arguments, service),
        "list_emails" => tool_list_emails(arguments, service),
        "get_email" => tool_get_email(arguments, service),
        "delete_emails" => tool_delete_emails(arguments, service),
        "ingest_inbound_email" => tool_ingest_inbound(arguments, service),
        "add_domains" => tool_add_domains(arguments, service),
        "list_domains" => tool_list_domains(arguments, service),
        "remove_domain" => tool_remove_domain(arguments, service),
        "test_domain" => tool_test_domain(arguments, service),
        "get_server_status" => service
            .status_snapshot()
            .map_or_else(|e| mcp_failure(&e.to_string()), |snap| mcp_success(&snap)),
        _ => mcp_failure(&format!("Unknown MCP tool '{tool_name}'")),
    }
}

fn tool_generate_email(args: &Value, service: &EmailMultiDomainService) -> Value {
    let dom = args.get("domain").and_then(Value::as_str);
    let prefix = args.get("prefix").and_then(Value::as_str);
    match service.generate_email(dom, prefix) {
        Ok((addr, chosen)) => mcp_success(&json!({
            "ok": true,
            "email": addr.as_str(),
            "domain": chosen.as_str()
        })),
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_wait_for_otp(args: &Value, service: &EmailMultiDomainService) -> Value {
    let raw_to = args.get("to").and_then(Value::as_str).unwrap_or("");
    let addr = match EmailAddress::parse(raw_to) {
        Ok(a) => a,
        Err(e) => return mcp_failure(&e.to_string()),
    };
    let wait_secs = args
        .get("wait_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(MAX_STDIO_WAIT_SECS);
    let unread_only = args
        .get("unread_only")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let consume = args.get("consume").and_then(Value::as_bool).unwrap_or(true);
    let since_raw = args
        .get("since")
        .and_then(Value::as_i64)
        .map(|n| n.to_string());
    let since_ms = normalize_since_ms(since_raw.as_deref());
    let sender_filter = args
        .get("sender")
        .and_then(Value::as_str)
        .map(str::to_string);

    let q = OtpLookupQuery {
        recipient: Some(addr.clone()),
        domain: None,
        unread_only,
        consume,
        since_ms,
        sender_filter,
        wait_secs,
    };
    match service.wait_for_otp(&q, MAX_STDIO_WAIT_SECS) {
        Ok(Some(email)) => mcp_success(&email.to_otp_json()),
        Ok(None) => mcp_success(&json!({
            "ok": true,
            "found": false,
            "to": addr.as_str(),
            "otp": Value::Null,
            "verify_link": Value::Null
        })),
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_list_emails(args: &Value, service: &EmailMultiDomainService) -> Value {
    let recipient = match args
        .get("to")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(EmailAddress::parse)
        .transpose()
    {
        Ok(r) => r,
        Err(e) => return mcp_failure(&e.to_string()),
    };
    let domain = match args
        .get("domain")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(DomainName::parse)
        .transpose()
    {
        Ok(d) => d,
        Err(e) => return mcp_failure(&e.to_string()),
    };
    let sender_filter = args
        .get("sender")
        .and_then(Value::as_str)
        .map(str::to_string);
    let unread_only = args
        .get("unread_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let since_raw = args
        .get("since")
        .and_then(Value::as_i64)
        .map(|n| n.to_string());
    let since_ms = normalize_since_ms(since_raw.as_deref());
    let limit = usize::try_from(args.get("limit").and_then(Value::as_u64).unwrap_or(20))
        .unwrap_or(20)
        .clamp(1, 100);
    let include_html = args
        .get("include_html")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let filter = EmailListFilter {
        recipient,
        domain,
        sender_filter,
        unread_only,
        since_ms,
        limit,
    };
    match service.list_emails_with_wait(&filter, 0, MAX_STDIO_WAIT_SECS) {
        Ok(rows) => {
            let items: Vec<Value> = rows.iter().map(|r| r.to_api_json(include_html)).collect();
            mcp_success(&json!({ "ok": true, "count": items.len(), "messages": items }))
        }
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_get_email(args: &Value, service: &EmailMultiDomainService) -> Value {
    let id = args.get("id").and_then(Value::as_str).unwrap_or("");
    match service.get_email(id) {
        Ok(Some(msg)) => {
            mcp_success(&json!({ "ok": true, "found": true, "message": msg.to_api_json(true) }))
        }
        Ok(None) => mcp_success(&json!({ "ok": true, "found": false, "message": Value::Null })),
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_delete_emails(args: &Value, service: &EmailMultiDomainService) -> Value {
    let res = if let Some(raw_id) = args
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        MessageId::parse(raw_id).and_then(|id| service.delete_emails(&DeleteTarget::ById(id)))
    } else if let Some(raw_to) = args
        .get("to")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        EmailAddress::parse(raw_to)
            .and_then(|to| service.delete_emails(&DeleteTarget::ByRecipient(to)))
    } else if let Some(raw_dom) = args
        .get("domain")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        DomainName::parse(raw_dom)
            .and_then(|dom| service.delete_emails(&DeleteTarget::ByDomain(dom)))
    } else if args.get("expired_only").and_then(Value::as_bool) == Some(true) {
        service.run_retention_cleanup()
    } else {
        return mcp_failure("Provide 'id', 'to', 'domain', or 'expired_only: true'");
    };
    match res {
        Ok(deleted) => mcp_success(&json!({ "ok": true, "deleted": deleted })),
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_ingest_inbound(args: &Value, service: &EmailMultiDomainService) -> Value {
    let fallback_to = args.get("to").and_then(Value::as_str);
    let result = if let Some(raw_mime) = args
        .get("raw_mime")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        service.ingest_webhook(raw_mime.as_bytes(), "message/rfc822", fallback_to)
    } else {
        let bytes = serde_json::to_vec(args).unwrap_or_default();
        service.ingest_webhook(&bytes, "application/json", fallback_to)
    };
    match result {
        Ok(stored) => mcp_success(&json!({
            "ok": true,
            "inserted": stored.len(),
            "messages": stored.iter().map(StoredEmail::to_otp_json).collect::<Vec<_>>()
        })),
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_add_domains(args: &Value, service: &EmailMultiDomainService) -> Value {
    let mut domains = Vec::new();
    if let Some(v) = args.get("domains") {
        match extract_domains_from_json_value(v) {
            Ok(list) => domains.extend(list),
            Err(e) => return mcp_failure(&e.to_string()),
        }
    }
    if let Some(s) = args.get("domain").and_then(Value::as_str) {
        domains.extend(parse_domain_tokens(s));
    }
    let enabled = args.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    let note = args.get("note").and_then(Value::as_str).unwrap_or("");
    match service.add_domains(&domains, enabled, note) {
        Ok(pairs) => {
            let items: Vec<Value> = pairs
                .into_iter()
                .map(|(d, dns)| json!({ "domain": d, "dns": dns }))
                .collect();
            mcp_success(&json!({ "ok": true, "count": items.len(), "domains": items }))
        }
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_list_domains(args: &Value, service: &EmailMultiDomainService) -> Value {
    let enabled_only = args
        .get("enabled_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match service.list_domains_with_guides(enabled_only) {
        Ok(pairs) => {
            let items: Vec<Value> = pairs
                .into_iter()
                .map(|(d, dns)| json!({ "domain": d, "dns": dns }))
                .collect();
            mcp_success(&json!({ "ok": true, "count": items.len(), "domains": items }))
        }
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_remove_domain(args: &Value, service: &EmailMultiDomainService) -> Value {
    let dom = args.get("domain").and_then(Value::as_str).unwrap_or("");
    let purge = args
        .get("purge_emails")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match service.remove_domain(dom, purge) {
        Ok(removed) => mcp_success(&json!({ "ok": true, "domain": dom, "removed": removed })),
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn tool_test_domain(args: &Value, service: &EmailMultiDomainService) -> Value {
    let dom = args.get("domain").and_then(Value::as_str).unwrap_or("");
    let cleanup = args.get("cleanup").and_then(Value::as_bool).unwrap_or(true);
    match service.test_domain(dom, cleanup, None) {
        Ok(report) => mcp_success(&report),
        Err(e) => mcp_failure(&e.to_string()),
    }
}

fn mcp_success(data: &Value) -> Value {
    let text = serde_json::to_string_pretty(data).unwrap_or_default();
    json!({
        "content": [{ "type": "text", "text": text }]
    })
}

fn mcp_failure(msg: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": format!("Error: {msg}") }],
        "isError": true
    })
}
