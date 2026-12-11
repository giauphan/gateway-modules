//! JSON-RPC / stdio-stream protocol framing, header extraction, and HTML escaping helpers.

use crate::domain::DomainError;
use serde_json::{json, Value};

#[must_use]
pub fn make_json_resp(status: u16, data: &Value) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json",
            "x-module-engine": "rust-native",
            "x-module-id": "colab-cron"
        },
        "body": serde_json::to_string(data).unwrap_or_default()
    })
}

#[must_use]
pub fn make_text_resp(status: u16, content_type: &str, text: &str) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": content_type,
            "x-module-engine": "rust-native",
            "x-module-id": "colab-cron"
        },
        "body": text
    })
}

#[must_use]
pub fn make_error_resp(status: u16, message: &str) -> Value {
    make_json_resp(status, &json!({ "error": message }))
}

#[must_use]
pub fn domain_error_resp(err: &DomainError) -> Value {
    let status = match err {
        DomainError::InvalidIdentifier { .. }
        | DomainError::InvalidCronExpression { .. }
        | DomainError::InvalidUrl { .. }
        | DomainError::SsrfBlocked { .. }
        | DomainError::InvalidDag(_)
        | DomainError::Validation(_) => 400,
        DomainError::Unauthorized(_) => 401,
        DomainError::NotFound { .. } => 404,
        DomainError::Conflict(_) => 409,
        DomainError::Storage(_) | DomainError::Dispatch(_) => 500,
    };
    make_error_resp(status, &err.to_string())
}

/// Extracts and parses the request body from an incoming envelope.
///
/// # Errors
/// Returns an error message when the `body` string is invalid JSON.
pub fn extract_request_body(req: &Value) -> Result<Value, String> {
    let Some(body_val) = req.get("body") else {
        return Ok(json!({}));
    };
    if body_val.is_object() || body_val.is_array() {
        return Ok(body_val.clone());
    }
    let Some(s) = body_val.as_str() else {
        return Ok(json!({}));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(trimmed).map_err(|e| format!("Failed to parse request JSON body: {e}"))
}

#[must_use]
pub fn extract_raw_body_str(req: &Value) -> String {
    match req.get("body") {
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
        None => String::new(),
    }
}

#[must_use]
pub fn extract_header_value<'a>(req: &'a Value, target_lower: &str) -> Option<&'a str> {
    let headers = req.get("headers")?;
    if let Some(map) = headers.as_object() {
        return find_header_in_map(map, target_lower);
    }
    headers
        .as_array()
        .and_then(|arr| find_header_in_pairs(arr, target_lower))
}

fn find_header_in_map<'a>(
    map: &'a serde_json::Map<String, Value>,
    target_lower: &str,
) -> Option<&'a str> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target_lower))
        .and_then(|(_, v)| v.as_str())
}

fn find_header_in_pairs<'a>(arr: &'a [Value], target_lower: &str) -> Option<&'a str> {
    arr.iter().find_map(|entry| {
        let pair = entry.as_array().filter(|p| p.len() == 2)?;
        let key = pair[0].as_str()?;
        key.eq_ignore_ascii_case(target_lower)
            .then(|| pair[1].as_str())
            .flatten()
    })
}

#[must_use]
pub fn extract_bearer_token(req: &Value) -> Option<&str> {
    let auth = extract_header_value(req, "authorization")?;
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[must_use]
pub fn extract_worker_token(req: &Value) -> Option<&str> {
    extract_bearer_token(req).or_else(|| {
        extract_header_value(req, "x-worker-token")
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
}

#[must_use]
pub fn extract_admin_token(req: &Value) -> Option<&str> {
    extract_header_value(req, "x-admin-token")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| extract_bearer_token(req))
}

#[must_use]
pub fn html_escape(raw: &str) -> String {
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

#[must_use]
pub fn parse_query_params(query_str: &str) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    if query_str.is_empty() {
        return map;
    }
    for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = percent_decode(k.trim());
            if !key.is_empty() {
                map.insert(key, Value::String(percent_decode(v.trim())));
            }
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
