//! JSON-RPC / stdio-stream protocol framing helpers.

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
    if let Some(body_val) = req.get("body") {
        if body_val.is_object() || body_val.is_array() {
            return Ok(body_val.clone());
        }
        if let Some(s) = body_val.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(json!({}));
            }
            return serde_json::from_str(trimmed)
                .map_err(|e| format!("Failed to parse request JSON body: {e}"));
        }
    }
    Ok(json!({}))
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
        for (k, v) in map {
            if k.eq_ignore_ascii_case(target_lower) {
                if let Some(s) = v.as_str() {
                    return Some(s);
                }
            }
        }
    } else if let Some(arr) = headers.as_array() {
        for entry in arr {
            if let Some(pair) = entry.as_array() {
                if pair.len() == 2 {
                    if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                        if k.eq_ignore_ascii_case(target_lower) {
                            return Some(v);
                        }
                    }
                }
            }
        }
    }
    None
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
pub fn parse_query_params(query_str: &str) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    if query_str.is_empty() {
        return map;
    }
    for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), Value::String(v.trim().to_string()));
            }
        }
    }
    map
}
