//! JSON-RPC / stdio-stream protocol framing, bounded line reading, header extraction, and HTML escaping helpers.

use crate::domain::DomainError;
use serde_json::{json, Value};
use std::io::{self, BufRead};

/// Maximum permitted `stdio-stream` JSON request line size (`4 MiB`).
pub const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLineOutcome {
    Eof,
    Line(String),
    TooLarge { drained_bytes: usize },
    InvalidUtf8,
}

/// Reads a single `\n`-delimited line from `reader` storing at most `max_bytes` in `scratch`.
///
/// If a line exceeds `max_bytes`, `scratch` is cleared immediately and the remainder of that line
/// up to `\n` (or EOF) is drained without unbounded allocation so subsequent lines remain intact.
///
/// # Errors
/// Returns `io::Error` if the underlying `BufRead` encounters an I/O failure.
pub fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLineOutcome> {
    scratch.clear();
    let mut overflowed = false;
    let mut total_seen = 0_usize;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if total_seen == 0 {
                return Ok(BoundedLineOutcome::Eof);
            }
            break;
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let line_chunk = &available[..nl_pos];
            total_seen = total_seen.saturating_add(line_chunk.len());
            if !overflowed {
                if scratch.len().saturating_add(line_chunk.len()) <= max_bytes {
                    scratch.extend_from_slice(line_chunk);
                } else {
                    scratch.clear();
                    overflowed = true;
                }
            }
            reader.consume(nl_pos + 1);
            break;
        }

        let chunk_len = available.len();
        total_seen = total_seen.saturating_add(chunk_len);
        if !overflowed {
            if scratch.len().saturating_add(chunk_len) <= max_bytes {
                scratch.extend_from_slice(available);
            } else {
                scratch.clear();
                overflowed = true;
            }
        }
        reader.consume(chunk_len);
    }

    if overflowed {
        return Ok(BoundedLineOutcome::TooLarge {
            drained_bytes: total_seen,
        });
    }
    if scratch.last() == Some(&b'\r') {
        scratch.pop();
    }
    match std::str::from_utf8(scratch) {
        Ok(s) => Ok(BoundedLineOutcome::Line(s.to_string())),
        Err(_) => Ok(BoundedLineOutcome::InvalidUtf8),
    }
}

#[must_use]
pub fn make_json_resp(status: u16, data: &Value) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json",
            "x-content-type-options": "nosniff",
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
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": "colab-cron"
        },
        "body": text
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
            "x-module-id": "colab-cron"
        },
        "body": html
    })
}

#[must_use]
pub fn make_empty_resp(status: u16) -> Value {
    json!({
        "status": status,
        "headers": {
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": "colab-cron"
        },
        "body": ""
    })
}

#[must_use]
pub fn wants_html(req: &Value, query_str: &str) -> bool {
    if query_str
        .split('&')
        .any(|p| p.eq_ignore_ascii_case("format=json"))
    {
        return false;
    }
    extract_header_value(req, "accept")
        .is_some_and(|accept| accept.to_ascii_lowercase().contains("text/html"))
}

#[must_use]
pub fn make_error_resp(status: u16, message: &str) -> Value {
    make_json_resp(status, &json!({ "error": message }))
}

/// RFC 9110 requires a `405 Method Not Allowed` response to advertise the permitted methods
/// in an `Allow` header, not only in the error text.
#[must_use]
pub fn make_method_not_allowed_resp(clean_path: &str, method: &str, allowed: &[&str]) -> Value {
    let allow = allowed.join(", ");
    let mut resp = make_error_resp(
        405,
        &format!("Method Not Allowed: {method} {clean_path} (allowed: {allow})"),
    );
    if let Some(headers) = resp.get_mut("headers").and_then(Value::as_object_mut) {
        headers.insert("allow".to_string(), json!(allow));
    }
    resp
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

const fn query_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes `application/x-www-form-urlencoded` query components (`%XX` hex bytes and `+` -> space).
#[must_use]
pub fn percent_decode_query_component(raw: &str) -> String {
    if !raw.bytes().any(|b| b == b'%' || b == b'+') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'+' => {
                out.push(b' ');
                idx += 1;
            }
            b'%' if idx + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (
                    query_hex_nibble(bytes[idx + 1]),
                    query_hex_nibble(bytes[idx + 2]),
                ) {
                    out.push((hi << 4) | lo);
                    idx += 3;
                } else {
                    out.push(b'%');
                    idx += 1;
                }
            }
            other => {
                out.push(other);
                idx += 1;
            }
        }
    }
    String::from_utf8(out)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

#[must_use]
pub fn parse_query_params(query_str: &str) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    let query = query_str.strip_prefix('?').unwrap_or(query_str);
    if query.is_empty() {
        return map;
    }
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let decoded_key = percent_decode_query_component(k.trim());
            let key = decoded_key.trim();
            if !key.is_empty() {
                let decoded_val = percent_decode_query_component(v.trim());
                map.insert(key.to_string(), Value::String(decoded_val));
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::make_method_not_allowed_resp;

    #[test]
    fn method_not_allowed_response_advertises_allow_header() {
        let resp = make_method_not_allowed_resp("/pipelines/trigger", "GET", &["POST"]);
        assert_eq!(resp["status"], 405);
        assert_eq!(resp["headers"]["allow"], "POST");
        assert!(resp["body"]
            .as_str()
            .unwrap_or_default()
            .contains("Method Not Allowed"));
    }
}
