//! `stdio-stream` Wire Framing, Bounded Line Reader, Query/Header/Body Parsing, and Error Envelopes.

use crate::domain::{validate_image_bytes, DomainError, ImageFormat};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead};

pub const MAX_STDIO_LINE_BYTES: usize = 16 * 1024 * 1024;
pub const NO_STORE_CACHE_CONTROL: &str = "no-cache, no-store, must-revalidate";

#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLineOutcome {
    Eof,
    Line(String),
    TooLarge { drained_bytes: usize },
    InvalidUtf8,
}

/// Reads one newline-delimited frame bounded strictly to `max_bytes`.
///
/// # Errors
/// Returns `io::Error` on underlying stream failure.
pub fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLineOutcome> {
    scratch.clear();
    let mut saw_any = false;
    let mut overflow = false;
    let mut drained = 0usize;

    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if !saw_any {
                return Ok(BoundedLineOutcome::Eof);
            }
            break;
        }
        saw_any = true;
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let slice = &chunk[..pos];
            drained = drained.saturating_add(slice.len());
            if !overflow && scratch.len().saturating_add(slice.len()) <= max_bytes {
                scratch.extend_from_slice(slice);
            } else {
                scratch.clear();
                overflow = true;
            }
            reader.consume(pos + 1);
            break;
        }
        let len = chunk.len();
        drained = drained.saturating_add(len);
        if !overflow && scratch.len().saturating_add(len) <= max_bytes {
            scratch.extend_from_slice(chunk);
        } else {
            scratch.clear();
            overflow = true;
        }
        reader.consume(len);
    }

    if overflow {
        return Ok(BoundedLineOutcome::TooLarge {
            drained_bytes: drained,
        });
    }
    if scratch.last() == Some(&b'\r') {
        scratch.pop();
    }
    Ok(
        std::str::from_utf8(scratch).map_or(BoundedLineOutcome::InvalidUtf8, |s| {
            BoundedLineOutcome::Line(s.to_string())
        }),
    )
}

fn build_std_resp(status: u16, content_type: &str, body: &str) -> Value {
    let mut headers = serde_json::Map::with_capacity(3);
    headers.insert(
        "content-type".to_string(),
        Value::String(content_type.to_string()),
    );
    headers.insert(
        "cache-control".to_string(),
        Value::String(NO_STORE_CACHE_CONTROL.to_string()),
    );
    headers.insert(
        "x-content-type-options".to_string(),
        Value::String("nosniff".to_string()),
    );
    json!({
        "status": status,
        "headers": Value::Object(headers),
        "body": body,
    })
}

#[must_use]
pub fn make_json_resp(status: u16, payload: &Value) -> Value {
    let body = serde_json::to_string(payload).unwrap_or_else(|_| r#"{"ok":false}"#.to_string());
    build_std_resp(status, "application/json; charset=utf-8", &body)
}

#[must_use]
pub fn make_error_resp(status: u16, code: &str, message: &str) -> Value {
    make_json_resp(
        status,
        &json!({
            "ok": false,
            "code": code,
            "error": message,
        }),
    )
}

/// Maps pure `DomainError` variants to HTTP status codes at the transport adapter layer.
#[must_use]
pub const fn domain_error_http_status(err: &DomainError) -> u16 {
    match err {
        DomainError::InvalidRequest(_) => 400,
        DomainError::SsrfBlocked(_) | DomainError::UrlFetchDisabled => 403,
        DomainError::PayloadTooLarge(_) => 413,
        DomainError::UnsupportedMediaType(_) => 415,
        DomainError::ImageDecode(_) => 422,
        DomainError::RateLimited => 429,
        DomainError::FetchFailed(_)
        | DomainError::EngineFailed(_)
        | DomainError::VisionFailed(_) => 502,
        DomainError::EngineUnavailable(_) | DomainError::VisionNotConfigured => 503,
        DomainError::Timeout(_) => 504,
    }
}

/// Decodes a raw base64 string or `data:image/...;base64,...` URI at the boundary adapter.
///
/// # Errors
/// Returns `InvalidRequest`, `PayloadTooLarge`, or `UnsupportedMediaType`.
pub fn decode_base64_image(
    raw: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, ImageFormat), DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidRequest("image_base64 is empty".into()));
    }
    let payload = if let Some(rest) = trimmed.strip_prefix("data:") {
        let Some((meta, data)) = rest.split_once(',') else {
            return Err(DomainError::InvalidRequest("malformed data URI".into()));
        };
        if !meta.to_ascii_lowercase().contains(";base64") {
            return Err(DomainError::InvalidRequest(
                "data URI must be base64-encoded".into(),
            ));
        }
        data
    } else {
        trimmed
    };

    let estimated_max_encoded = max_bytes.saturating_mul(4) / 3 + 128;
    let compact: String = payload
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.len() > estimated_max_encoded {
        return Err(DomainError::PayloadTooLarge(format!(
            "base64 image exceeds max encoded limit ({max_bytes} raw bytes)"
        )));
    }

    let decoded = STANDARD
        .decode(compact.as_bytes())
        .map_err(|e| DomainError::InvalidRequest(format!("invalid base64 image: {e}")))?;
    let fmt = validate_image_bytes(&decoded, max_bytes)?;
    Ok((decoded, fmt))
}

#[must_use]
pub fn domain_error_resp(err: &DomainError) -> Value {
    make_error_resp(
        domain_error_http_status(err),
        err.error_code(),
        &err.to_string(),
    )
}

#[must_use]
pub fn make_html_resp(status: u16, html: &str) -> Value {
    build_std_resp(status, "text/html; charset=utf-8", html)
}

#[must_use]
pub fn make_empty_resp(status: u16) -> Value {
    json!({
        "status": status,
        "headers": {
            "cache-control": NO_STORE_CACHE_CONTROL,
            "x-content-type-options": "nosniff",
        },
        "body": "",
    })
}

#[must_use]
pub fn attach_request_id(mut resp: Value, req: &Value) -> Value {
    if let (Some(id), Some(obj)) = (req.get("id").cloned(), resp.as_object_mut()) {
        obj.insert("id".to_string(), id);
    }
    resp
}

#[must_use]
pub fn extract_header_value<'a>(req: &'a Value, name: &str) -> Option<&'a str> {
    let target = name.to_ascii_lowercase();
    let headers = req.get("headers")?.as_object()?;
    for (k, v) in headers {
        if k.to_ascii_lowercase() == target {
            return v.as_str();
        }
    }
    None
}

#[must_use]
pub fn extract_raw_body_bytes(req: &Value) -> Vec<u8> {
    if req
        .get("is_base64")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        if let Some(b64) = req.get("body").and_then(Value::as_str) {
            return STANDARD.decode(b64.trim()).unwrap_or_default();
        }
    }
    if let Some(s) = req.get("body").and_then(Value::as_str) {
        return s.as_bytes().to_vec();
    }
    if let Some(arr) = req.get("body_bytes").and_then(Value::as_array) {
        let mut out = Vec::with_capacity(arr.len());
        for v in arr {
            if let Some(n) = v.as_u64().and_then(|x| u8::try_from(x).ok()) {
                out.push(n);
            }
        }
        return out;
    }
    Vec::new()
}

#[must_use]
pub fn extract_json_body(req: &Value) -> Option<Value> {
    if let Some(obj) = req.get("body").and_then(Value::as_object) {
        return Some(Value::Object(obj.clone()));
    }
    let raw = extract_raw_body_bytes(req);
    if raw.is_empty() {
        return None;
    }
    serde_json::from_slice(&raw).ok()
}

#[must_use]
pub fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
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
