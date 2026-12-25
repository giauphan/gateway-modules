//! `stdio-stream` Wire Envelopes, Frame Accumulator, Query/Header Parsing, and Escaping.

use crate::domain::{DomainError, MODULE_ID};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::io::{self, BufRead};

pub const MAX_STDIO_LINE_BYTES: usize = 8 * 1024 * 1024;
pub const NO_STORE_CACHE_CONTROL: &str = "no-cache, no-store, must-revalidate";
const CSP_POLICY: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'";

#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLineOutcome {
    Eof,
    Line(String),
    TooLarge { drained_bytes: usize },
    InvalidUtf8,
}

struct FrameAccumulator<'a> {
    buf: &'a mut Vec<u8>,
    cap: usize,
    total: usize,
    overflow: bool,
}

impl<'a> FrameAccumulator<'a> {
    fn new(buf: &'a mut Vec<u8>, cap: usize) -> Self {
        buf.clear();
        Self {
            buf,
            cap,
            total: 0,
            overflow: false,
        }
    }

    fn push_chunk(&mut self, slice: &[u8]) {
        self.total = self.total.saturating_add(slice.len());
        if self.overflow {
            return;
        }
        if self.buf.len().saturating_add(slice.len()) <= self.cap {
            self.buf.extend_from_slice(slice);
        } else {
            self.buf.clear();
            self.overflow = true;
        }
    }

    fn finalize(self) -> BoundedLineOutcome {
        if self.total == 0 && self.buf.is_empty() && !self.overflow {
            return BoundedLineOutcome::Eof;
        }
        if self.overflow {
            return BoundedLineOutcome::TooLarge {
                drained_bytes: self.total,
            };
        }
        if self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        }
        std::str::from_utf8(self.buf).map_or(BoundedLineOutcome::InvalidUtf8, |s| {
            BoundedLineOutcome::Line(s.to_string())
        })
    }
}

/// Reads one newline-delimited frame from `reader` bounded strictly to `max_bytes`.
///
/// # Errors
/// Returns `io::Error` on underlying stream failure.
pub fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLineOutcome> {
    let mut acc = FrameAccumulator::new(scratch, max_bytes);
    let mut saw_any = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if saw_any {
                acc.finalize()
            } else {
                BoundedLineOutcome::Eof
            });
        }
        saw_any = true;
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            acc.push_chunk(&chunk[..pos]);
            reader.consume(pos + 1);
            return Ok(acc.finalize());
        }
        let len = chunk.len();
        acc.push_chunk(chunk);
        reader.consume(len);
    }
}

fn build_envelope(
    status: u16,
    content_type: Option<&str>,
    body: &str,
    extra: &[(&str, &str)],
) -> Value {
    let mut headers = serde_json::Map::with_capacity(5 + extra.len());
    if let Some(ct) = content_type {
        headers.insert("content-type".to_string(), Value::String(ct.to_string()));
    }
    headers.insert(
        "cache-control".to_string(),
        Value::String(NO_STORE_CACHE_CONTROL.to_string()),
    );
    headers.insert(
        "x-content-type-options".to_string(),
        Value::String("nosniff".to_string()),
    );
    headers.insert(
        "x-module-engine".to_string(),
        Value::String("rust-native".to_string()),
    );
    headers.insert(
        "x-module-id".to_string(),
        Value::String(MODULE_ID.to_string()),
    );
    for &(k, v) in extra {
        headers.insert(k.to_string(), Value::String(v.to_string()));
    }
    json!({
        "status": status,
        "headers": Value::Object(headers),
        "body": body,
    })
}

#[must_use]
pub fn attach_request_id(mut resp: Value, req: &Value) -> Value {
    if let Some(id_val) = req.get("id").filter(|v| !v.is_null()) {
        if let Some(obj) = resp.as_object_mut() {
            obj.insert("id".to_string(), id_val.clone());
        }
    }
    resp
}

#[must_use]
pub fn make_json_resp(status: u16, data: &Value) -> Value {
    let serialized = serde_json::to_string(data).unwrap_or_default();
    build_envelope(status, Some("application/json"), &serialized, &[])
}

#[must_use]
pub fn make_text_resp(status: u16, content_type: &str, text: &str) -> Value {
    build_envelope(status, Some(content_type), text, &[])
}

#[must_use]
pub fn make_html_resp(status: u16, html: &str) -> Value {
    build_envelope(
        status,
        Some("text/html; charset=utf-8"),
        html,
        &[
            ("content-security-policy", CSP_POLICY),
            ("x-frame-options", "SAMEORIGIN"),
            ("referrer-policy", "no-referrer"),
        ],
    )
}

#[must_use]
pub fn make_empty_resp(status: u16) -> Value {
    build_envelope(status, None, "", &[])
}

#[must_use]
pub fn make_error_resp(status: u16, message: &str) -> Value {
    make_json_resp(status, &json!({ "ok": false, "error": message }))
}

#[must_use]
pub fn make_method_not_allowed_resp(clean_path: &str, method: &str, allowed: &[&str]) -> Value {
    let allow = allowed.join(", ");
    let body = serde_json::to_string(&json!({
        "ok": false,
        "error": format!("Method Not Allowed: {method} {clean_path} (allowed: {allow})")
    }))
    .unwrap_or_default();
    build_envelope(405, Some("application/json"), &body, &[("allow", &allow)])
}

#[must_use]
pub fn domain_error_resp(err: &DomainError) -> Value {
    let status = match err {
        DomainError::Validation(_) => 400,
        DomainError::Unauthorized(_) => 401,
        DomainError::RelayDenied(_) => 403,
        DomainError::NotFound { .. } => 404,
        DomainError::Conflict(_) => 409,
        DomainError::PayloadTooLarge(_) => 413,
        DomainError::Storage(_) => 500,
    };
    make_error_resp(status, &err.to_string())
}

/// Parses JSON request body from `req["body"]`.
///
/// # Errors
/// Returns an error string if the body is non-empty and not valid JSON.
pub fn extract_request_json_body(req: &Value) -> Result<Value, String> {
    let Some(body_val) = req.get("body") else {
        return Ok(json!({}));
    };
    if body_val.is_object() || body_val.is_array() {
        return Ok(body_val.clone());
    }
    let Some(s) = body_val.as_str() else {
        return Ok(json!({}));
    };
    if req.get("is_base64").and_then(Value::as_bool) == Some(true) {
        let bytes = STANDARD
            .decode(s.trim())
            .map_err(|e| format!("invalid base64 body: {e}"))?;
        return serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON body: {e}"));
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON body: {e}"))
}

#[must_use]
pub fn extract_raw_body_bytes(req: &Value) -> Vec<u8> {
    let Some(body_val) = req.get("body") else {
        return Vec::new();
    };
    if let Some(s) = body_val.as_str() {
        if req.get("is_base64").and_then(Value::as_bool) == Some(true) {
            if let Ok(decoded) = STANDARD.decode(s.trim()) {
                return decoded;
            }
        }
        return s.as_bytes().to_vec();
    }
    serde_json::to_vec(body_val).unwrap_or_default()
}

#[must_use]
pub fn extract_header_value<'a>(req: &'a Value, target_lower: &str) -> Option<&'a str> {
    let headers = req.get("headers")?;
    if let Some(map) = headers.as_object() {
        return map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target_lower))
            .and_then(|(_, v)| v.as_str());
    }
    let pairs = headers.as_array()?;
    for entry in pairs {
        if let Some(arr) = entry.as_array() {
            if arr.len() == 2
                && arr[0]
                    .as_str()
                    .is_some_and(|k| k.eq_ignore_ascii_case(target_lower))
            {
                return arr[1].as_str();
            }
        }
    }
    None
}

#[must_use]
pub fn extract_bearer_token(req: &Value) -> Option<&str> {
    let auth = extract_header_value(req, "authorization")?.trim();
    if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
        let tok = auth[7..].trim();
        (!tok.is_empty()).then_some(tok)
    } else {
        None
    }
}

#[must_use]
pub fn extract_admin_token(req: &Value, query: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(tok) = extract_bearer_token(req) {
        return Some(tok.to_string());
    }
    for hdr in ["x-api-key", "x-admin-token"] {
        if let Some(tok) = extract_header_value(req, hdr)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(tok.to_string());
        }
    }
    query
        .get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[must_use]
pub fn extract_inbound_token(
    req: &Value,
    query: &serde_json::Map<String, Value>,
) -> Option<String> {
    if let Some(tok) = extract_header_value(req, "x-inbound-key")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tok.to_string());
    }
    if let Some(tok) = query
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tok.to_string());
    }
    extract_admin_token(req, query)
}

#[must_use]
pub fn wants_html(req: &Value, query: &serde_json::Map<String, Value>) -> bool {
    if query
        .get("format")
        .and_then(Value::as_str)
        .is_some_and(|f| f.eq_ignore_ascii_case("json"))
    {
        return false;
    }
    extract_header_value(req, "accept")
        .is_some_and(|accept| accept.to_ascii_lowercase().contains("text/html"))
}

#[must_use]
pub fn decode_urlencoded(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if !bytes.contains(&b'%') && !bytes.contains(&b'+') {
        return raw.to_string();
    }
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut iter = bytes.iter().copied();
    while let Some(b) = iter.next() {
        if b == b'+' {
            decoded.push(b' ');
        } else if b == b'%' {
            let mut clone_it = iter.clone();
            if let (Some(h1), Some(h2)) = (clone_it.next(), clone_it.next()) {
                if let (Some(v1), Some(v2)) =
                    (char::from(h1).to_digit(16), char::from(h2).to_digit(16))
                {
                    if let Ok(byte) = u8::try_from((v1 << 4) | v2) {
                        decoded.push(byte);
                        iter = clone_it;
                        continue;
                    }
                }
            }
            decoded.push(b'%');
        } else {
            decoded.push(b);
        }
    }
    String::from_utf8(decoded)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[must_use]
pub fn parse_query_params(query_str: &str) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    let trimmed = query_str.strip_prefix('?').unwrap_or(query_str);
    for segment in trimmed.split('&').filter(|s| !s.is_empty()) {
        let (raw_k, raw_v) = segment.split_once('=').unwrap_or((segment, ""));
        let key = decode_urlencoded(raw_k.trim());
        if !key.trim().is_empty() {
            out.insert(
                key.trim().to_string(),
                Value::String(decode_urlencoded(raw_v.trim())),
            );
        }
    }
    out
}

#[must_use]
pub fn html_escape(raw: &str) -> String {
    if !raw.contains(['&', '<', '>', '"', '\'']) {
        return raw.to_string();
    }
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
