//! `stdio-stream` IPC framing, bounded frame scanner, request decoders, and HTTP response envelopes.

use std::collections::BTreeMap;
use std::io::{self, BufRead};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::domain::DomainError;

pub const MAX_STDIO_LINE_BYTES: usize = 32 * 1024 * 1024;
pub const NO_STORE_CACHE_CONTROL: &str = "no-cache, no-store, must-revalidate";

#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLineOutcome {
    Eof,
    Line(String),
    TooLarge { drained_bytes: usize },
    InvalidUtf8,
}

struct LineScanState {
    touched: bool,
    exceeded: bool,
    seen_bytes: usize,
}

impl LineScanState {
    fn absorb(&mut self, buf: &mut Vec<u8>, segment: &[u8], limit: usize) {
        self.touched = true;
        self.seen_bytes = self.seen_bytes.saturating_add(segment.len());
        if !self.exceeded && buf.len().saturating_add(segment.len()) <= limit {
            buf.extend_from_slice(segment);
        } else {
            buf.clear();
            self.exceeded = true;
        }
    }
}

pub fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLineOutcome> {
    scratch.clear();
    let mut scan = LineScanState {
        touched: false,
        exceeded: false,
        seen_bytes: 0,
    };

    loop {
        let win = reader.fill_buf()?;
        if win.is_empty() {
            if !scan.touched {
                return Ok(BoundedLineOutcome::Eof);
            }
            break;
        }
        if let Some(eol) = win.iter().position(|&b| b == b'\n') {
            scan.absorb(scratch, &win[..eol], max_bytes);
            reader.consume(eol + 1);
            break;
        }
        let n = win.len();
        scan.absorb(scratch, win, max_bytes);
        reader.consume(n);
    }

    if scan.exceeded {
        return Ok(BoundedLineOutcome::TooLarge {
            drained_bytes: scan.seen_bytes,
        });
    }
    if scratch.last() == Some(&b'\r') {
        scratch.pop();
    }
    Ok(match std::str::from_utf8(scratch) {
        Ok(valid) => BoundedLineOutcome::Line(valid.to_owned()),
        Err(_) => BoundedLineOutcome::InvalidUtf8,
    })
}

pub fn make_json_resp(status: u16, payload: &Value) -> Value {
    let serialized =
        serde_json::to_string(payload).unwrap_or_else(|_| r#"{"ok":false}"#.to_owned());
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json; charset=utf-8",
            "cache-control": NO_STORE_CACHE_CONTROL,
            "x-content-type-options": "nosniff",
        },
        "body": serialized,
    })
}

pub fn make_html_resp(status: u16, html: &str) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "text/html; charset=utf-8",
            "cache-control": NO_STORE_CACHE_CONTROL,
            "x-content-type-options": "nosniff",
            "x-frame-options": "SAMEORIGIN",
        },
        "body": html,
    })
}

pub fn make_binary_resp(status: u16, content_type: &str, file_name: &str, bytes: &[u8]) -> Value {
    let cleaned: String = file_name
        .chars()
        .filter(|ch| !ch.is_control() && !matches!(ch, '"' | '\\' | '/'))
        .collect();
    let attachment_name = if cleaned.trim().is_empty() {
        "download.bin"
    } else {
        cleaned.trim()
    };
    let encoded = STANDARD.encode(bytes);
    json!({
        "status": status,
        "is_base64": true,
        "headers": {
            "content-type": content_type,
            "content-length": bytes.len().to_string(),
            "content-disposition": format!("attachment; filename=\"{attachment_name}\""),
            "cache-control": NO_STORE_CACHE_CONTROL,
            "x-content-type-options": "nosniff",
        },
        "body": encoded,
        "body_b64": encoded,
    })
}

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

pub fn domain_error_resp(err: &DomainError) -> Value {
    make_error_resp(err.http_status(), err.error_code(), &err.to_string())
}

pub fn attach_request_id(mut resp: Value, req: &Value) -> Value {
    if let (Some(req_id), Some(map)) = (req.get("id").cloned(), resp.as_object_mut()) {
        map.insert("id".to_owned(), req_id);
    }
    resp
}

pub fn extract_header_value<'a>(req: &'a Value, target_header: &str) -> Option<&'a str> {
    let headers = req.get("headers")?;
    if let Some(map) = headers.as_object() {
        return map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target_header))
            .and_then(|(_, v)| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
    }
    let arr = headers.as_array()?;
    for entry in arr {
        let Some(pair) = entry.as_array() else {
            continue;
        };
        if pair.len() == 2 {
            let key = pair[0].as_str().unwrap_or("");
            if key.eq_ignore_ascii_case(target_header) {
                if let Some(val) = pair[1].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    return Some(val);
                }
            }
        }
    }
    None
}

pub fn extract_admin_token(req: &Value) -> Option<&str> {
    if let Some(direct) = extract_header_value(req, "x-admin-token") {
        return Some(direct);
    }
    let bearer_hdr = extract_header_value(req, "authorization")?;
    let (prefix, secret) = bearer_hdr.split_once(' ')?;
    prefix
        .eq_ignore_ascii_case("bearer")
        .then_some(secret.trim())
        .filter(|s| !s.is_empty())
}

pub fn extract_raw_body_bytes(req: &Value) -> Result<Vec<u8>, DomainError> {
    if let Some(b64) = req
        .get("body_b64")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return STANDARD
            .decode(b64)
            .map_err(|e| DomainError::Validation(format!("invalid body_b64 request body: {e}")));
    }
    if req
        .get("is_base64")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        if let Some(encoded) = req.get("body").and_then(Value::as_str) {
            return STANDARD
                .decode(encoded.trim())
                .map_err(|e| DomainError::Validation(format!("invalid base64 request body: {e}")));
        }
    }
    match req.get("body") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(text)) => Ok(text.as_bytes().to_vec()),
        Some(structured) => serde_json::to_vec(structured)
            .map_err(|e| DomainError::Validation(format!("invalid body encoding: {e}"))),
    }
}

pub fn extract_json_body(req: &Value) -> Result<Value, DomainError> {
    if let Some(inline_obj) = req.get("body").and_then(Value::as_object) {
        return Ok(Value::Object(inline_obj.clone()));
    }
    let bytes = extract_raw_body_bytes(req)?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| DomainError::Validation(format!("invalid JSON request body: {e}")))
}

pub fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    query
        .trim_start_matches('?')
        .split('&')
        .filter(|seg| !seg.is_empty())
        .filter_map(|seg| {
            let (raw_k, raw_v) = seg.split_once('=').unwrap_or((seg, ""));
            let decoded_k = decode_url_token(raw_k);
            (!decoded_k.is_empty()).then(|| (decoded_k, decode_url_token(raw_v)))
        })
        .collect()
}

pub fn html_escape(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn decode_url_token(token: &str) -> String {
    let src = token.as_bytes();
    let mut decoded = Vec::with_capacity(src.len());
    let mut cursor = 0usize;
    while cursor < src.len() {
        if src[cursor] == b'+' {
            decoded.push(b' ');
            cursor += 1;
        } else if src[cursor] == b'%' && cursor + 2 < src.len() {
            if let (Some(h), Some(l)) = (nibble(src[cursor + 1]), nibble(src[cursor + 2])) {
                decoded.push((h << 4) | l);
                cursor += 3;
                continue;
            }
            decoded.push(src[cursor]);
            cursor += 1;
        } else {
            decoded.push(src[cursor]);
            cursor += 1;
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn nibble(byte: u8) -> Option<u8> {
    (byte as char)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}
