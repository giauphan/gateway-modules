//! JSON-RPC `stdio-stream` framing, binary `body_b64` encoding/decoding, and route helpers.

use super::service::{DEFAULT_MOUNT_PREFIX, MODULE_ID};
use base64::Engine as _;
use serde_json::{json, Map, Value};

pub fn make_json_resp(status: u16, data: Value) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json",
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": serde_json::to_string(&data).unwrap_or_default()
    })
}

pub fn make_raw_json_str_resp(status: u16, raw_json: String) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json",
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": raw_json
    })
}

pub fn make_binary_resp(
    status: u16,
    content_type: &str,
    bytes: &[u8],
    extra_headers: &[(&str, String)],
) -> Value {
    let mut headers = Map::new();
    headers.insert("content-type".into(), Value::String(content_type.into()));
    headers.insert(
        "x-content-type-options".into(),
        Value::String("nosniff".into()),
    );
    headers.insert(
        "x-module-engine".into(),
        Value::String("rust-native".into()),
    );
    headers.insert("x-module-id".into(), Value::String(MODULE_ID.into()));
    for (k, v) in extra_headers {
        headers.insert((*k).to_string(), Value::String(v.clone()));
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    json!({
        "status": status,
        "headers": Value::Object(headers),
        "body": "",
        "body_b64": encoded
    })
}

pub fn make_redirect_resp(location: &str) -> Value {
    json!({
        "status": 302,
        "headers": {
            "content-type": "application/json",
            "location": location,
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": ""
    })
}

pub fn make_method_not_allowed_resp(allowed: &str) -> Value {
    let body = json!({
        "error": {
            "message": format!("Method not allowed. Allowed: {allowed}"),
            "code": 405
        }
    });
    json!({
        "status": 405,
        "headers": {
            "content-type": "application/json",
            "allow": allowed,
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": serde_json::to_string(&body).unwrap_or_default()
    })
}

pub fn extract_headers_vec(req: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(h) = req.get("headers") else {
        return out;
    };
    if let Some(arr) = h.as_array() {
        for entry in arr {
            if let Some(pair) = entry.as_array() {
                if pair.len() == 2 {
                    if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                        out.push((k.to_string(), v.to_string()));
                    }
                }
            }
        }
    } else if let Some(map) = h.as_object() {
        for (k, v) in map {
            if let Some(val_str) = v.as_str() {
                out.push((k.clone(), val_str.to_string()));
            }
        }
    }
    out
}

pub fn extract_header(req: &Value, header_name: &str) -> Option<String> {
    extract_headers_vec(req)
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(header_name))
        .map(|(_, v)| v)
}

pub fn extract_raw_body_bytes(req: &Value) -> Result<Vec<u8>, String> {
    if let Some(b64) = req.get("body_b64").and_then(Value::as_str) {
        if !b64.trim().is_empty() {
            return base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| format!("Invalid body_b64 payload: {e}"));
        }
    }
    match req.get("body") {
        Some(Value::String(s)) => Ok(s.as_bytes().to_vec()),
        Some(v @ (Value::Object(_) | Value::Array(_))) => Ok(v.to_string().into_bytes()),
        _ => Ok(Vec::new()),
    }
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_json_body_with_query(req: &Value, query: &str) -> Result<Value, String> {
    let raw = extract_raw_body_bytes(req)?;
    let mut body: Value = if raw.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        serde_json::from_slice(&raw).map_err(|e| format!("Invalid JSON request body: {e}"))?
    };
    if let Some(map) = body.as_object_mut() {
        for pair in query.split('&').filter(|p| !p.trim().is_empty()) {
            let (rk, rv) = pair.split_once('=').unwrap_or((pair, ""));
            let k = percent_decode(rk.trim());
            let v = percent_decode(rv.trim());
            if !k.is_empty() && !map.contains_key(&k) {
                map.insert(k, Value::String(v));
            }
        }
    }
    Ok(body)
}

pub fn detect_mount_and_route(path_only: &str) -> (String, String) {
    let env_ns = std::env::var("MODULE_NAMESPACE")
        .ok()
        .filter(|s| s.starts_with('/'))
        .unwrap_or_else(|| DEFAULT_MOUNT_PREFIX.to_string());
    let clean_env = env_ns.trim_end_matches('/');

    for prefix in [clean_env, "/custom/muse-ai", "/muse-ai"] {
        if !prefix.is_empty() {
            if path_only == prefix {
                return (prefix.to_string(), "/".to_string());
            }
            if let Some(rest) = path_only.strip_prefix(&format!("{prefix}/")) {
                let norm = format!("/{}", rest.trim_end_matches('/'));
                return (
                    prefix.to_string(),
                    if norm.is_empty() {
                        "/".to_string()
                    } else {
                        norm
                    },
                );
            }
        }
    }
    let trimmed = path_only.trim_end_matches('/');
    let route = if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    };
    (clean_env.to_string(), route)
}
