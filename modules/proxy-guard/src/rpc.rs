//! JSON-RPC protocol framing and response serialization helpers.
//!
//! Clean Architecture: Interface Adapters (Framing).

use serde_json::{json, Value};

pub fn make_json_resp(status: u16, data: Value) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json",
            "x-module-engine": "rust-native",
            "x-module-id": "proxy-guard"
        },
        "body": serde_json::to_string(&data).unwrap_or_default()
    })
}

pub fn make_text_resp(status: u16, content_type: &str, text: &str) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": content_type,
            "x-module-engine": "rust-native",
            "x-module-id": "proxy-guard"
        },
        "body": text
    })
}

pub fn make_error_resp(status: u16, message: &str) -> Value {
    make_json_resp(status, json!({ "error": message }))
}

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

fn sanitize_client_ip(raw: &str) -> Option<String> {
    let first = raw.split(',').next().unwrap_or(raw).trim();
    let trimmed = first.trim_matches(['"', '\'']).trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    // Strip optional `:port` from `ip:port` or `[ipv6]:port`
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(close_idx) = rest.find(']') {
            let inner = rest[..close_idx].trim();
            return (!inner.is_empty()).then(|| inner.to_string());
        }
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(sock.ip().to_string());
    }
    Some(trimmed.to_string())
}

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

/// Extracts the originating client IP from an incoming JSON-RPC / HTTP request envelope.
/// Checks `cf-connecting-ip`, `x-real-ip`, `x-forwarded-for`, `x-client-ip`, and top-level
/// `client_ip` / `remote_addr` fields.
pub fn extract_client_ip(req: &Value) -> Option<String> {
    for hdr in [
        "cf-connecting-ip",
        "x-real-ip",
        "x-forwarded-for",
        "x-client-ip",
    ] {
        if let Some(raw) = extract_header_value(req, hdr) {
            if let Some(ip) = sanitize_client_ip(raw) {
                return Some(ip);
            }
        }
    }
    for key in ["client_ip", "remote_addr", "peer_ip"] {
        if let Some(raw) = req.get(key).and_then(|v| v.as_str()) {
            if let Some(ip) = sanitize_client_ip(raw) {
                return Some(ip);
            }
        }
    }
    None
}

/// Extracts an optional target provider/service identifier from request headers
/// (`x-proxy-provider`, `x-target-provider`, `x-service-provider`, `x-service-name`).
pub fn extract_provider_header(req: &Value) -> Option<String> {
    for hdr in [
        "x-proxy-provider",
        "x-target-provider",
        "x-service-provider",
        "x-service-name",
    ] {
        if let Some(raw) = extract_header_value(req, hdr) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
    }
    None
}
