//! Interface Adapters: JSON-RPC Framing, Response Builders, and Body/Query Parsers.

use serde_json::{json, Value};

pub fn make_json_resp(status: u16, data: Value) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "application/json",
            "x-module-engine": "rust-native"
        },
        "body": serde_json::to_string(&data).unwrap_or_default()
    })
}

pub fn make_html_resp(status: u16, html: &str) -> Value {
    json!({
        "status": status,
        "headers": {
            "content-type": "text/html; charset=utf-8",
            "x-module-engine": "rust-native"
        },
        "body": html
    })
}

pub fn try_parse_request_body(req: &Value, query: &str) -> Result<Value, String> {
    let mut body: Value = if let Some(b) = req.get("body").and_then(Value::as_str) {
        let trimmed = b.trim();
        if trimmed.is_empty() {
            json!({})
        } else {
            serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON request body: {e}"))?
        }
    } else if let Some(obj) = req.get("body").filter(|v| v.is_object()) {
        obj.clone()
    } else {
        json!({})
    };

    if !query.trim().is_empty() {
        if let Some(map) = body.as_object_mut() {
            for pair in query.split('&') {
                let mut parts = pair.splitn(2, '=');
                let k = crate::har::percent_decode(parts.next().unwrap_or("").trim());
                let v = crate::har::percent_decode(parts.next().unwrap_or("").trim());
                if !k.is_empty() && !map.contains_key(&k) {
                    map.insert(k, Value::String(v));
                }
            }
        }
    }
    Ok(body)
}

pub fn extract_header(req: &Value, header_name: &str) -> Option<String> {
    let h = req.get("headers")?;
    if let Some(arr) = h.as_array() {
        for entry in arr {
            if let Some(pair) = entry.as_array() {
                if pair.len() == 2
                    && pair[0]
                        .as_str()
                        .is_some_and(|k| k.eq_ignore_ascii_case(header_name))
                {
                    return pair[1].as_str().map(str::to_string);
                }
            }
        }
    } else if let Some(map) = h.as_object() {
        for (k, v) in map {
            if k.eq_ignore_ascii_case(header_name) {
                return v.as_str().map(str::to_string);
            }
        }
    }
    None
}
