//! HAR Capture Parser for `gemini.google.com.har`.
//!
//! Extracts Gemini Web session metadata (`authuser`, `at` token, `bl` build label,
//! `X-Goog-Api-Key`, cookies/SAPISID), `batchexecute` RPCs, and captured conversation turns.

use crate::domain::{
    extract_sapisid_from_cookie, ConversationTurn, DomainError, GeminiConfig, HarImportSummary,
};
use base64::Engine as _;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// Parses a HAR file from disk and extracts a `GeminiConfig` patch + `HarImportSummary`.
pub fn parse_har_file(
    path: &Path,
    base_cfg: &GeminiConfig,
) -> Result<(GeminiConfig, HarImportSummary), DomainError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        DomainError::Validation(format!("Failed to read HAR file '{}': {e}", path.display()))
    })?;
    parse_har_str(&raw, base_cfg)
}

/// Parses raw HAR JSON text and extracts a `GeminiConfig` patch + `HarImportSummary`.
pub fn parse_har_str(
    raw_json: &str,
    base_cfg: &GeminiConfig,
) -> Result<(GeminiConfig, HarImportSummary), DomainError> {
    let root: Value = serde_json::from_str(raw_json)
        .map_err(|e| DomainError::Validation(format!("Invalid HAR JSON: {e}")))?;

    let entries = root
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(Value::as_array)
        .ok_or_else(|| DomainError::Validation("HAR missing log.entries array".to_string()))?;

    let mut cfg = base_cfg.clone();
    let mut replaced_cookie = false;
    let mut batchexecute_count = 0usize;
    let mut process_session_count = 0usize;
    let mut detected_authuser: Option<i64> = None;
    let mut detected_bl: Option<String> = None;
    let mut rpcids_set = BTreeSet::new();
    let mut models_set = BTreeSet::new();
    let mut turns_by_conv: Vec<ConversationTurn> = Vec::new();
    let mut titles_by_conv: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    for entry in entries {
        let req = match entry.get("request") {
            Some(r) => r,
            None => continue,
        };
        let url = req.get("url").and_then(Value::as_str).unwrap_or("");
        if url.is_empty() || !is_gemini_origin(url) {
            continue;
        }

        extract_cookies_and_headers(req, &mut cfg, &mut replaced_cookie, &mut detected_authuser);

        if url.contains("/_/BardChatUi/data/batchexecute") {
            batchexecute_count += 1;
            if detected_authuser.is_none() {
                if let Some(u) = extract_authuser_from_path(url) {
                    detected_authuser = Some(u);
                }
            }
            if detected_bl.is_none() {
                if let Some(bl) = extract_query_param(url, "bl") {
                    detected_bl = Some(bl);
                }
            }
            if let Some(rpc_param) = extract_query_param(url, "rpcids") {
                for r in rpc_param.split(',').filter(|s| !s.trim().is_empty()) {
                    rpcids_set.insert(r.trim().to_string());
                }
            }
            if let Some(post_text) = req
                .get("postData")
                .and_then(|p| p.get("text"))
                .and_then(Value::as_str)
            {
                if let Some(at) = extract_form_param(post_text, "at") {
                    if !at.is_empty() {
                        cfg.at_token = at;
                    }
                }
                extract_models_from_freq(post_text, &mut models_set);
            }
            if let Some(content) = entry.get("response").and_then(|r| r.get("content")) {
                if let Some(res_text) = decode_har_content_text(content) {
                    extract_batchexecute_response(
                        &res_text,
                        &mut turns_by_conv,
                        &mut titles_by_conv,
                    );
                }
            }
        } else if url.contains("/v1/processSession") {
            process_session_count += 1;
            if let Some(http_headers) = extract_query_param(url, "$httpHeaders") {
                for line in http_headers.lines() {
                    let trimmed = line.trim();
                    if let Some(val) = trimmed.strip_prefix("X-Goog-Api-Key:") {
                        let k = val.trim();
                        if !k.is_empty() {
                            cfg.api_key = k.to_string();
                        }
                    } else if let Some(val) = trimmed.strip_prefix("X-Goog-AuthUser:") {
                        if let Ok(u) = val.trim().parse::<i64>() {
                            detected_authuser = Some(u);
                        }
                    }
                }
            }
        }
    }

    if let Some(u) = detected_authuser {
        cfg.authuser = u;
    }
    if let Some(ref bl) = detected_bl {
        cfg.build_label = bl.clone();
    }
    if let Some(first_model) = models_set.iter().next() {
        cfg.default_model = first_model.clone();
    }
    for turn in &mut turns_by_conv {
        if turn.title.is_none() {
            if let Some(t) = titles_by_conv.get(&turn.conversation_id) {
                turn.title = Some(t.clone());
            }
        }
        if turn.model.is_none() && !cfg.default_model.is_empty() {
            turn.model = Some(cfg.default_model.clone());
        }
    }

    let summary = HarImportSummary {
        entries_total: entries.len(),
        batchexecute_count,
        process_session_count,
        authuser: detected_authuser,
        at_token_present: !cfg.at_token.is_empty(),
        api_key_present: !cfg.api_key.is_empty(),
        cookie_present: !cfg.cookie.is_empty(),
        build_label: detected_bl,
        models_detected: models_set.into_iter().collect(),
        rpcids_seen: rpcids_set.into_iter().collect(),
        captured_turns: turns_by_conv,
        seeded_task_ids: Vec::new(),
    };

    Ok((cfg, summary))
}

fn is_gemini_origin(url: &str) -> bool {
    let rest = match url.strip_prefix("https://") {
        Some(r) => r,
        None => return false,
    };
    let host = rest
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    host == "gemini.google.com" || host == "geminiweb-pa.clients6.google.com"
}

fn decode_har_content_text(content: &Value) -> Option<String> {
    let text = content.get("text").and_then(Value::as_str)?;
    let encoding = content
        .get("encoding")
        .and_then(Value::as_str)
        .unwrap_or("");
    if encoding.eq_ignore_ascii_case("base64") {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        Some(text.to_string())
    }
}

fn extract_cookies_and_headers(
    req: &Value,
    cfg: &mut GeminiConfig,
    replaced_cookie: &mut bool,
    detected_authuser: &mut Option<i64>,
) {
    if let Some(cookies) = req.get("cookies").and_then(Value::as_array) {
        if !cookies.is_empty() && !*replaced_cookie {
            let pairs: Vec<String> = cookies
                .iter()
                .filter_map(|c| {
                    let name = c.get("name").and_then(Value::as_str)?;
                    let value = c.get("value").and_then(Value::as_str)?;
                    Some(format!("{name}={value}"))
                })
                .collect();
            if !pairs.is_empty() {
                cfg.cookie = pairs.join("; ");
                *replaced_cookie = true;
            }
        }
    }
    if let Some(headers) = req.get("headers").and_then(Value::as_array) {
        for h in headers {
            let name = h.get("name").and_then(Value::as_str).unwrap_or("");
            let value = h.get("value").and_then(Value::as_str).unwrap_or("");
            if name.eq_ignore_ascii_case("cookie") && !value.trim().is_empty() {
                cfg.cookie = value.trim().to_string();
                *replaced_cookie = true;
            } else if name.eq_ignore_ascii_case("x-goog-authuser") {
                if let Ok(u) = value.trim().parse::<i64>() {
                    *detected_authuser = Some(u);
                }
            } else if name.eq_ignore_ascii_case("x-goog-api-key") && !value.trim().is_empty() {
                cfg.api_key = value.trim().to_string();
            }
        }
    }
    if !cfg.cookie.is_empty() {
        if let Some(sid) = extract_sapisid_from_cookie(&cfg.cookie) {
            cfg.sapisid = sid;
        }
    }
}

fn extract_authuser_from_path(url: &str) -> Option<i64> {
    let idx = url.find("/u/")?;
    let rest = &url[idx + 3..];
    let seg = rest.split('/').next()?;
    seg.parse::<i64>().ok()
}

pub fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split('?').nth(1)?;
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        let k = parts.next().unwrap_or("");
        let v = parts.next().unwrap_or("");
        if percent_decode(k) == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn extract_form_param(body: &str, key: &str) -> Option<String> {
    for pair in body.split('&') {
        let mut parts = pair.splitn(2, '=');
        let k = parts.next().unwrap_or("");
        let v = parts.next().unwrap_or("");
        if percent_decode(k) == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn extract_models_from_freq(post_text: &str, models_set: &mut BTreeSet<String>) {
    let freq_raw = match extract_form_param(post_text, "f.req") {
        Some(v) => v,
        None => return,
    };
    let parsed: Value = match serde_json::from_str(&freq_raw) {
        Ok(v) => v,
        Err(_) => return,
    };
    if let Some(outer) = parsed.as_array() {
        for batch in outer {
            if let Some(items) = batch.as_array() {
                for item in items {
                    let rpcid = item.get(0).and_then(Value::as_str).unwrap_or("");
                    let payload_str = item.get(1).and_then(Value::as_str).unwrap_or("");
                    if rpcid == "sJBwce" {
                        if let Ok(inner) = serde_json::from_str::<Value>(payload_str) {
                            if let Some(arr) = inner.get(2).and_then(Value::as_array) {
                                for m in arr.iter().filter_map(Value::as_str) {
                                    if !m.trim().is_empty() {
                                        models_set.insert(m.trim().to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Parses `batchexecute` `wrb.fr` envelopes and extracts conversation turns (`hNvQHb`) and titles (`mXV10b`).
pub fn extract_batchexecute_response(
    res_text: &str,
    turns: &mut Vec<ConversationTurn>,
    titles: &mut std::collections::HashMap<String, String>,
) {
    for line in res_text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('[') {
            continue;
        }
        let arr: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let packets = match arr.as_array() {
            Some(a) => a,
            None => continue,
        };
        for pkt in packets {
            let tag = pkt.get(0).and_then(Value::as_str).unwrap_or("");
            let rpcid = pkt.get(1).and_then(Value::as_str).unwrap_or("");
            let inner_str = match pkt.get(2).and_then(Value::as_str) {
                Some(s) => s,
                None => continue,
            };
            if tag != "wrb.fr" {
                continue;
            }
            let inner: Value = match serde_json::from_str(inner_str) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if rpcid == "hNvQHb" {
                parse_hnvqhb_turns(&inner, turns);
            } else if rpcid == "mXV10b" {
                if let Some(first) = inner.get(0).and_then(Value::as_array) {
                    if let (Some(cid), Some(title)) = (
                        first.first().and_then(Value::as_str),
                        first.get(1).and_then(Value::as_str),
                    ) {
                        if !cid.is_empty() && !title.is_empty() {
                            titles.insert(cid.to_string(), title.to_string());
                        }
                    }
                }
            }
        }
    }
}

/// Extracts turns from `hNvQHb` payload structure.
pub fn parse_hnvqhb_turns(inner: &Value, out: &mut Vec<ConversationTurn>) {
    let list = match inner.get(0).and_then(Value::as_array) {
        Some(a) => a,
        None => return,
    };
    for turn_val in list {
        let ids = turn_val.get(0).and_then(Value::as_array);
        let conv_id = ids
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if conv_id.is_empty() {
            continue;
        }
        let resp_id = ids
            .and_then(|a| a.get(1))
            .and_then(Value::as_str)
            .map(str::to_string);
        let prompt = turn_val
            .get(2)
            .and_then(|v| v.get(0))
            .and_then(|v| v.get(0))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let candidate = turn_val
            .get(3)
            .and_then(|v| v.get(0))
            .and_then(|v| v.get(0))
            .and_then(Value::as_array);
        let candidate_id = candidate
            .and_then(|c| c.first())
            .and_then(Value::as_str)
            .map(str::to_string);
        let response_text = candidate
            .and_then(|c| c.get(1))
            .and_then(|v| v.get(0))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        if !prompt.is_empty() || !response_text.is_empty() {
            let exists = out.iter().any(|t| {
                t.conversation_id == conv_id
                    && t.response_id == resp_id
                    && t.prompt == prompt
                    && t.response_text == response_text
            });
            if !exists {
                out.push(ConversationTurn {
                    conversation_id: conv_id,
                    response_id: resp_id,
                    candidate_id,
                    prompt,
                    response_text,
                    title: None,
                    model: None,
                });
            }
        }
    }
}

/// Decodes `application/x-www-form-urlencoded` percent-encoded strings cleanly.
pub fn percent_decode(input: &str) -> String {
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
                    out.push(b'%');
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
