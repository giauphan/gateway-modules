//! HAR Capture Parser for `gemini.google.com.har`.
//!
//! Extracts Gemini Web session metadata (`authuser`, `at` token, `bl` build label,
//! `X-Goog-Api-Key`, cookies/SAPISID), `WIZ_global_data`, `batchexecute` RPCs, and conversation turns.

use crate::domain::{
    extract_sapisid_from_cookie, ConversationTurn, DomainError, GeminiConfig, HarImportSummary,
};
use crate::wire::{extract_form_param, for_each_wrb_packet};
pub use crate::wire::{extract_query_param, percent_decode};
use base64::Engine as _;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

const MAX_HAR_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Parses a HAR file from disk and extracts a `GeminiConfig` patch + `HarImportSummary`.
pub fn parse_har_file(
    path: &Path,
    base_cfg: &GeminiConfig,
) -> Result<(GeminiConfig, HarImportSummary), DomainError> {
    if path.as_os_str().is_empty() {
        return Err(DomainError::Validation(
            "HAR file path cannot be empty".to_string(),
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(DomainError::Validation(
            "HAR path must not contain '..' traversal segments".to_string(),
        ));
    }
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("har") || e.eq_ignore_ascii_case("json"));
    if !ext_ok {
        return Err(DomainError::Validation(format!(
            "HAR path '{}' must have a .har or .json extension",
            path.display()
        )));
    }
    let sym_meta = std::fs::symlink_metadata(path).map_err(|e| {
        DomainError::Validation(format!(
            "Failed to inspect HAR file '{}': {e}",
            path.display()
        ))
    })?;
    if sym_meta.file_type().is_symlink() {
        return Err(DomainError::Validation(format!(
            "HAR path '{}' must not be a symlink",
            path.display()
        )));
    }
    if !sym_meta.is_file() {
        return Err(DomainError::Validation(format!(
            "HAR path '{}' is not a regular file",
            path.display()
        )));
    }
    if sym_meta.len() > MAX_HAR_FILE_BYTES {
        return Err(DomainError::Validation(format!(
            "HAR file '{}' exceeds 128 MiB safety limit",
            path.display()
        )));
    }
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

    let mut acc = HarAccumulator::new(base_cfg.clone());
    for entry in entries {
        acc.process_entry(entry);
    }
    Ok(acc.finalize(entries.len()))
}

struct CookieSlot {
    name: String,
    value: String,
    from_primary_origin: bool,
}

struct HarAccumulator {
    cfg: GeminiConfig,
    cookie_jar: Vec<CookieSlot>,
    raw_fallback_cookie: Option<String>,
    batchexecute_count: usize,
    process_session_count: usize,
    detected_authuser: Option<i64>,
    secondary_authuser: Option<i64>,
    saw_root_gemini_path: bool,
    detected_bl: Option<String>,
    rpcids_set: BTreeSet<String>,
    models_ordered: Vec<String>,
    turns: Vec<ConversationTurn>,
    titles: HashMap<String, String>,
}

impl HarAccumulator {
    fn new(cfg: GeminiConfig) -> Self {
        Self {
            cfg,
            cookie_jar: Vec::new(),
            raw_fallback_cookie: None,
            batchexecute_count: 0,
            process_session_count: 0,
            detected_authuser: None,
            secondary_authuser: None,
            saw_root_gemini_path: false,
            detected_bl: None,
            rpcids_set: BTreeSet::new(),
            models_ordered: Vec::new(),
            turns: Vec::new(),
            titles: HashMap::new(),
        }
    }

    fn process_entry(&mut self, entry: &Value) {
        let Some(req) = entry.get("request") else {
            return;
        };
        let url = req.get("url").and_then(Value::as_str).unwrap_or("");
        let Some(host) = extract_gemini_host(url) else {
            if self.secondary_authuser.is_none() && is_google_clients6_host(url) {
                self.secondary_authuser = extract_authuser_header(req);
            }
            return;
        };
        let is_primary = host == "gemini.google.com";
        if is_primary {
            if self.detected_authuser.is_none() {
                self.detected_authuser = extract_authuser_from_path(url);
            }
            if is_root_gemini_app_path(url) {
                self.saw_root_gemini_path = true;
            }
        }
        self.extract_cookies_and_headers(req, is_primary);

        if url.contains("/_/BardChatUi/data/batchexecute") {
            self.process_batchexecute(url, req, entry);
        } else if url.contains("/v1/processSession") {
            self.process_session(url);
        } else if is_primary {
            self.process_html_wiz_data(entry);
        }
    }

    fn extract_cookies_and_headers(&mut self, req: &Value, is_primary: bool) {
        if let Some(cookie_str) = join_har_cookies(req) {
            self.merge_cookie_header(&cookie_str, is_primary);
        }
        let Some(headers) = req.get("headers").and_then(Value::as_array) else {
            return;
        };
        let mut h2_cookie_parts: Vec<String> = Vec::new();
        for h in headers {
            let name = h.get("name").and_then(Value::as_str).unwrap_or("");
            let value = sanitize_header_val(h.get("value").and_then(Value::as_str).unwrap_or(""));
            if value.is_empty() {
                continue;
            }
            if name.eq_ignore_ascii_case("cookie") {
                let cleaned = value.trim_end_matches(';').trim();
                if !cleaned.is_empty() {
                    h2_cookie_parts.push(cleaned.to_string());
                }
            } else if name.eq_ignore_ascii_case("x-goog-authuser") {
                if let Ok(u) = value.parse::<i64>() {
                    self.detected_authuser = Some(u);
                }
            } else if name.eq_ignore_ascii_case("x-goog-api-key") {
                self.cfg.api_key = value;
            }
        }
        if !h2_cookie_parts.is_empty() {
            let coalesced = h2_cookie_parts.join("; ");
            self.merge_cookie_header(&coalesced, is_primary);
        }
    }

    fn merge_cookie_header(&mut self, cookie_header: &str, is_primary: bool) {
        let mut parsed_any = false;
        for part in cookie_header.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
                continue;
            };
            let k = raw_k.trim();
            let v = raw_v.trim();
            if k.is_empty() || v.is_empty() {
                continue;
            }
            parsed_any = true;
            if let Some(existing) = self.cookie_jar.iter_mut().find(|slot| slot.name == k) {
                // Never allow secondary origins (e.g. clients6.google.com) to clobber
                // auth/session cookies captured from gemini.google.com.
                if is_primary || (!existing.from_primary_origin && !is_google_auth_cookie(k)) {
                    existing.value = v.to_string();
                    if is_primary {
                        existing.from_primary_origin = true;
                    }
                }
            } else {
                self.cookie_jar.push(CookieSlot {
                    name: k.to_string(),
                    value: v.to_string(),
                    from_primary_origin: is_primary,
                });
            }
        }
        if !parsed_any && self.cookie_jar.is_empty() && !cookie_header.trim().is_empty() {
            self.raw_fallback_cookie = Some(cookie_header.trim().to_string());
        }
    }

    fn process_html_wiz_data(&mut self, entry: &Value) {
        let Some(res_text) = entry
            .get("response")
            .and_then(|r| r.get("content"))
            .and_then(decode_har_content_text)
        else {
            return;
        };
        let Some(wiz_idx) = res_text.find("WIZ_global_data") else {
            return;
        };
        let wiz_slice = &res_text[wiz_idx..];
        if let Some(at) = extract_wiz_json_string(wiz_slice, "SNlM0e")
            .map(|s| sanitize_header_val(&s))
            .filter(|s| !s.is_empty())
        {
            if self.cfg.at_token.is_empty() {
                self.cfg.at_token = at;
            }
        }
        if self.detected_bl.is_none() {
            self.detected_bl = extract_wiz_json_string(wiz_slice, "cfb2h")
                .map(|s| sanitize_header_val(&s))
                .filter(|s| !s.is_empty());
        }
    }

    fn process_batchexecute(&mut self, url: &str, req: &Value, entry: &Value) {
        self.batchexecute_count += 1;
        if self.detected_authuser.is_none() {
            self.detected_authuser = extract_authuser_from_path(url);
        }
        if self.detected_bl.is_none() {
            self.detected_bl = extract_query_param(url, "bl")
                .map(|s| sanitize_header_val(&s))
                .filter(|s| !s.is_empty());
        }
        if let Some(rpc_param) = extract_query_param(url, "rpcids") {
            for r in rpc_param
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.rpcids_set.insert(r.to_string());
            }
        }
        if let Some(post_text) = req
            .get("postData")
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
        {
            if let Some(at) = extract_form_param(post_text, "at")
                .map(|s| sanitize_header_val(&s))
                .filter(|s| !s.is_empty())
            {
                self.cfg.at_token = at;
            }
            extract_models_from_freq(post_text, &mut self.models_ordered);
        }
        if let Some(res_text) = entry
            .get("response")
            .and_then(|r| r.get("content"))
            .and_then(decode_har_content_text)
        {
            extract_batchexecute_response(&res_text, &mut self.turns, &mut self.titles);
        }
    }

    fn process_session(&mut self, url: &str) {
        self.process_session_count += 1;
        let Some(http_headers) = extract_query_param_ci(url, "$httpHeaders") else {
            return;
        };
        for line in http_headers.lines().map(str::trim) {
            let Some((raw_name, raw_val)) = line.split_once(':') else {
                continue;
            };
            let name = raw_name.trim();
            if name.eq_ignore_ascii_case("x-goog-api-key") {
                let k = sanitize_header_val(raw_val);
                if !k.is_empty() {
                    self.cfg.api_key = k;
                }
            } else if name.eq_ignore_ascii_case("x-goog-authuser") {
                if let Ok(u) = raw_val.trim().parse::<i64>() {
                    self.detected_authuser = Some(u);
                }
            }
        }
    }

    fn finalize(mut self, entries_total: usize) -> (GeminiConfig, HarImportSummary) {
        if !self.cookie_jar.is_empty() {
            let pairs: Vec<String> = self
                .cookie_jar
                .iter()
                .map(|slot| format!("{}={}", slot.name, slot.value))
                .collect();
            self.cfg.cookie = pairs.join("; ");
            self.cfg.sapisid = extract_sapisid_from_cookie(&self.cfg.cookie).unwrap_or_default();
        } else if let Some(raw_cookie) = self.raw_fallback_cookie {
            self.cfg.cookie = raw_cookie;
            self.cfg.sapisid = extract_sapisid_from_cookie(&self.cfg.cookie).unwrap_or_default();
        }

        if self.detected_authuser.is_none() {
            if let Some(u) = self.secondary_authuser {
                self.detected_authuser = Some(u);
            } else if self.saw_root_gemini_path {
                self.detected_authuser = Some(0);
            }
        }
        if let Some(u) = self.detected_authuser {
            self.cfg.authuser = u;
        }
        if let Some(ref bl) = self.detected_bl {
            self.cfg.build_label = bl.clone();
        }
        if let Some(first_model) = self.models_ordered.first() {
            self.cfg.default_model = first_model.clone();
        }
        for turn in &mut self.turns {
            if turn.title.is_none() {
                turn.title = self.titles.get(&turn.conversation_id).cloned();
            }
            if turn.model.is_none() && !self.cfg.default_model.is_empty() {
                turn.model = Some(self.cfg.default_model.clone());
            }
        }
        let summary = HarImportSummary {
            entries_total,
            batchexecute_count: self.batchexecute_count,
            process_session_count: self.process_session_count,
            authuser: self.detected_authuser,
            at_token_present: !self.cfg.at_token.is_empty(),
            api_key_present: !self.cfg.api_key.is_empty(),
            cookie_present: !self.cfg.cookie.is_empty(),
            build_label: self.detected_bl,
            models_detected: self.models_ordered,
            rpcids_seen: self.rpcids_set.into_iter().collect(),
            captured_turns: self.turns,
            seeded_task_ids: Vec::new(),
        };
        (self.cfg, summary)
    }
}

fn is_google_auth_cookie(name: &str) -> bool {
    name.starts_with("__Secure-1PSID")
        || name.starts_with("__Secure-3PSID")
        || matches!(
            name,
            "SAPISID"
                | "__Secure-1PAPISID"
                | "__Secure-3PAPISID"
                | "SID"
                | "HSID"
                | "SSID"
                | "APISID"
        )
}

fn extract_query_param_ci(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    let query_no_frag = query.split('#').next().unwrap_or(query);
    for pair in query_no_frag.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k).eq_ignore_ascii_case(key) {
            return Some(percent_decode(v));
        }
    }
    None
}

fn extract_wiz_json_string(wiz_slice: &str, key: &str) -> Option<String> {
    let quoted_key = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = wiz_slice[search_from..].find(&quoted_key) {
        let after_key_idx = search_from + rel + quoted_key.len();
        let after_key = wiz_slice[after_key_idx..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let val_start = after_colon.trim_start();
            if val_start.starts_with('"') {
                let mut stream =
                    serde_json::Deserializer::from_str(val_start).into_iter::<String>();
                if let Some(Ok(parsed)) = stream.next() {
                    return Some(parsed);
                }
            }
        }
        search_from = after_key_idx;
    }
    None
}

fn sanitize_header_val(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect::<String>()
        .trim()
        .to_string()
}

fn join_har_cookies(req: &Value) -> Option<String> {
    let cookies = req.get("cookies")?.as_array()?;
    let pairs: Vec<String> = cookies
        .iter()
        .filter_map(|c| {
            let name = sanitize_header_val(c.get("name")?.as_str()?);
            let value = sanitize_header_val(c.get("value")?.as_str()?);
            (!name.is_empty() && !value.is_empty()).then(|| format!("{name}={value}"))
        })
        .collect();
    (!pairs.is_empty()).then(|| pairs.join("; "))
}

fn extract_https_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if authority.contains('@') {
        return None;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn extract_gemini_host(url: &str) -> Option<String> {
    let host = extract_https_host(url)?;
    if host == "gemini.google.com" || host == "geminiweb-pa.clients6.google.com" {
        Some(host)
    } else {
        None
    }
}

fn is_google_clients6_host(url: &str) -> bool {
    extract_https_host(url).is_some_and(|h| h.ends_with(".clients6.google.com"))
}

fn extract_authuser_header(req: &Value) -> Option<i64> {
    let headers = req.get("headers")?.as_array()?;
    for h in headers {
        let name = h.get("name").and_then(Value::as_str).unwrap_or("");
        if name.eq_ignore_ascii_case("x-goog-authuser") {
            let value = sanitize_header_val(h.get("value").and_then(Value::as_str).unwrap_or(""));
            if let Ok(u) = value.parse::<i64>() {
                return Some(u);
            }
        }
    }
    None
}

fn is_root_gemini_app_path(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let Some((_, after_host)) = rest.split_once('/') else {
        return false;
    };
    let path = after_host.split(['?', '#']).next().unwrap_or("");
    path.starts_with("_/BardChatUi/") || path == "app" || path.starts_with("app/")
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

fn extract_authuser_from_path(url: &str) -> Option<i64> {
    let (_, rest) = url.split_once("/u/")?;
    rest.split(['/', '?', '#']).next()?.parse::<i64>().ok()
}

fn extract_models_from_freq(post_text: &str, models: &mut Vec<String>) {
    let Some(freq_raw) = extract_form_param(post_text, "f.req") else {
        return;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&freq_raw) else {
        return;
    };
    let Some(outer) = parsed.as_array() else {
        return;
    };
    for item in outer.iter().filter_map(Value::as_array).flatten() {
        extract_models_from_batch_item(item, models);
    }
}

fn extract_models_from_batch_item(item: &Value, models: &mut Vec<String>) {
    if item.get(0).and_then(Value::as_str) != Some("sJBwce") {
        return;
    }
    let Some(payload_str) = item.get(1).and_then(Value::as_str) else {
        return;
    };
    let Ok(inner) = serde_json::from_str::<Value>(payload_str) else {
        return;
    };
    let Some(arr) = inner.get(2).and_then(Value::as_array) else {
        return;
    };
    for m in arr.iter().filter_map(Value::as_str).map(str::trim) {
        if !m.is_empty() && !models.iter().any(|existing| existing == m) {
            models.push(m.to_string());
        }
    }
}

/// Parses `batchexecute` `wrb.fr` envelopes and extracts conversation turns (`hNvQHb`) and titles (`mXV10b`).
pub fn extract_batchexecute_response(
    res_text: &str,
    turns: &mut Vec<ConversationTurn>,
    titles: &mut HashMap<String, String>,
) {
    for_each_wrb_packet(res_text, |rpcid, inner| match rpcid {
        "hNvQHb" => parse_hnvqhb_turns(&inner, turns),
        "mXV10b" => extract_mxv10b_title(&inner, titles),
        _ => {}
    });
}

fn extract_mxv10b_title(inner: &Value, titles: &mut HashMap<String, String>) {
    let Some(first) = inner.get(0).and_then(Value::as_array) else {
        return;
    };
    let cid = first.first().and_then(Value::as_str).unwrap_or("");
    let title = first.get(1).and_then(Value::as_str).unwrap_or("");
    if !cid.is_empty() && !title.is_empty() {
        titles.insert(cid.to_string(), title.to_string());
    }
}

/// Extracts turns from `hNvQHb` payload structure.
pub fn parse_hnvqhb_turns(inner: &Value, out: &mut Vec<ConversationTurn>) {
    let Some(list) = inner.get(0).and_then(Value::as_array) else {
        return;
    };
    for turn_val in list {
        let Some(turn) = decode_single_hnvqhb_turn(turn_val) else {
            continue;
        };
        let duplicate = out.iter().any(|t| {
            t.conversation_id == turn.conversation_id
                && t.response_id == turn.response_id
                && t.prompt == turn.prompt
                && t.response_text == turn.response_text
        });
        if !duplicate {
            out.push(turn);
        }
    }
}

fn decode_single_hnvqhb_turn(turn_val: &Value) -> Option<ConversationTurn> {
    let ids = turn_val.get(0).and_then(Value::as_array)?;
    let conv_id = ids.first().and_then(Value::as_str).unwrap_or("").trim();
    if conv_id.is_empty() {
        return None;
    }
    let resp_id = ids
        .get(1)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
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
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let response_text = candidate
        .and_then(|c| c.get(1))
        .and_then(|v| v.get(0))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if prompt.is_empty() && response_text.is_empty() {
        return None;
    }
    Some(ConversationTurn {
        conversation_id: conv_id.to_string(),
        response_id: resp_id,
        candidate_id,
        prompt,
        response_text,
        title: None,
        model: None,
    })
}
