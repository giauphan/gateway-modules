//! Infrastructure Adapter: Live Gemini Web HTTP Client (`batchexecute` + `processSession`).

use crate::domain::{
    compute_sapisidhash, extract_sapisid_from_cookie, validate_upstream_url, ChatReply,
    ConversationSummary, ConversationTurn, DomainError, GeminiConfig,
};
use crate::har::parse_hnvqhb_turns;
use crate::ports::GeminiClientPort;
use base64::Engine as _;
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Live `ureq`-based Gemini Web client.
#[derive(Default)]
pub struct LiveGeminiClient;

impl LiveGeminiClient {
    pub fn new() -> Self {
        Self
    }

    fn build_agent(timeout_secs: u64) -> ureq::Agent {
        let secs = timeout_secs.clamp(5, 120);
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(secs)))
            .build()
            .into()
    }

    fn auth_header(cfg: &GeminiConfig, origin: &str) -> Option<String> {
        let sid = if !cfg.sapisid.trim().is_empty() {
            Some(cfg.sapisid.trim().to_string())
        } else {
            extract_sapisid_from_cookie(&cfg.cookie)
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        sid.and_then(|s| compute_sapisidhash(&s, origin, ts))
    }

    fn call_batchexecute(
        &self,
        cfg: &GeminiConfig,
        rpcid: &str,
        payload_json: &str,
    ) -> Result<Value, DomainError> {
        if cfg.cookie.trim().is_empty() {
            return Err(DomainError::Validation(
                "Gemini Web session cookie is not configured. Import a HAR or configure 'cookie'."
                    .to_string(),
            ));
        }
        let base_url = validate_upstream_url(&cfg.base_url)?;
        let origin = base_url.trim_end_matches('/');
        let url = format!(
            "{origin}/u/{}/_/BardChatUi/data/batchexecute?rpcids={rpcid}&bl={}&hl=en&_reqid=100001&rt=c",
            cfg.authuser,
            url_encode(&cfg.build_label)
        );
        let freq = json!([[[rpcid, payload_json, Value::Null, "generic"]]]).to_string();
        let mut form = format!("f.req={}", url_encode(&freq));
        if !cfg.at_token.trim().is_empty() {
            form.push_str("&at=");
            form.push_str(&url_encode(cfg.at_token.trim()));
        }
        form.push('&');

        let agent = Self::build_agent(cfg.timeout_secs);
        let mut req = agent
            .post(&url)
            .header(
                "content-type",
                "application/x-www-form-urlencoded;charset=UTF-8",
            )
            .header("origin", origin)
            .header("referer", &format!("{origin}/"))
            .header("cookie", cfg.cookie.trim())
            .header("x-goog-authuser", &cfg.authuser.to_string());
        if let Some(auth) = Self::auth_header(cfg, origin) {
            req = req.header("authorization", &auth);
        }

        let mut resp = req
            .send(form.as_bytes())
            .map_err(|e| DomainError::Upstream(format!("batchexecute '{rpcid}' failed: {e}")))?;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| DomainError::Upstream(format!("Failed reading batchexecute body: {e}")))?;

        extract_wrb_json(&text, rpcid).ok_or_else(|| {
            DomainError::Upstream(format!(
                "No valid wrb.fr payload returned for rpcid '{rpcid}' (session may be expired)"
            ))
        })
    }
}

impl GeminiClientPort for LiveGeminiClient {
    fn send_prompt(
        &self,
        cfg: &GeminiConfig,
        prompt: &str,
        model: &str,
        _conversation_id: Option<&str>,
    ) -> Result<ChatReply, DomainError> {
        let trimmed = prompt.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation(
                "Prompt cannot be empty".to_string(),
            ));
        }
        if cfg.cookie.trim().is_empty() {
            return Err(DomainError::Validation(
                "Gemini Web session cookie is not configured. Import a HAR or configure 'cookie'."
                    .to_string(),
            ));
        }

        let ps_url = validate_upstream_url(&cfg.process_session_url)?;
        let origin = validate_upstream_url(&cfg.base_url)?;
        let origin_clean = origin.trim_end_matches('/');
        let agent = Self::build_agent(cfg.timeout_secs);
        let rid = 81835u64;

        // Step 1: WebChannel handshake (count=0)
        let handshake_url = format!(
            "{ps_url}?VER=8&authuser={}&RID={rid}&CVER=22&X-HTTP-Session-Id=gsessionid&t=1",
            cfg.authuser
        );
        let mut hs_req = agent
            .post(&handshake_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("origin", origin_clean)
            .header("referer", &format!("{origin_clean}/"))
            .header("cookie", cfg.cookie.trim())
            .header("x-goog-authuser", &cfg.authuser.to_string());
        if !cfg.api_key.trim().is_empty() {
            hs_req = hs_req.header("x-goog-api-key", cfg.api_key.trim());
        }
        if let Some(auth) = Self::auth_header(cfg, origin_clean) {
            hs_req = hs_req.header("authorization", &auth);
        }

        let mut hs_resp = hs_req
            .send("count=0".as_bytes())
            .map_err(|e| DomainError::Upstream(format!("processSession handshake failed: {e}")))?;
        let gsessionid = hs_resp
            .headers()
            .get("x-http-session-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let hs_body = hs_resp
            .body_mut()
            .read_to_string()
            .map_err(|e| DomainError::Upstream(format!("Failed reading handshake body: {e}")))?;
        let sid = parse_webchannel_sid(&hs_body).ok_or_else(|| {
            DomainError::Upstream(
                "processSession handshake did not return a WebChannel SID".to_string(),
            )
        })?;

        // Step 2: Send prompt protobuf frame (ofs=0)
        let frame_bytes = encode_prompt_frame(trimmed);
        let frame_b64 = base64::engine::general_purpose::STANDARD.encode(frame_bytes);
        let send_url = format!(
            "{ps_url}?VER=8&authuser={}&gsessionid={}&SID={}&RID={}&AID=0&t=1",
            cfg.authuser,
            url_encode(&gsessionid),
            url_encode(&sid),
            rid + 1
        );
        let send_body = format!("count=1&ofs=0&req0___data__={}", url_encode(&frame_b64));
        let mut send_req = agent
            .post(&send_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("origin", origin_clean)
            .header("referer", &format!("{origin_clean}/"))
            .header("cookie", cfg.cookie.trim())
            .header("x-goog-authuser", &cfg.authuser.to_string());
        if let Some(auth) = Self::auth_header(cfg, origin_clean) {
            send_req = send_req.header("authorization", &auth);
        }
        send_req.send(send_body.as_bytes()).map_err(|e| {
            DomainError::Upstream(format!("processSession prompt send failed: {e}"))
        })?;

        // Step 3: Poll WebChannel stream (GET)
        let poll_url = format!(
            "{ps_url}?gsessionid={}&VER=8&authuser={}&RID=rpc&SID={}&AID=0&CI=0&TYPE=xmlhttp&t=1",
            url_encode(&gsessionid),
            cfg.authuser,
            url_encode(&sid)
        );
        let mut poll_req = agent
            .get(&poll_url)
            .header("origin", origin_clean)
            .header("referer", &format!("{origin_clean}/"))
            .header("cookie", cfg.cookie.trim())
            .header("x-goog-authuser", &cfg.authuser.to_string());
        if let Some(auth) = Self::auth_header(cfg, origin_clean) {
            poll_req = poll_req.header("authorization", &auth);
        }
        let mut poll_resp = poll_req.call().map_err(|e| {
            DomainError::Upstream(format!("processSession stream read failed: {e}"))
        })?;
        let stream_body = poll_resp
            .body_mut()
            .read_to_string()
            .map_err(|e| DomainError::Upstream(format!("Failed reading stream body: {e}")))?;

        let decoded = decode_process_session_response(&stream_body, model);
        if decoded.text.is_empty() {
            return Err(DomainError::Upstream(
                "Gemini Web stream completed without a text response".to_string(),
            ));
        }
        Ok(decoded)
    }

    fn list_conversations(
        &self,
        cfg: &GeminiConfig,
        limit: usize,
    ) -> Result<Vec<ConversationSummary>, DomainError> {
        let capped = limit.clamp(1, 100);
        let payload = format!("[{capped},null,[null,null,1,null,null,null,null,null,null,1]]");
        let inner = self.call_batchexecute(cfg, "MaZiqc", &payload)?;
        let mut out = Vec::new();
        if let Some(items) = inner.get(2).and_then(Value::as_array) {
            for item in items {
                let cid = item.get(0).and_then(Value::as_str).unwrap_or("");
                if cid.is_empty() {
                    continue;
                }
                let title = item
                    .get(1)
                    .and_then(Value::as_str)
                    .unwrap_or("Untitled Conversation")
                    .to_string();
                let snippet = item.get(2).and_then(Value::as_str).map(str::to_string);
                out.push(ConversationSummary {
                    conversation_id: cid.to_string(),
                    title,
                    snippet,
                    updated_at: None,
                });
            }
        }
        Ok(out)
    }

    fn get_conversation(
        &self,
        cfg: &GeminiConfig,
        conversation_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationTurn>, DomainError> {
        let cid = conversation_id.trim();
        if cid.is_empty() {
            return Err(DomainError::Validation(
                "conversation_id cannot be empty".to_string(),
            ));
        }
        let capped = limit.clamp(1, 100);
        let payload =
            json!([cid, capped, Value::Null, 1, [1], [4, 12], Value::Null, 1]).to_string();
        let inner = self.call_batchexecute(cfg, "hNvQHb", &payload)?;
        let mut turns = Vec::new();
        parse_hnvqhb_turns(&inner, &mut turns);
        Ok(turns)
    }
}

fn extract_wrb_json(raw: &str, expected_rpcid: &str) -> Option<Value> {
    for line in raw.lines() {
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
            if pkt.get(0).and_then(Value::as_str) == Some("wrb.fr")
                && pkt.get(1).and_then(Value::as_str) == Some(expected_rpcid)
            {
                if let Some(inner_str) = pkt.get(2).and_then(Value::as_str) {
                    if let Ok(parsed) = serde_json::from_str::<Value>(inner_str) {
                        return Some(parsed);
                    }
                }
            }
        }
    }
    None
}

fn parse_webchannel_sid(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('[') {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(sid) = val
                .get(0)
                .and_then(|v| v.get(1))
                .and_then(|v| v.get(1))
                .and_then(Value::as_str)
            {
                return Some(sid.to_string());
            }
        }
    }
    None
}

/// Encodes a prompt string into the `processSession` protobuf wire message (`field 2 -> field 9 -> field 1`).
pub fn encode_prompt_frame(prompt: &str) -> Vec<u8> {
    let prompt_bytes = prompt.as_bytes();
    let mut inner = Vec::with_capacity(prompt_bytes.len() + 4);
    inner.push(0x0a);
    push_varint(&mut inner, prompt_bytes.len());
    inner.extend_from_slice(prompt_bytes);

    let mut wrapper = Vec::with_capacity(inner.len() + 4);
    wrapper.push(0x4a);
    push_varint(&mut wrapper, inner.len());
    wrapper.extend_from_slice(&inner);

    let mut outer = Vec::with_capacity(wrapper.len() + 6);
    outer.push(0x08);
    outer.push(0x01);
    outer.push(0x12);
    push_varint(&mut outer, wrapper.len());
    outer.extend_from_slice(&wrapper);
    outer
}

fn push_varint(buf: &mut Vec<u8>, mut val: usize) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

/// Extracts `conversation_id`, `response_id`, `candidate_id`, and readable text from WebChannel chunks.
pub fn decode_process_session_response(stream_body: &str, model: &str) -> ChatReply {
    let mut conversation_id: Option<String> = None;
    let mut response_id: Option<String> = None;
    let mut candidate_id: Option<String> = None;
    let mut best_text = String::new();

    for token in stream_body.split("[[") {
        let chunk = format!("[[{token}");
        let end = match chunk.find("]]]") {
            Some(pos) => pos + 3,
            None => continue,
        };
        let slice = &chunk[..end];
        let val: Value = match serde_json::from_str(slice) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let b64 = match val
            .get(0)
            .and_then(|v| v.get(1))
            .and_then(|v| v.get(0))
            .and_then(Value::as_str)
        {
            Some(s) if s != "noop" => s,
            _ => continue,
        };
        let raw = match base64::engine::general_purpose::STANDARD.decode(b64) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let ascii = String::from_utf8_lossy(&raw);
        for word in ascii.split(|c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
            let w = word.trim();
            if w.starts_with("c_") && w.len() > 8 && conversation_id.is_none() {
                conversation_id = Some(w.to_string());
            } else if w.starts_with("r_") && w.len() > 8 && response_id.is_none() {
                response_id = Some(w.to_string());
            } else if w.starts_with("rc_") && w.len() > 8 && candidate_id.is_none() {
                candidate_id = Some(w.to_string());
            } else if is_candidate_reply_text(w) && w.len() > best_text.len() {
                best_text = w.to_string();
            }
        }
    }

    ChatReply {
        text: best_text,
        model: model.to_string(),
        conversation_id,
        response_id,
        candidate_id,
    }
}

fn is_candidate_reply_text(w: &str) -> bool {
    w.len() >= 2
        && !w.starts_with("boq_")
        && !w.contains("response_committed")
        && !w.starts_with("c_")
        && !w.starts_with("r_")
        && !w.starts_with("rc_")
        && w.chars().any(|c| c.is_alphanumeric())
}

fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}
