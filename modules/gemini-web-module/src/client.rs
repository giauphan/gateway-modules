//! Infrastructure Adapter: Live Gemini Web HTTP Client (`batchexecute` + `processSession`).

use crate::domain::{
    compute_sapisidhash, extract_sapisid_from_cookie, validate_upstream_url, ChatReply,
    ConversationContext, ConversationSummary, ConversationTurn, DomainError, GeminiConfig,
};
use crate::har::parse_hnvqhb_turns;
use crate::ports::GeminiClientPort;
pub use crate::wire::{decode_process_session_response, decode_prompt_frame, encode_prompt_frame};
use crate::wire::{extract_wrb_json, parse_webchannel_sid, url_encode};
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Outbound HTTP response captured by `HttpTransport`.
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub headers: HashMap<String, String>,
    pub body: String,
}

/// Pluggable HTTP transport enabling deterministic offline unit tests of `LiveGeminiClient`.
pub trait HttpTransport: Send + Sync {
    fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError>;

    fn get(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError>;
}

struct UreqTransport;

impl UreqTransport {
    fn build_agent(timeout_secs: u64) -> ureq::Agent {
        let secs = timeout_secs.clamp(5, 120);
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(secs)))
            .build()
            .into()
    }
}

impl HttpTransport for UreqTransport {
    fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        let agent = Self::build_agent(timeout_secs);
        let mut req = agent.post(url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let mut resp = req
            .send(body)
            .map_err(|e| DomainError::Upstream(format!("HTTP POST failed: {e}")))?;
        read_ureq_response(&mut resp)
    }

    fn get(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        let agent = Self::build_agent(timeout_secs);
        let mut req = agent.get(url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let mut resp = req
            .call()
            .map_err(|e| DomainError::Upstream(format!("HTTP GET failed: {e}")))?;
        read_ureq_response(&mut resp)
    }
}

fn read_ureq_response(
    resp: &mut ureq::http::Response<ureq::Body>,
) -> Result<RawHttpResponse, DomainError> {
    let mut headers = HashMap::new();
    for (name, val) in resp.headers() {
        if let Ok(v) = val.to_str() {
            headers.insert(name.as_str().to_ascii_lowercase(), v.to_string());
        }
    }
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| DomainError::Upstream(format!("Failed reading HTTP response body: {e}")))?;
    Ok(RawHttpResponse { headers, body })
}

/// Live `ureq`-based Gemini Web client (`batchexecute` + `processSession`).
pub struct LiveGeminiClient {
    transport: Arc<dyn HttpTransport>,
}

impl Default for LiveGeminiClient {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveGeminiClient {
    pub fn new() -> Self {
        Self {
            transport: Arc::new(UreqTransport),
        }
    }

    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        Self { transport }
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

    fn validate_ready_config(cfg: &GeminiConfig) -> Result<(String, String), DomainError> {
        if cfg.cookie.trim().is_empty() {
            return Err(DomainError::Validation(
                "Gemini Web session cookie is not configured. Import a HAR or configure 'cookie'."
                    .to_string(),
            ));
        }
        cfg.validate()?;
        let base_url = validate_upstream_url(&cfg.base_url)?;
        let ps_url = validate_upstream_url(&cfg.process_session_url)?;
        Ok((base_url.trim_end_matches('/').to_string(), ps_url))
    }

    fn build_headers(
        cfg: &GeminiConfig,
        origin: &str,
        content_type: Option<&str>,
        include_api_key: bool,
    ) -> Vec<(String, String)> {
        let mut headers = Vec::with_capacity(7);
        if let Some(ct) = content_type {
            headers.push(("content-type".to_string(), ct.to_string()));
        }
        headers.push(("origin".to_string(), origin.to_string()));
        headers.push(("referer".to_string(), format!("{origin}/")));
        headers.push(("cookie".to_string(), cfg.cookie.trim().to_string()));
        headers.push(("x-goog-authuser".to_string(), cfg.authuser.to_string()));
        if include_api_key && !cfg.api_key.trim().is_empty() {
            headers.push(("x-goog-api-key".to_string(), cfg.api_key.trim().to_string()));
        }
        if let Some(auth) = Self::auth_header(cfg, origin) {
            headers.push(("authorization".to_string(), auth));
        }
        headers
    }

    fn call_batchexecute(
        &self,
        cfg: &GeminiConfig,
        rpcid: &str,
        payload_json: &str,
    ) -> Result<Value, DomainError> {
        let (origin, _) = Self::validate_ready_config(cfg)?;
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

        let headers = Self::build_headers(
            cfg,
            &origin,
            Some("application/x-www-form-urlencoded;charset=UTF-8"),
            false,
        );
        let resp = self
            .transport
            .post(&url, &headers, form.as_bytes(), cfg.timeout_secs)
            .map_err(|e| DomainError::Upstream(format!("batchexecute '{rpcid}' failed: {e}")))?;

        extract_wrb_json(&resp.body, rpcid).ok_or_else(|| {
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
        continuation: Option<&ConversationContext>,
    ) -> Result<ChatReply, DomainError> {
        let trimmed = prompt.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation(
                "Prompt cannot be empty".to_string(),
            ));
        }
        let (origin, ps_url) = Self::validate_ready_config(cfg)?;
        let rid = 81835u64;

        // Step 1: WebChannel handshake (count=0)
        let handshake_url = format!(
            "{ps_url}?VER=8&authuser={}&RID={rid}&CVER=22&X-HTTP-Session-Id=gsessionid&t=1",
            cfg.authuser
        );
        let hs_headers = Self::build_headers(
            cfg,
            &origin,
            Some("application/x-www-form-urlencoded"),
            true,
        );
        let hs_resp = self
            .transport
            .post(&handshake_url, &hs_headers, b"count=0", cfg.timeout_secs)
            .map_err(|e| DomainError::Upstream(format!("processSession handshake failed: {e}")))?;
        let gsessionid = hs_resp
            .headers
            .get("x-http-session-id")
            .cloned()
            .unwrap_or_default();
        let sid = parse_webchannel_sid(&hs_resp.body).ok_or_else(|| {
            DomainError::Upstream(
                "processSession handshake did not return a WebChannel SID".to_string(),
            )
        })?;

        // Step 2: Send prompt + optional conversation continuation protobuf frame (ofs=0)
        let frame_bytes = encode_prompt_frame(trimmed, continuation);
        let frame_b64 = base64::engine::general_purpose::STANDARD.encode(frame_bytes);
        let send_url = format!(
            "{ps_url}?VER=8&authuser={}&gsessionid={}&SID={}&RID={}&AID=0&t=1",
            cfg.authuser,
            url_encode(&gsessionid),
            url_encode(&sid),
            rid + 1
        );
        let send_body = format!("count=1&ofs=0&req0___data__={}", url_encode(&frame_b64));
        let send_headers = Self::build_headers(
            cfg,
            &origin,
            Some("application/x-www-form-urlencoded"),
            false,
        );
        self.transport
            .post(
                &send_url,
                &send_headers,
                send_body.as_bytes(),
                cfg.timeout_secs,
            )
            .map_err(|e| {
                DomainError::Upstream(format!("processSession prompt send failed: {e}"))
            })?;

        // Step 3: Poll WebChannel stream (GET)
        let poll_url = format!(
            "{ps_url}?gsessionid={}&VER=8&authuser={}&RID=rpc&SID={}&AID=0&CI=0&TYPE=xmlhttp&t=1",
            url_encode(&gsessionid),
            cfg.authuser,
            url_encode(&sid)
        );
        let poll_headers = Self::build_headers(cfg, &origin, None, false);
        let poll_resp = self
            .transport
            .get(&poll_url, &poll_headers, cfg.timeout_secs)
            .map_err(|e| {
                DomainError::Upstream(format!("processSession stream read failed: {e}"))
            })?;

        let mut decoded = decode_process_session_response(&poll_resp.body, model);
        if decoded.conversation_id.is_none() {
            if let Some(ctx) = continuation.filter(|c| !c.conversation_id.trim().is_empty()) {
                decoded.conversation_id = Some(ctx.conversation_id.trim().to_string());
            }
        }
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
