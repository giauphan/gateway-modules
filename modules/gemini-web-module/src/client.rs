//! Infrastructure Adapter: Live Gemini Web HTTP Client (`batchexecute` + `processSession`).

use crate::bootstrap::extract_bootstrap_from_app_html;
use crate::domain::{
    compute_sapisidhash, extract_https_origin, extract_sapisid_from_cookie, validate_header_safe,
    validate_upstream_url, ChatReply, ConversationContext, ConversationSummary, ConversationTurn,
    DomainError, GeminiConfig,
};
use crate::har::parse_hnvqhb_turns;
use crate::ports::GeminiClientPort;
pub use crate::wire::{decode_process_session_response, decode_prompt_frame, encode_prompt_frame};
use crate::wire::{
    decode_stream_generate_response, extract_webchannel_rpc_error, extract_wrb_json,
    parse_webchannel_sid, percent_decode, read_webchannel_stream, url_encode,
};
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::BufReader;
use std::sync::atomic::{AtomicU64, Ordering};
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

struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    fn new() -> Self {
        let agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Self { agent }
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
        let secs = timeout_secs.clamp(5, 120);
        let mut req = self
            .agent
            .post(url)
            .config()
            .timeout_global(Some(Duration::from_secs(secs)))
            .build();
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let mut resp = req.send(body).map_err(|e| {
            let safe = redact_upstream_error(&e.to_string());
            DomainError::Upstream(format!("HTTP POST failed: {safe}"))
        })?;
        read_ureq_response(&mut resp)
    }

    fn get(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        let secs = timeout_secs.clamp(5, 120);
        let mut req = self
            .agent
            .get(url)
            .config()
            .timeout_global(Some(Duration::from_secs(secs)))
            .build();
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let mut resp = req.call().map_err(|e| {
            let safe = redact_upstream_error(&e.to_string());
            DomainError::Upstream(format!("HTTP GET failed: {safe}"))
        })?;
        if url.contains("TYPE=xmlhttp") {
            read_ureq_webchannel_response(&mut resp)
        } else {
            read_ureq_response(&mut resp)
        }
    }
}

const MAX_WEBCHANNEL_STREAM_BYTES: usize = 16 * 1024 * 1024;

fn collect_ureq_headers(resp: &ureq::http::Response<ureq::Body>) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for (name, val) in resp.headers() {
        if let Ok(v) = val.to_str() {
            headers.insert(name.as_str().to_ascii_lowercase(), v.to_string());
        }
    }
    headers
}

fn read_ureq_response(
    resp: &mut ureq::http::Response<ureq::Body>,
) -> Result<RawHttpResponse, DomainError> {
    let headers = collect_ureq_headers(resp);
    let body = resp.body_mut().read_to_string().map_err(|e| {
        let safe = redact_upstream_error(&e.to_string());
        DomainError::Upstream(format!("Failed reading HTTP response body: {safe}"))
    })?;
    Ok(RawHttpResponse { headers, body })
}

fn read_ureq_webchannel_response(
    resp: &mut ureq::http::Response<ureq::Body>,
) -> Result<RawHttpResponse, DomainError> {
    let headers = collect_ureq_headers(resp);
    let mut reader = BufReader::new(resp.body_mut().as_reader());
    let body = read_webchannel_stream(&mut reader, MAX_WEBCHANNEL_STREAM_BYTES).map_err(|e| {
        let safe = redact_upstream_error(&e);
        DomainError::Upstream(format!("Failed reading WebChannel stream: {safe}"))
    })?;
    Ok(RawHttpResponse { headers, body })
}

/// Joins additional query parameters onto a URL safely using `?` or `&`.
pub fn append_query_params(base_url: &str, query_params: &str) -> String {
    let base = base_url.split('#').next().unwrap_or(base_url);
    let clean_params = query_params.trim_start_matches(['?', '&']);
    if clean_params.is_empty() {
        return base.to_string();
    }
    if base.ends_with('?') || base.ends_with('&') {
        format!("{base}{clean_params}")
    } else if base.contains('?') {
        format!("{base}&{clean_params}")
    } else {
        format!("{base}?{clean_params}")
    }
}

/// Strips sensitive session query tokens (`gsessionid`, `SID`, `key`, `api_key`, `at`, `$httpHeaders`)
/// from upstream error strings before logging or persisting.
pub fn redact_upstream_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'?' || b == b'&' {
            out.push(b as char);
            i += 1;
            let key_start = i;
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b'=' | b'&' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']'
                )
            {
                i += 1;
            }
            let key_raw = &raw[key_start..i];
            out.push_str(key_raw);
            if i < bytes.len() && bytes[i] == b'=' {
                out.push('=');
                i += 1;
                let val_start = i;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b'&' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']' | b'#'
                    )
                {
                    i += 1;
                }
                let decoded_key = percent_decode(key_raw);
                if is_sensitive_query_key(&decoded_key) {
                    out.push_str("[REDACTED]");
                } else {
                    out.push_str(&raw[val_start..i]);
                }
            }
        } else {
            let ch = raw[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8().max(1);
        }
    }
    out
}

fn is_sensitive_query_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "gsessionid" | "sid" | "key" | "api_key" | "at" | "$httpheaders" | "token" | "access_token"
    )
}

/// Live `ureq`-based Gemini Web client (`batchexecute` + `processSession`).
pub struct LiveGeminiClient {
    transport: Arc<dyn HttpTransport>,
    req_id_counter: AtomicU64,
    rid_counter: AtomicU64,
}

impl Default for LiveGeminiClient {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveGeminiClient {
    pub fn new() -> Self {
        Self::with_transport(Arc::new(UreqTransport::new()))
    }

    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport,
            req_id_counter: AtomicU64::new(100_001),
            rid_counter: AtomicU64::new(81_835),
        }
    }

    fn next_req_id(&self) -> u64 {
        self.req_id_counter.fetch_add(1, Ordering::Relaxed)
    }

    fn next_webchannel_rid(&self) -> u64 {
        self.rid_counter.fetch_add(2, Ordering::Relaxed)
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
        validate_header_safe("cookie", &cfg.cookie)?;
        validate_header_safe("api_key", &cfg.api_key)?;
        validate_header_safe("at_token", &cfg.at_token)?;
        validate_header_safe("build_label", &cfg.build_label)?;
        validate_header_safe("sapisid", &cfg.sapisid)?;
        let origin = extract_https_origin(&cfg.base_url)?;
        let ps_url = validate_upstream_url(&cfg.process_session_url)?;
        Ok((origin, ps_url))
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

    fn post_bard_form(
        &self,
        cfg: &GeminiConfig,
        origin: &str,
        endpoint_suffix: &str,
        extra_query: &str,
        freq: &str,
        op_label: &str,
    ) -> Result<RawHttpResponse, DomainError> {
        let reqid = self.next_req_id();
        let path_prefix = if cfg.authuser > 0 {
            format!("/u/{}", cfg.authuser)
        } else {
            String::new()
        };
        let url = format!(
            "{origin}{path_prefix}/_/BardChatUi/data/{endpoint_suffix}?{extra_query}bl={}&hl=en&_reqid={reqid}&rt=c",
            url_encode(&cfg.build_label)
        );
        let mut form = format!("f.req={}", url_encode(freq));
        if !cfg.at_token.trim().is_empty() {
            form.push_str("&at=");
            form.push_str(&url_encode(cfg.at_token.trim()));
        }
        form.push('&');
        let headers = Self::build_headers(
            cfg,
            origin,
            Some("application/x-www-form-urlencoded;charset=UTF-8"),
            false,
        );
        self.transport
            .post(&url, &headers, form.as_bytes(), cfg.timeout_secs)
            .map_err(|e| {
                let safe = redact_upstream_error(&e.to_string());
                DomainError::Upstream(format!("{op_label} failed: {safe}"))
            })
    }

    fn refresh_xsrf_config(&self, cfg: &GeminiConfig) -> Option<GeminiConfig> {
        let mut candidates = vec![cfg.clone()];
        if cfg.authuser != 0 {
            let mut root_cfg = cfg.clone();
            root_cfg.authuser = 0;
            candidates.push(root_cfg);
        }
        for mut candidate in candidates {
            let Ok(html) = self.fetch_app_page(&candidate) else {
                continue;
            };
            let info = extract_bootstrap_from_app_html(&html);
            if let Some(fresh_at) = info.at_token.filter(|t| t != cfg.at_token.trim()) {
                candidate.at_token = fresh_at;
                if let Some(bl) = info.build_label {
                    candidate.build_label = bl;
                }
                return Some(candidate);
            }
        }
        None
    }

    fn call_batchexecute_once(
        &self,
        cfg: &GeminiConfig,
        origin: &str,
        rpcid: &str,
        payload_json: &str,
    ) -> Result<Option<Value>, DomainError> {
        let freq = json!([[[rpcid, payload_json, Value::Null, "generic"]]]).to_string();
        let resp = self.post_bard_form(
            cfg,
            origin,
            "batchexecute",
            &format!("rpcids={rpcid}&"),
            &freq,
            &format!("batchexecute '{rpcid}'"),
        )?;
        Ok(extract_wrb_json(&resp.body, rpcid))
    }

    fn call_batchexecute(
        &self,
        cfg: &GeminiConfig,
        rpcid: &str,
        payload_json: &str,
    ) -> Result<Value, DomainError> {
        let (origin, _) = Self::validate_ready_config(cfg)?;
        if let Some(val) = self.call_batchexecute_once(cfg, &origin, rpcid, payload_json)? {
            return Ok(val);
        }
        if let Some(refreshed) = self.refresh_xsrf_config(cfg) {
            if let Some(val) =
                self.call_batchexecute_once(&refreshed, &origin, rpcid, payload_json)?
            {
                return Ok(val);
            }
        }
        Err(DomainError::Upstream(format!(
            "No valid wrb.fr payload returned for rpcid '{rpcid}' (session may be expired)"
        )))
    }

    fn send_prompt_via_stream_generate_once(
        &self,
        cfg: &GeminiConfig,
        origin: &str,
        prompt: &str,
        model: &str,
        continuation: Option<&ConversationContext>,
    ) -> Result<ChatReply, DomainError> {
        let (cid, rid, rcid) = match continuation {
            Some(ctx) => (
                ctx.conversation_id.trim(),
                ctx.response_id.as_deref().map(str::trim).unwrap_or(""),
                ctx.candidate_id.as_deref().map(str::trim).unwrap_or(""),
            ),
            None => ("", "", ""),
        };
        let inner = json!([[prompt], Value::Null, [cid, rid, rcid]]).to_string();
        let freq = json!([Value::Null, inner]).to_string();
        let resp = self.post_bard_form(
            cfg,
            origin,
            "assistant.lamda.BardFrontendService/StreamGenerate",
            "",
            &freq,
            "StreamGenerate",
        )?;
        let mut decoded = decode_stream_generate_response(&resp.body, model);
        if decoded.conversation_id.is_none() {
            if let Some(ctx) = continuation.filter(|c| !c.conversation_id.trim().is_empty()) {
                decoded.conversation_id = Some(ctx.conversation_id.trim().to_string());
            }
        }
        Ok(decoded)
    }

    fn send_prompt_via_stream_generate(
        &self,
        cfg: &GeminiConfig,
        origin: &str,
        prompt: &str,
        model: &str,
        continuation: Option<&ConversationContext>,
    ) -> Result<ChatReply, DomainError> {
        let reply =
            self.send_prompt_via_stream_generate_once(cfg, origin, prompt, model, continuation)?;
        if !reply.text.is_empty() {
            return Ok(reply);
        }
        if let Some(refreshed) = self.refresh_xsrf_config(cfg) {
            let retry = self.send_prompt_via_stream_generate_once(
                &refreshed,
                origin,
                prompt,
                model,
                continuation,
            )?;
            if !retry.text.is_empty() {
                return Ok(retry);
            }
        }
        Err(DomainError::Upstream(
            "Gemini Web StreamGenerate completed without a text response (session may be expired)"
                .to_string(),
        ))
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
        if !cfg.at_token.trim().is_empty() {
            return self.send_prompt_via_stream_generate(
                cfg,
                &origin,
                trimmed,
                model,
                continuation,
            );
        }
        // Always try bootstrapping SNlM0e to use StreamGenerate first, even if api_key is set,
        // because Google's legacy processSession WebChannel endpoint now rejects protobuf frames with 400/403.
        if let Some(refreshed) = self.refresh_xsrf_config(cfg) {
            return self.send_prompt_via_stream_generate(
                &refreshed,
                &origin,
                trimmed,
                model,
                continuation,
            );
        }
        if cfg.api_key.trim().is_empty() {
            return Err(DomainError::Upstream(
                "Gemini Web session cookie is expired or missing SNlM0e XSRF token. Paste a fresh Cookie or Copy-as-cURL in Session & HAR Import.".to_string(),
            ));
        }
        let rid = self.next_webchannel_rid();

        // Step 1: WebChannel handshake (count=0)
        let handshake_url = append_query_params(
            &ps_url,
            &format!(
                "VER=8&authuser={}&RID={rid}&CVER=22&X-HTTP-Session-Id=gsessionid&t=1",
                cfg.authuser
            ),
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
            .map_err(|e| {
                let safe = redact_upstream_error(&e.to_string());
                DomainError::Upstream(format!("processSession handshake failed: {safe}"))
            })?;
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
        let send_url = append_query_params(
            &ps_url,
            &format!(
                "VER=8&authuser={}&gsessionid={}&SID={}&RID={}&AID=0&t=1",
                cfg.authuser,
                url_encode(&gsessionid),
                url_encode(&sid),
                rid + 1
            ),
        );
        let send_body = format!("count=1&ofs=0&req0___data__={}", url_encode(&frame_b64));
        let send_headers = Self::build_headers(
            cfg,
            &origin,
            Some("application/x-www-form-urlencoded"),
            true,
        );
        self.transport
            .post(
                &send_url,
                &send_headers,
                send_body.as_bytes(),
                cfg.timeout_secs,
            )
            .map_err(|e| {
                let safe = redact_upstream_error(&e.to_string());
                DomainError::Upstream(format!("processSession prompt send failed: {safe}"))
            })?;

        // Step 3: Poll WebChannel stream (GET)
        let poll_url = append_query_params(
            &ps_url,
            &format!(
                "gsessionid={}&VER=8&authuser={}&RID=rpc&SID={}&AID=0&CI=0&TYPE=xmlhttp&t=1",
                url_encode(&gsessionid),
                cfg.authuser,
                url_encode(&sid)
            ),
        );
        let poll_headers = Self::build_headers(cfg, &origin, None, true);
        let poll_resp = self
            .transport
            .get(&poll_url, &poll_headers, cfg.timeout_secs)
            .map_err(|e| {
                let safe = redact_upstream_error(&e.to_string());
                DomainError::Upstream(format!("processSession stream read failed: {safe}"))
            })?;

        let mut decoded = decode_process_session_response(&poll_resp.body, model);
        if decoded.conversation_id.is_none() {
            if let Some(ctx) = continuation.filter(|c| !c.conversation_id.trim().is_empty()) {
                decoded.conversation_id = Some(ctx.conversation_id.trim().to_string());
            }
        }
        if decoded.text.is_empty() {
            if let Some(rpc_err) = extract_webchannel_rpc_error(&poll_resp.body) {
                // Auto-recover from processSession 403/400 by bootstrapping SNlM0e and switching to StreamGenerate.
                if let Some(refreshed) = self.refresh_xsrf_config(cfg) {
                    return self.send_prompt_via_stream_generate(
                        &refreshed,
                        &origin,
                        trimmed,
                        model,
                        continuation,
                    );
                }
                return Err(DomainError::Upstream(format!(
                    "Gemini Web processSession error: {rpc_err}"
                )));
            }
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

    fn fetch_app_page(&self, cfg: &GeminiConfig) -> Result<String, DomainError> {
        let (origin, _) = Self::validate_ready_config(cfg)?;
        let url = if cfg.authuser > 0 {
            format!("{origin}/u/{}/app", cfg.authuser)
        } else {
            format!("{origin}/app")
        };
        let headers = vec![
            ("cookie".to_string(), cfg.cookie.trim().to_string()),
            ("referer".to_string(), format!("{origin}/")),
            (
                "user-agent".to_string(),
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_string(),
            ),
        ];
        let resp = self
            .transport
            .get(&url, &headers, cfg.timeout_secs)
            .map_err(|e| {
                let safe = redact_upstream_error(&e.to_string());
                DomainError::Upstream(format!("Failed fetching Gemini /app page: {safe}"))
            })?;
        Ok(resp.body)
    }
}
