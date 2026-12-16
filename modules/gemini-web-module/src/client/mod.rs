//! Infrastructure Adapter: Live Gemini Web HTTP Client (`batchexecute` + `StreamGenerate` + `processSession`).

mod port_impl;
mod transport;

pub use crate::wire::{decode_process_session_response, decode_prompt_frame, encode_prompt_frame};
pub use transport::{append_query_params, redact_upstream_error, HttpTransport, RawHttpResponse};

use crate::bootstrap::extract_bootstrap_from_app_html;
use crate::domain::{
    compute_sapisidhash, extract_https_origin, extract_sapisid_from_cookie, validate_header_safe,
    validate_upstream_url, ChatReply, ConversationContext, DomainError, GeminiConfig,
};
use crate::ports::GeminiClientPort;
use crate::wire::{decode_stream_generate_response, extract_wrb_json, url_encode};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use transport::UreqTransport;

/// Live `ureq`-based Gemini Web client (`batchexecute` + `processSession`).
pub struct LiveGeminiClient {
    pub(super) transport: Arc<dyn HttpTransport>,
    req_id_counter: AtomicU64,
    rid_counter: AtomicU64,
    pub(super) last_refreshed_cfg: Mutex<Option<GeminiConfig>>,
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
            last_refreshed_cfg: Mutex::new(None),
        }
    }

    fn next_req_id(&self) -> u64 {
        self.req_id_counter.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn next_webchannel_rid(&self) -> u64 {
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

    pub(super) fn validate_ready_config(
        cfg: &GeminiConfig,
    ) -> Result<(String, String), DomainError> {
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
        crate::domain::validate_optional_proxy_url(&cfg.proxy_url)?;
        let origin = extract_https_origin(&cfg.base_url)?;
        let ps_url = validate_upstream_url(&cfg.process_session_url)?;
        Ok((origin, ps_url))
    }

    pub(super) fn build_headers(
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
            .post_with_proxy(
                &url,
                &headers,
                form.as_bytes(),
                cfg.timeout_secs,
                &cfg.proxy_url,
            )
            .map_err(|e| {
                let safe = redact_upstream_error(&e.to_string());
                DomainError::Upstream(format!("{op_label} failed: {safe}"))
            })
    }

    pub(super) fn refresh_xsrf_config(&self, cfg: &GeminiConfig) -> Option<GeminiConfig> {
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
                if let Ok(mut slot) = self.last_refreshed_cfg.lock() {
                    *slot = Some(candidate.clone());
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

    pub(super) fn call_batchexecute(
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

    pub(super) fn send_prompt_via_stream_generate(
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
