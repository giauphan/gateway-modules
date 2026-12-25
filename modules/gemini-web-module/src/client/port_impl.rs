//! `GeminiClientPort` implementation for `LiveGeminiClient`.

use super::{
    append_query_params, decode_process_session_response, encode_prompt_frame,
    redact_upstream_error, LiveGeminiClient,
};
use crate::domain::{
    ChatReply, ConversationContext, ConversationSummary, ConversationTurn, DomainError,
    GeminiConfig,
};
use crate::har::parse_hnvqhb_turns;
use crate::ports::GeminiClientPort;
use crate::wire::{extract_webchannel_rpc_error, parse_webchannel_sid, url_encode};
use base64::Engine as _;
use serde_json::{json, Value};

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
            .post_with_proxy(
                &handshake_url,
                &hs_headers,
                b"count=0",
                cfg.timeout_secs,
                &cfg.proxy_url,
            )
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
            .post_with_proxy(
                &send_url,
                &send_headers,
                send_body.as_bytes(),
                cfg.timeout_secs,
                &cfg.proxy_url,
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
            .get_with_proxy(&poll_url, &poll_headers, cfg.timeout_secs, &cfg.proxy_url)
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
            .get_with_proxy(&url, &headers, cfg.timeout_secs, &cfg.proxy_url)
            .map_err(|e| {
                let safe = redact_upstream_error(&e.to_string());
                DomainError::Upstream(format!("Failed fetching Gemini /app page: {safe}"))
            })?;
        Ok(resp.body)
    }

    fn take_refreshed_session(&self) -> Option<GeminiConfig> {
        self.last_refreshed_cfg
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }
}
