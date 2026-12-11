use gemini_web_module::domain::{ConversationContext, GeminiConfig};
use gemini_web_module::har::parse_har_str;
use gemini_web_module::wire::{
    decode_process_session_response, decode_prompt_frame, encode_prompt_frame,
};
use serde_json::json;

fn encode_proto_string_field(field_num: u64, text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let tag = (field_num << 3) | 2;
    out.push(u8::try_from(tag).expect("tag"));
    out.push(u8::try_from(text.len()).expect("len"));
    out.extend_from_slice(text.as_bytes());
    out
}

#[test]
fn gw01_short_answers_hi_and_error_not_swallowed() {
    for word in ["hi", "error", "ok", "no"] {
        // Outer field 1 -> nested field 1 -> string `word`
        let inner = encode_proto_string_field(1, word);
        let mut outer = Vec::new();
        outer.push(0x0a);
        outer.push(u8::try_from(inner.len()).expect("len"));
        outer.extend_from_slice(&inner);

        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &outer);
        let packet = json!([[0, [b64]]]).to_string();
        let reply = decode_process_session_response(&packet, "gemini-4-carbon");
        assert!(
            reply.text.contains(word),
            "expected '{word}' in decoded reply, got {:?}",
            reply.text
        );
    }
}

#[test]
fn gw01_har_concatenates_split_http2_cookie_headers() {
    let har = json!({
        "log": {
            "entries": [{
                "request": {
                    "url": "https://gemini.google.com/_/BardChatUi/data/batchexecute?bl=boq_test",
                    "headers": [
                        { "name": "cookie", "value": "__Secure-1PSID=psid_val_123" },
                        { "name": "cookie", "value": "SAPISID=sapi_val_456" },
                        { "name": "x-goog-authuser", "value": "1" }
                    ],
                    "postData": { "text": "at=SNlM0e_token_val&f.req=%5B%5D" }
                }
            }]
        }
    })
    .to_string();

    let (cfg, _summary) = parse_har_str(&har, &GeminiConfig::default()).expect("parse har");
    assert!(cfg.cookie.contains("__Secure-1PSID=psid_val_123"));
    assert!(cfg.cookie.contains("SAPISID=sapi_val_456"));
    assert_eq!(cfg.sapisid, "sapi_val_456");
}

#[test]
fn gw01_encode_prompt_frame_omits_empty_response_and_candidate_ids() {
    let ctx = ConversationContext::new("c_abc123", None, None);
    let frame = encode_prompt_frame("hello", ctx.as_ref());
    let (prompt, decoded_ctx) = decode_prompt_frame(&frame).expect("decode");
    assert_eq!(prompt, "hello");
    let decoded_ctx = decoded_ctx.expect("ctx");
    assert_eq!(decoded_ctx.conversation_id, "c_abc123");
    assert_eq!(decoded_ctx.response_id, None);
    assert_eq!(decoded_ctx.candidate_id, None);
}
