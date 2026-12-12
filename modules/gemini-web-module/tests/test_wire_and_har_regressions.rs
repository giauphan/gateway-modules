use gemini_web_module::domain::{ConversationContext, GeminiConfig};
use gemini_web_module::har::parse_har_str;
use gemini_web_module::wire::{
    decode_process_session_response, decode_prompt_frame, encode_prompt_frame,
};
use serde_json::json;

fn encode_proto_delimited(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(tag);
    let mut len = payload.len();
    loop {
        let byte = (len & 0x7f) as u8;
        len >>= 7;
        if len == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out.extend_from_slice(payload);
    out
}

fn encode_proto_string_field(field_num: u64, text: &str) -> Vec<u8> {
    let tag = u8::try_from((field_num << 3) | 2).expect("tag");
    encode_proto_delimited(tag, text.as_bytes())
}

#[test]
fn gw01_short_answers_hi_and_error_not_swallowed() {
    for word in ["hi", "error", "ok", "no", "4", "is great!"] {
        // Outer field 1 -> nested field 1 -> string `word`
        let inner = encode_proto_string_field(1, word);
        let outer = encode_proto_delimited(0x0a, &inner);

        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &outer);
        let packet = json!([[0, [b64]]]).to_string();
        let reply = decode_process_session_response(&packet, "gemini-4-carbon");
        assert_eq!(
            reply.text, word,
            "expected exact '{word}' in decoded reply, got {:?}",
            reply.text
        );
    }
}

#[test]
fn pr6_regression_58_byte_reply_inside_0x0a_and_0x4a_protobuf_wrappers_has_zero_prefix_garbage() {
    let reply_58b = "The capital of Vietnam is Hanoi, located on the Red River.";
    assert_eq!(reply_58b.len(), 58, "58 bytes == 0x3a == ':' in ASCII");

    // 1. 0x4a outer wrapping 0x0a inner (field 9 -> field 1 -> 58-byte string)
    let inner_0a = encode_proto_delimited(0x0a, reply_58b.as_bytes());
    let wrapped_4a_0a = encode_proto_delimited(0x4a, &inner_0a);

    // 2. 0x0a outer wrapping 0x4a inner (field 1 -> field 9 -> 58-byte string)
    let inner_4a = encode_proto_delimited(0x4a, reply_58b.as_bytes());
    let wrapped_0a_4a = encode_proto_delimited(0x0a, &inner_4a);

    // 3. 0x0a outer wrapping 0x0a inner (field 1 -> field 1 -> 58-byte string)
    let wrapped_0a_0a = encode_proto_delimited(0x0a, &inner_0a);

    // 4. 3-level deep envelope: 0x12 -> 0x4a -> 0x0a -> 58-byte string, alongside IDs & model slug
    let mut envelope = Vec::new();
    envelope.extend_from_slice(&encode_proto_delimited(0x0a, b"c_5cfcad310dd46012"));
    envelope.extend_from_slice(&encode_proto_delimited(0x12, &wrapped_4a_0a));
    envelope.extend_from_slice(&encode_proto_delimited(0x22, b"gemini-4-carbon"));

    for (label, proto) in [
        ("0x4a->0x0a", wrapped_4a_0a),
        ("0x0a->0x4a", wrapped_0a_4a),
        ("0x0a->0x0a", wrapped_0a_0a),
        ("0x12->0x4a->0x0a", envelope),
    ] {
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &proto);
        let packet = json!([[0, [b64]]]).to_string();
        let decoded = decode_process_session_response(&packet, "gemini-4-carbon");
        assert_eq!(
            decoded.text, reply_58b,
            "wrapper {label} corrupted 58-byte reply into {:?}",
            decoded.text
        );
    }

    // Sweep all printable ASCII lengths 32..=126 (' '..='~') across printable wire-type-2 tags
    for tag in [0x0au8, 0x22, 0x2a, 0x32, 0x3a, 0x4a] {
        for len in 32..=126usize {
            let expected = format!("Hanoi{}", "x".repeat(len - 5));
            assert_eq!(expected.len(), len);
            let inner = encode_proto_delimited(tag, expected.as_bytes());
            let outer = encode_proto_delimited(0x0a, &inner);
            let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &outer);
            let packet = json!([[0, [b64]]]).to_string();
            let decoded = decode_process_session_response(&packet, "gemini-4-carbon");
            assert_eq!(
                decoded.text, expected,
                "corrupted tag=0x{tag:02x} len={len} into {:?}",
                decoded.text
            );
        }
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

struct HangAfterCloseReader {
    data: Vec<u8>,
    pos: usize,
}

impl std::io::Read for HangAfterCloseReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.data.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "would hang waiting for EOF after close",
            ));
        }
        let n = (self.data.len() - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn webchannel_stream_stops_immediately_on_close_without_waiting_for_eof() {
    let payload = r#"[[1,{"__sm__":{"status":[[{"error":{"code":403,"message":"Permission denied on the service.","status":"PERMISSION_DENIED"}}]]}}],[2,["close"]]]"#;
    let wire = format!("{}\n{}", payload.len(), payload);
    let mut reader = std::io::BufReader::new(HangAfterCloseReader {
        data: wire.into_bytes(),
        pos: 0,
    });
    let body = gemini_web_module::wire::read_webchannel_stream(&mut reader, 1024 * 1024)
        .expect("must stop on close packet without reading past frame");
    assert!(gemini_web_module::wire::webchannel_chunk_has_close(&body));
    let err = gemini_web_module::wire::extract_webchannel_rpc_error(&body)
        .expect("must extract __sm__ RPC error");
    assert_eq!(
        err,
        "403 PERMISSION_DENIED: Permission denied on the service."
    );
}

#[test]
fn webchannel_stream_handles_multibyte_utf8_char_length_prefix() {
    let payload = r#"[[1,["Tra Cứu Thông Tin Laptop"]],[2,["close"]]]"#;
    let char_len = payload.chars().count();
    assert!(char_len < payload.len());
    let wire = format!("{char_len}\n{payload}");
    let mut reader = std::io::BufReader::new(HangAfterCloseReader {
        data: wire.into_bytes(),
        pos: 0,
    });
    let body = gemini_web_module::wire::read_webchannel_stream(&mut reader, 1024 * 1024)
        .expect("must read complete UTF-8 JSON array");
    assert!(body.contains("Tra Cứu Thông Tin Laptop"));
    assert!(gemini_web_module::wire::webchannel_chunk_has_close(&body));
}

#[test]
fn har_detects_authuser_zero_for_root_bard_path_and_clients6_header() {
    let har = json!({
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=MaZiqc&bl=boq_gemini-web-uiserver_20261211.06_p0",
                        "headers": [],
                        "postData": { "text": "at=ANboWQ_test_token&f.req=%5B%5D" }
                    }
                },
                {
                    "request": {
                        "url": "https://ogads-pa.clients6.google.com/$rpc/test",
                        "headers": [
                            { "name": "x-goog-authuser", "value": "0" },
                            { "name": "x-goog-api-key", "value": "AIzaSy_OTHER_SERVICE_KEY" }
                        ]
                    }
                }
            ]
        }
    })
    .to_string();

    let (cfg, summary) = parse_har_str(&har, &GeminiConfig::default()).expect("parse har");
    assert_eq!(summary.authuser, Some(0));
    assert_eq!(cfg.authuser, 0);
    assert!(
        cfg.api_key.is_empty(),
        "secondary clients6.google.com api key must not clobber geminiweb-pa api_key"
    );
}
