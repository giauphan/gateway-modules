use base64::Engine as _;
use gemini_web_module::client::{
    append_query_params, decode_process_session_response, decode_prompt_frame, encode_prompt_frame,
    redact_upstream_error, HttpTransport, LiveGeminiClient, RawHttpResponse,
};
use gemini_web_module::domain::{
    compute_sapisidhash, compute_turn_fingerprint, derive_title_from_prompt, extract_https_origin,
    extract_sapisid_from_cookie, validate_base_origin, validate_upstream_url, ConversationContext,
    DomainError, GeminiConfig, TaskId, TaskStatus,
};
use gemini_web_module::ports::GeminiClientPort;
use gemini_web_module::wire::{extract_form_param, read_varint};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[test]
fn task_id_validation() {
    assert!(TaskId::parse("task_123-abc").is_ok());
    assert!(TaskId::parse("").is_err());
    assert!(TaskId::parse("task with spaces").is_err());
    assert!(TaskId::parse("task;drop").is_err());
}

#[test]
fn task_status_roundtrip() {
    for raw in ["pending", "running", "completed", "failed", "cancelled"] {
        let parsed = TaskStatus::parse(raw).expect("valid status");
        assert_eq!(parsed.as_str(), raw);
    }
    assert!(TaskStatus::parse("unknown_status").is_err());
}

#[test]
fn sapisidhash_and_cookie_extraction_with_papisid_fallbacks_and_rfc6454_origin() {
    let cookie = "__Secure-1PSID=abc; SAPISID=test_sapi_val; SID=xyz";
    let sid = extract_sapisid_from_cookie(cookie).expect("SAPISID present");
    assert_eq!(sid, "test_sapi_val");

    let cookie_3p = "__Secure-1PSID=abc; __Secure-3PAPISID=three_papi_val; SID=xyz";
    assert_eq!(
        extract_sapisid_from_cookie(cookie_3p).as_deref(),
        Some("three_papi_val")
    );

    let cookie_1p = "__Secure-1PSID=abc; __Secure-1PAPISID=one_papi_val";
    assert_eq!(
        extract_sapisid_from_cookie(cookie_1p).as_deref(),
        Some("one_papi_val")
    );

    assert!(extract_sapisid_from_cookie("__Secure-1PSID=only_psid").is_none());

    let hash = compute_sapisidhash(&sid, "https://gemini.google.com/", 1_700_000_000)
        .expect("hash computed");
    assert!(hash.starts_with("SAPISIDHASH 1700000000_"));
    assert!(hash.ends_with("_u"));
    assert_eq!(hash.len(), "SAPISIDHASH 1700000000_".len() + 40 + 2);

    // Path/query/default-443 in origin must strip cleanly to identical RFC 6454 origin
    let hash_with_path = compute_sapisidhash(
        &sid,
        "https://gemini.google.com:443/u/2/app?hl=en",
        1_700_000_000,
    )
    .expect("hash computed from URL with path");
    assert_eq!(hash, hash_with_path);
}

#[test]
fn ssrf_and_google_domain_allowlist_protection() {
    assert!(validate_upstream_url("https://gemini.google.com").is_ok());
    assert!(
        validate_upstream_url("https://geminiweb-pa.clients6.google.com/v1/processSession").is_ok()
    );
    assert!(validate_upstream_url("https://generativelanguage.googleapis.com/v1beta").is_ok());
    assert_eq!(
        extract_https_origin("https://gemini.google.com:443/u/2/app").expect("origin"),
        "https://gemini.google.com"
    );
    assert_eq!(
        extract_https_origin("https://gemini.google.com:8443/u/2/app").expect("origin"),
        "https://gemini.google.com:8443"
    );
    assert!(validate_base_origin("https://gemini.google.com/").is_ok());
    assert!(validate_base_origin("https://gemini.google.com/u/2").is_err());

    // Block untrusted external domains to prevent credential exfiltration
    assert!(validate_upstream_url("https://attacker.example.com/steal").is_err());
    assert!(validate_upstream_url("https://evilgoogle.com/v1").is_err());
    assert!(validate_upstream_url("https://evilgoogleapis.com/v1").is_err());
    assert!(validate_upstream_url("https://google.com/url?q=https://evil.com").is_err());

    // Block non-HTTPS, private/loopback/link-local/metadata IPs, and malformed authorities
    assert!(validate_upstream_url("http://gemini.google.com").is_err());
    assert!(validate_upstream_url("https://localhost/api").is_err());
    assert!(validate_upstream_url("https://localhost./api").is_err());
    assert!(validate_upstream_url("https://gemini.google.com./api").is_err());
    assert!(validate_upstream_url("https://metadata.google.internal./v1").is_err());
    assert!(validate_upstream_url("https://evil@gemini.google.com/v1").is_err());
    assert!(validate_upstream_url("https://127.0.0.1/api").is_err());
    assert!(validate_upstream_url("https://8.8.8.8/api").is_err());
    assert!(validate_upstream_url("https://0.0.0.0/api").is_err());
    assert!(validate_upstream_url("https://10.0.0.1/api").is_err());
    assert!(validate_upstream_url("https://100.64.0.1/api").is_err());
    assert!(validate_upstream_url("https://192.168.1.5/api").is_err());
    assert!(validate_upstream_url("https://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_upstream_url("https://[::1]/api").is_err());
    assert!(validate_upstream_url("https://[fc00::1]/api").is_err());
    assert!(validate_upstream_url("https://[fe80::1]:8443/api").is_err());
    assert!(validate_upstream_url("https://[::ffff:127.0.0.1]/api").is_err());
    assert!(validate_upstream_url("https://[::ffff:169.254.169.254]/api").is_err());
    assert!(validate_upstream_url("https://gemini.google.com\\evil.com").is_err());
}

#[test]
fn config_rejects_crlf_header_injection() {
    let mut cfg = GeminiConfig {
        cookie: "SAPISID=ok\r\nX-Injected: pwn".to_string(),
        ..GeminiConfig::default()
    };
    assert!(cfg.validate().is_err());
    cfg.cookie = "SAPISID=clean".to_string();
    assert!(cfg.validate().is_ok());
}

#[test]
fn prompt_frame_encodes_fresh_and_omits_empty_continuation_ids() {
    let fresh = encode_prompt_frame("hi", None);
    assert!(fresh.ends_with(b"hi"));
    let (decoded_prompt, decoded_ctx) = decode_prompt_frame(&fresh).expect("valid fresh frame");
    assert_eq!(decoded_prompt, "hi");
    assert_eq!(decoded_ctx, None);

    let cid_only = ConversationContext::new("c_5cfcad310dd46012", None, None).expect("ctx");
    let frame_cid = encode_prompt_frame("Follow-up question", Some(&cid_only));
    // Ensure empty 0x12, 0x00 and 0x1a, 0x00 fields are NOT serialized
    assert!(!frame_cid.windows(2).any(|w| w == [0x12, 0x00]));
    assert!(!frame_cid.windows(2).any(|w| w == [0x1a, 0x00]));
    let (p2, ctx2) = decode_prompt_frame(&frame_cid).expect("valid cid-only frame");
    assert_eq!(p2, "Follow-up question");
    assert_eq!(ctx2, Some(cid_only));

    let full_ctx = ConversationContext::new(
        "c_5cfcad310dd46012",
        Some("r_209c8b0fd09553da"),
        Some("rc_0f68debc536922d9"),
    )
    .expect("full ctx");
    let frame_full = encode_prompt_frame("Xin chào 🦀 你好!", Some(&full_ctx));
    let (p3, ctx3) = decode_prompt_frame(&frame_full).expect("valid full frame");
    assert_eq!(p3, "Xin chào 🦀 你好!");
    assert_eq!(ctx3, Some(full_ctx));
}

#[test]
fn varint_rejects_10th_byte_overflow() {
    // u64::MAX is 9 bytes of 0xFF followed by 0x01
    let valid_max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    let mut pos = 0usize;
    assert_eq!(read_varint(&valid_max, &mut pos), Some(u64::MAX));
    assert_eq!(pos, 10);

    // 10th byte = 0x02 overflows u64 and must return None
    let overflow = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
    let mut pos_over = 0usize;
    assert_eq!(read_varint(&overflow, &mut pos_over), None);

    // 10th byte with continuation bit set (0x81) also > 1 and must return None
    let unterminated = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x81];
    let mut pos_unterm = 0usize;
    assert_eq!(read_varint(&unterminated, &mut pos_unterm), None);
}

#[test]
fn protobuf_leaf_strings_hi_error_is_great_and_single_char_preserved() {
    // Previously "hi" (varint), "error" (fixed32), "is great!" (fixed64) were swallowed,
    // "4" (1-char) was rejected, "gemini-..." won over short answers, and response_id/candidate_id
    // failed to advance to the latest IDs in the stream.
    for expected_reply in ["hi", "error", "is great!", "4"] {
        let mut proto = Vec::new();
        for (tag, s) in [
            (0x0au8, "c_1111111111"),
            (0x12u8, "r_old_111111"),
            (0x1au8, "rc_old_11111"),
            (0x22u8, "gemini-4-carbon"),
            (0x2au8, expected_reply),
            (0x12u8, "r_latest_9999"),
            (0x1au8, "rc_latest_999"),
        ] {
            proto.push(tag);
            proto.push(u8::try_from(s.len()).expect("len"));
            proto.extend_from_slice(s.as_bytes());
        }
        let b64_proto = base64::engine::general_purpose::STANDARD.encode(&proto);
        // Place the real data in the 2nd element of payload array to verify all entries are inspected
        let stream = format!("40\n[[1,[null,\"{b64_proto}\"]]]");
        let decoded = decode_process_session_response(&stream, "gemini-4-carbon");
        assert_eq!(
            decoded.text, expected_reply,
            "failed preserving '{expected_reply}'"
        );
        assert_eq!(decoded.conversation_id.as_deref(), Some("c_1111111111"));
        assert_eq!(decoded.response_id.as_deref(), Some("r_latest_9999"));
        assert_eq!(decoded.candidate_id.as_deref(), Some("rc_latest_999"));
    }
}

#[test]
fn stream_decoder_handles_multi_chunk_and_protobuf_wire_strings() {
    let payload = "c_5cfcad310dd46012\x00r_209c8b0fd09553da\x00rc_0f68debc536922d9\x00Hey! What can I help you with today?";
    let b64 = base64::engine::general_purpose::STANDARD.encode(payload.as_bytes());
    let stream = format!("[[8,[\"{b64}\"]]]");
    let reply = decode_process_session_response(&stream, "gemini-4-carbon");
    assert_eq!(reply.conversation_id.as_deref(), Some("c_5cfcad310dd46012"));
    assert_eq!(reply.response_id.as_deref(), Some("r_209c8b0fd09553da"));
    assert_eq!(reply.candidate_id.as_deref(), Some("rc_0f68debc536922d9"));
    assert_eq!(reply.text, "Hey! What can I help you with today?");

    let long_reply = "Here is a 65+ char reply with [[nested_brackets]] & ]]] inside it!!";
    let mut proto = Vec::new();
    for (tag, s) in [
        (0x0au8, "c_9999999999"),
        (0x12u8, "r_8888888888"),
        (0x1au8, "rc_7777777777"),
        (0x22u8, long_reply),
    ] {
        proto.push(tag);
        proto.push(u8::try_from(s.len()).expect("short len"));
        proto.extend_from_slice(s.as_bytes());
    }
    let b64_proto = base64::engine::general_purpose::STANDARD.encode(&proto);
    let multi_packet = format!("30\n[[0,[\"noop\"]],[1,[\"{b64_proto}\"]]]18\n[[2,[\"close\"]]]");
    let decoded = decode_process_session_response(&multi_packet, "gemini-4-carbon");
    assert_eq!(decoded.conversation_id.as_deref(), Some("c_9999999999"));
    assert_eq!(decoded.response_id.as_deref(), Some("r_8888888888"));
    assert_eq!(decoded.candidate_id.as_deref(), Some("rc_7777777777"));
    assert_eq!(decoded.text, long_reply);
}

#[derive(Default)]
struct RecordingTransport {
    posted_urls: Mutex<Vec<String>>,
    posted_bodies: Mutex<Vec<String>>,
    recorded_headers: Mutex<Vec<Vec<(String, String)>>>,
    fail_poll_with_url: Mutex<bool>,
}

impl HttpTransport for RecordingTransport {
    fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        self.posted_urls.lock().expect("lock").push(url.to_string());
        self.recorded_headers
            .lock()
            .expect("lock")
            .push(headers.to_vec());
        let body_str = String::from_utf8_lossy(body).into_owned();
        self.posted_bodies.lock().expect("lock").push(body_str);
        if url.contains("X-HTTP-Session-Id=gsessionid") {
            let mut resp_headers = HashMap::new();
            resp_headers.insert(
                "x-http-session-id".to_string(),
                "gsess_secret_1".to_string(),
            );
            Ok(RawHttpResponse {
                headers: resp_headers,
                body: "40\n[[0,[\"c\",\"sid_secret_1\",\"\",8,15,30000]]]".to_string(),
            })
        } else {
            Ok(RawHttpResponse {
                headers: HashMap::new(),
                body: "[]".to_string(),
            })
        }
    }

    fn get(
        &self,
        url: &str,
        headers: &[(String, String)],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        if url.ends_with("/app") {
            return Ok(RawHttpResponse {
                headers: HashMap::new(),
                body: String::new(),
            });
        }
        self.posted_urls.lock().expect("lock").push(url.to_string());
        self.recorded_headers
            .lock()
            .expect("lock")
            .push(headers.to_vec());
        if *self.fail_poll_with_url.lock().expect("lock") {
            return Err(DomainError::Upstream(format!("GET {url} failed: 403")));
        }
        let payload =
            "c_5cfcad310dd46012\x00r_next_99999999\x00rc_next_88888888\x00Continued reply!";
        let b64 = base64::engine::general_purpose::STANDARD.encode(payload.as_bytes());
        Ok(RawHttpResponse {
            headers: HashMap::new(),
            body: format!("45\n[[1,[\"{b64}\"]]]"),
        })
    }
}

#[test]
fn live_client_sends_api_key_on_all_steps_joins_query_safely_and_redacts_tokens() {
    let transport = Arc::new(RecordingTransport::default());
    let client = LiveGeminiClient::with_transport(transport.clone());
    let cfg = GeminiConfig {
        base_url: "https://gemini.google.com/u/2/app".to_string(),
        process_session_url: "https://geminiweb-pa.clients6.google.com/v1/processSession?alt=proto"
            .to_string(),
        cookie: "__Secure-1PSID=abc; __Secure-3PAPISID=papisid_123".to_string(),
        api_key: "AIzaSyTest".to_string(),
        ..GeminiConfig::default()
    };
    let cont = ConversationContext::new(
        "c_5cfcad310dd46012",
        Some("r_prev_11111111"),
        Some("rc_prev_22222222"),
    )
    .expect("continuation");

    let reply = client
        .send_prompt(&cfg, "Continue our chat", "gemini-4-carbon", Some(&cont))
        .expect("send_prompt succeeds");
    assert_eq!(reply.text, "Continued reply!");
    assert_eq!(reply.conversation_id.as_deref(), Some("c_5cfcad310dd46012"));
    assert_eq!(reply.response_id.as_deref(), Some("r_next_99999999"));

    // Verify all 3 steps included x-goog-api-key, clean RFC 6454 Origin, and single '?' in URL
    let urls = transport.posted_urls.lock().expect("lock").clone();
    assert_eq!(urls.len(), 3);
    for u in &urls {
        assert_eq!(u.matches('?').count(), 1, "URL had duplicate '?': {u}");
        assert!(u.contains("alt=proto&"));
    }

    let hdrs = transport.recorded_headers.lock().expect("lock").clone();
    assert_eq!(hdrs.len(), 3);
    for step_hdrs in &hdrs {
        assert!(step_hdrs
            .iter()
            .any(|(k, v)| k == "x-goog-api-key" && v == "AIzaSyTest"));
        assert!(step_hdrs
            .iter()
            .any(|(k, v)| k == "origin" && v == "https://gemini.google.com"));
    }

    let bodies = transport.posted_bodies.lock().expect("lock").clone();
    assert_eq!(bodies.len(), 2);
    let b64_frame = extract_form_param(&bodies[1], "req0___data__").expect("req0___data__ param");
    let raw_frame = base64::engine::general_purpose::STANDARD
        .decode(b64_frame)
        .expect("base64 frame");
    let (sent_prompt, sent_ctx) = decode_prompt_frame(&raw_frame).expect("valid protobuf frame");
    assert_eq!(sent_prompt, "Continue our chat");
    assert_eq!(sent_ctx, Some(cont));

    // Verify gsessionid and SID are redacted on upstream error
    *transport.fail_poll_with_url.lock().expect("lock") = true;
    let err = client
        .send_prompt(&cfg, "Trigger poll failure", "gemini-4-carbon", None)
        .expect_err("poll fails");
    let err_msg = err.to_string();
    assert!(!err_msg.contains("gsess_secret_1"));
    assert!(!err_msg.contains("sid_secret_1"));
    assert!(err_msg.contains("gsessionid=[REDACTED]"));
    assert!(err_msg.contains("SID=[REDACTED]"));

    assert_eq!(
        append_query_params("https://gemini.google.com/v1?a=1", "b=2"),
        "https://gemini.google.com/v1?a=1&b=2"
    );
    assert_eq!(
        redact_upstream_error("https://x?gsessionid=sec1&SID=sec2&VER=8"),
        "https://x?gsessionid=[REDACTED]&SID=[REDACTED]&VER=8"
    );
}

#[test]
fn title_derivation_and_sha256_turn_fingerprint() {
    assert_eq!(derive_title_from_prompt(""), "Untitled Gemini Task");
    assert_eq!(derive_title_from_prompt("Hello\nWorld"), "Hello");
    let multi_byte = "🦀".repeat(65);
    let derived = derive_title_from_prompt(&multi_byte);
    assert!(derived.ends_with("..."));
    assert_eq!(derived.chars().count(), 63);

    let fp1 = compute_turn_fingerprint("c_1", Some("r_1"), "hello");
    let fp2 = compute_turn_fingerprint("c_1", Some("r_1"), "different prompt");
    let fp3 = compute_turn_fingerprint("c_1", None, "hello");
    assert_eq!(fp1.len(), 64);
    assert_eq!(fp1, fp2);
    assert_ne!(fp1, fp3);
}
