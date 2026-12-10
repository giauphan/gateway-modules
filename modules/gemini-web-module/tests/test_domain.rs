use gemini_web_module::client::{decode_process_session_response, encode_prompt_frame};
use gemini_web_module::domain::{
    compute_sapisidhash, derive_title_from_prompt, extract_sapisid_from_cookie,
    validate_upstream_url, TaskId, TaskStatus,
};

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
fn sapisidhash_and_cookie_extraction() {
    let cookie = "__Secure-1PSID=abc; SAPISID=test_sapi_val; SID=xyz";
    let sid = extract_sapisid_from_cookie(cookie).expect("SAPISID present");
    assert_eq!(sid, "test_sapi_val");

    let hash = compute_sapisidhash(&sid, "https://gemini.google.com/", 1_700_000_000)
        .expect("hash computed");
    assert!(hash.starts_with("SAPISIDHASH 1700000000_"));
    assert!(hash.ends_with("_u"));
    assert_eq!(hash.len(), "SAPISIDHASH 1700000000_".len() + 40 + 2);
}

#[test]
fn ssrf_protection_blocks_private_and_non_https() {
    assert!(validate_upstream_url("https://gemini.google.com").is_ok());
    assert!(
        validate_upstream_url("https://geminiweb-pa.clients6.google.com/v1/processSession").is_ok()
    );
    assert!(validate_upstream_url("http://gemini.google.com").is_err());
    assert!(validate_upstream_url("https://localhost/api").is_err());
    assert!(validate_upstream_url("https://127.0.0.1/api").is_err());
    assert!(validate_upstream_url("https://10.0.0.1/api").is_err());
    assert!(validate_upstream_url("https://192.168.1.5/api").is_err());
    assert!(validate_upstream_url("https://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_upstream_url("https://127.0.0.1?x").is_err());
    assert!(validate_upstream_url("https://127.0.0.1#x").is_err());
    assert!(validate_upstream_url("https://127.0.0.1\\x").is_err());
}

#[test]
fn prompt_frame_and_stream_decoder() {
    let frame = encode_prompt_frame("hi");
    assert!(frame.ends_with(b"hi"));

    // Simulate WebChannel chunk with base64("c_5cfcad310dd46012\n r_209c8b0fd09553da\n rc_0f68debc536922d9\n Hey! What can I help you with today?")
    use base64::Engine as _;
    let payload = "c_5cfcad310dd46012\x00r_209c8b0fd09553da\x00rc_0f68debc536922d9\x00Hey! What can I help you with today?";
    let b64 = base64::engine::general_purpose::STANDARD.encode(payload.as_bytes());
    let stream = format!("[[8,[\"{b64}\"]]]");
    let reply = decode_process_session_response(&stream, "gemini-4-carbon");
    assert_eq!(reply.conversation_id.as_deref(), Some("c_5cfcad310dd46012"));
    assert_eq!(reply.response_id.as_deref(), Some("r_209c8b0fd09553da"));
    assert_eq!(reply.candidate_id.as_deref(), Some("rc_0f68debc536922d9"));
    assert_eq!(reply.text, "Hey! What can I help you with today?");

    // Multi-line and single-word replies should both be preserved
    let multiline = "c_1234567890\x00r_1234567890\x00rc_1234567890\x00Line 1\nLine 2\n\tIndented";
    let b64_multi = base64::engine::general_purpose::STANDARD.encode(multiline.as_bytes());
    let reply_multi =
        decode_process_session_response(&format!("[[8,[\"{b64_multi}\"]]]"), "gemini-4-carbon");
    assert_eq!(reply_multi.text, "Line 1\nLine 2\n\tIndented");

    let single = "c_1234567890\x00r_1234567890\x00rc_1234567890\x00Yes";
    let b64_single = base64::engine::general_purpose::STANDARD.encode(single.as_bytes());
    let reply_single =
        decode_process_session_response(&format!("[[8,[\"{b64_single}\"]]]"), "gemini-4-carbon");
    assert_eq!(reply_single.text, "Yes");
}

#[test]
fn title_derivation_truncates_cleanly() {
    assert_eq!(derive_title_from_prompt(""), "Untitled Gemini Task");
    assert_eq!(derive_title_from_prompt("Hello\nWorld"), "Hello");
}
