#![allow(clippy::expect_used)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ocr_reader::adapters::{DefaultAdapterFactory, DefaultImageCodec};
use ocr_reader::domain::{OcrConfig, TesseractInfo};
use ocr_reader::handlers::handle_request;
use ocr_reader::http_server::start_http_listener;
use ocr_reader::ports::{
    EngineInput, EngineOutput, ImageFetcherPort, OcrEnginePort, VisionFallbackPort,
};
use ocr_reader::preprocess::PureRustPreprocessor;
use ocr_reader::service::OcrService;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

const DIGITS_PNG: &[u8] = include_bytes!("fixtures/digits_482910.png");
const CODE_DARK_PNG: &[u8] = include_bytes!("fixtures/code_AB73K9.png");
const TEXT_PNG: &[u8] = include_bytes!("fixtures/text_hello_world.png");

fn decode_resp_json(resp: &Value) -> (u16, Value) {
    let status = u16::try_from(resp["status"].as_u64().expect("status")).expect("u16");
    let body = resp["body"].as_str().expect("body str");
    (status, serde_json::from_str(body).expect("json body"))
}

fn make_prod_service() -> OcrService {
    OcrService::new(
        OcrConfig::default(),
        Arc::new(PureRustPreprocessor),
        Arc::new(DefaultImageCodec),
        Arc::new(DefaultAdapterFactory),
    )
}

#[test]
fn real_tesseract_health_ocr_number_code_text_and_batch() {
    let svc = make_prod_service();

    let (h_status, h_json) = decode_resp_json(&handle_request(
        &json!({ "method": "GET", "path": "/custom/ocr-reader/health" }),
        &svc,
    ));
    assert_eq!(h_status, 200);
    assert_eq!(h_json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(h_json["engines"]["tesseract"]["available"], true);

    // Numeric OCR
    let (n_status, n_json) = decode_resp_json(&handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/ocr-reader/ocr/number",
            "headers": { "content-type": "application/json" },
            "body": json!({ "image_base64": STANDARD.encode(DIGITS_PNG) }).to_string()
        }),
        &svc,
    ));
    assert_eq!(n_status, 200);
    assert_eq!(n_json["ok"], true);
    assert_eq!(n_json["engine_used"], "tesseract");
    assert_eq!(n_json["value"], "482910", "got: {n_json}");
    assert!(n_json["confidence"].as_f64().unwrap_or(0.0) >= 80.0);

    // Dark-background auto-inverted alphanumeric code OCR
    let (c_status, c_json) = decode_resp_json(&handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/ocr-reader/ocr/code",
            "headers": { "content-type": "application/json" },
            "body": json!({
                "image_base64": STANDARD.encode(CODE_DARK_PNG),
                "multi_pass": true
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(c_status, 200);
    assert_eq!(c_json["code"], "AB73K9", "got: {c_json}");
    assert!(
        c_json["preprocess_applied"]
            .as_str()
            .unwrap_or("")
            .contains("invert"),
        "expected dark-background auto-invert, got: {c_json}"
    );

    // General text + structured bounding boxes via data URI
    let (t_status, t_json) = decode_resp_json(&handle_request(
        &json!({
            "method": "POST",
            "path": "/ocr",
            "headers": { "content-type": "application/json" },
            "body": json!({
                "image_base64": format!("data:image/png;base64,{}", STANDARD.encode(TEXT_PNG)),
                "mode": "text",
                "include_words": true
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(t_status, 200);
    let txt = t_json["text"].as_str().unwrap_or("");
    assert!(
        txt.contains("HELLO") && txt.contains("12345"),
        "got: {t_json}"
    );
    let empty: &[Value] = &[];
    assert_ne!(
        t_json["words"].as_array().expect("words array").as_slice(),
        empty
    );
    assert_ne!(
        t_json["lines"].as_array().expect("lines array").as_slice(),
        empty
    );
    assert_eq!(t_json["numbers"], json!(["12345"]));
}

#[test]
fn batch_ssrf_and_mcp_tool_roundtrip() {
    let svc = make_prod_service();

    // Batch OCR with partial SSRF rejection
    let (b_status, b_json) = decode_resp_json(&handle_request(
        &json!({
            "method": "POST",
            "path": "/ocr/batch",
            "headers": { "content-type": "application/json" },
            "body": json!({
                "items": [
                    { "id": "ok1", "image_base64": STANDARD.encode(DIGITS_PNG), "mode": "number" },
                    { "id": "bad1", "image_url": "http://127.0.0.1/secret.png" }
                ]
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(b_status, 200);
    assert_eq!(b_json["total"], 2);
    assert_eq!(b_json["succeeded"], 1);
    assert_eq!(b_json["failed"], 1);
    assert_eq!(b_json["results"][0]["result"]["value"], "482910");
    assert_eq!(b_json["results"][1]["code"], "ssrf_blocked");

    // MCP tool call adapter
    let (m_status, m_json) = decode_resp_json(&handle_request(
        &json!({
            "method": "POST",
            "path": "/tools/call",
            "headers": { "content-type": "application/json" },
            "body": json!({
                "name": "ocr-reader__read_number",
                "arguments": { "image_base64": STANDARD.encode(DIGITS_PNG) }
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(m_status, 200);
    assert_eq!(m_json["isError"], false);
    let inner: Value =
        serde_json::from_str(m_json["content"][0]["text"].as_str().expect("mcp text"))
            .expect("mcp json");
    assert_eq!(inner["value"], "482910");

    // Streamable HTTP JSON-RPC 2.0 MCP endpoint (/mcp)
    let (init_status, init_json) = decode_resp_json(&handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/ocr-reader/mcp",
            "headers": { "content-type": "application/json" },
            "body": json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(init_status, 200);
    assert_eq!(init_json["result"]["serverInfo"]["name"], "ocr-reader");
    assert_eq!(
        init_json["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn standalone_http_handles_raw_png_and_multipart() {
    let svc = Arc::new(make_prod_service());
    let mut handle = start_http_listener("127.0.0.1", 0, svc).expect("bind http");
    let port = handle.port();

    // 1. Raw image/png binary upload
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let head = format!(
        "POST /ocr/number HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        DIGITS_PNG.len()
    );
    stream.write_all(head.as_bytes()).expect("write head");
    stream.write_all(DIGITS_PNG).expect("write png");
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).expect("read resp");
    assert!(raw_resp.starts_with("HTTP/1.1 200 OK"), "resp: {raw_resp}");
    assert!(
        raw_resp.contains("\"value\":\"482910\""),
        "resp: {raw_resp}"
    );

    // 2. Multipart/form-data upload
    let boundary = "----OcrTestBoundary";
    let mut mp = Vec::new();
    mp.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"mode\"\r\n\r\ncode\r\n")
            .as_bytes(),
    );
    mp.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"image\"; filename=\"code.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .as_bytes(),
    );
    mp.extend_from_slice(CODE_DARK_PNG);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let mut s2 = TcpStream::connect(("127.0.0.1", port)).expect("connect 2");
    let h2 = format!(
        "POST /ocr HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        mp.len()
    );
    s2.write_all(h2.as_bytes()).expect("write h2");
    s2.write_all(&mp).expect("write mp");
    let mut resp2 = String::new();
    s2.read_to_string(&mut resp2).expect("read resp2");
    assert!(resp2.starts_with("HTTP/1.1 200 OK"), "resp2: {resp2}");
    assert!(resp2.contains("\"code\":\"AB73K9\""), "resp2: {resp2}");

    handle.shutdown();
}

struct LowConfEngine;
impl OcrEnginePort for LowConfEngine {
    fn recognize(
        &self,
        _input: EngineInput<'_>,
    ) -> Result<EngineOutput, ocr_reader::domain::DomainError> {
        Ok(EngineOutput {
            raw_text: "???".to_string(),
            confidence: 18.0,
            lines: Vec::new(),
            words: Vec::new(),
        })
    }
    fn probe(&self) -> TesseractInfo {
        TesseractInfo {
            available: true,
            version: Some("mock".into()),
            languages: vec!["eng".into()],
        }
    }
}

struct UnusedFetcher;
impl ImageFetcherPort for UnusedFetcher {
    fn fetch_image(
        &self,
        _url: &str,
        _max_bytes: usize,
        _timeout_ms: u64,
    ) -> Result<(Vec<u8>, ocr_reader::domain::ImageFormat), ocr_reader::domain::DomainError> {
        Err(ocr_reader::domain::DomainError::UrlFetchDisabled)
    }
}

#[test]
fn vision_fallback_triggers_on_low_confidence_via_loopback_mock() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock vision");
    let addr = listener.local_addr().expect("addr");
    let server = thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let body = r#"{"choices":[{"message":{"content":"774920"}}]}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes());
        }
    });

    let cfg = OcrConfig {
        vision_enabled: true,
        vision_api_url: format!("http://{addr}/v1/chat/completions"),
        vision_model: "mock-vlm".to_string(),
        default_min_confidence: 70.0,
        ..OcrConfig::default()
    };
    let vision: Arc<dyn VisionFallbackPort> =
        Arc::new(ocr_reader::engines::VisionFallbackAdapter::new(
            true,
            &cfg.vision_api_url,
            "",
            &cfg.vision_model,
        ));
    let svc = OcrService::with_ports(
        cfg,
        Arc::new(PureRustPreprocessor),
        Arc::new(DefaultImageCodec),
        Arc::new(LowConfEngine),
        Arc::new(UnusedFetcher),
        vision,
    );

    let (status, json_body) = decode_resp_json(&handle_request(
        &json!({
            "method": "POST",
            "path": "/ocr/number",
            "headers": { "content-type": "application/json" },
            "body": json!({ "image_base64": STANDARD.encode(DIGITS_PNG) }).to_string()
        }),
        &svc,
    ));
    let _ = server.join();
    assert_eq!(status, 200);
    assert_eq!(json_body["engine_used"], "vision");
    assert_eq!(json_body["fallback_triggered"], true);
    assert_eq!(json_body["value"], "774920");
}

#[test]
fn stdio_stream_binary_framing_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_ocr-reader");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ocr-reader");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let req = json!({ "id": "req-1", "method": "GET", "path": "/health" });
    writeln!(stdin, "{req}").expect("write req");
    stdin.flush().expect("flush");
    drop(stdin);

    let mut line = String::new();
    reader.read_line(&mut line).expect("read line");
    let resp: Value = serde_json::from_str(line.trim()).expect("valid json resp");
    assert_eq!(resp["id"], "req-1");
    assert_eq!(resp["status"], 200);

    let status = child.wait().expect("wait");
    assert!(status.success());
}

#[test]
fn docs_html_json_catalog_and_openapi_spec() {
    let svc = make_prod_service();

    let html_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/ocr-reader/docs" }),
        &svc,
    );
    assert_eq!(html_resp["status"], 200);
    assert!(html_resp["headers"]["content-type"]
        .as_str()
        .unwrap_or("")
        .contains("text/html"));
    assert!(html_resp["body"]
        .as_str()
        .unwrap_or("")
        .contains(env!("CARGO_PKG_VERSION")));

    let (cat_status, cat_json) = decode_resp_json(&handle_request(
        &json!({ "method": "GET", "path": "/docs?format=json" }),
        &svc,
    ));
    assert_eq!(cat_status, 200);
    assert_eq!(cat_json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(cat_json["openapi_url"], "openapi.json");

    let (oa_status, oa_json) = decode_resp_json(&handle_request(
        &json!({ "method": "GET", "path": "/custom/ocr-reader/openapi.json" }),
        &svc,
    ));
    assert_eq!(oa_status, 200);
    assert_eq!(oa_json["openapi"], "3.1.0");
    assert_eq!(oa_json["info"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(oa_json["paths"].get("/ocr/number").is_some());
}

#[test]
fn config_patch_preserves_defaults_on_blank_strings() {
    let svc = make_prod_service();
    let (status, body) = decode_resp_json(&handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/ocr-reader/config",
            "headers": { "content-type": "application/json" },
            "body": json!({
                "default_lang": "   ",
                "tesseract_bin": "",
                "http_host": ""
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(status, 200);
    assert_eq!(body["config"]["default_lang"], "eng");
    assert_eq!(body["config"]["tesseract_bin"], "tesseract");
    assert_eq!(body["config"]["http_host"], "127.0.0.1");
}
