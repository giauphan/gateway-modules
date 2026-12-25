//! Protocol Framing Tests: `stdio-stream` Adapter, Out-of-Process Binary Pipe, CSP Dashboard, DNS Diagnostics, and All 11 MCP Tools.

#![allow(clippy::expect_used, clippy::too_many_lines, clippy::similar_names)]

use email_multi_domain::handlers::handle_request;
use email_multi_domain::rpc::NO_STORE_CACHE_CONTROL;
use email_multi_domain::service::EmailMultiDomainService;
use email_multi_domain::storage::InMemoryMailStorage;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

fn make_test_service() -> EmailMultiDomainService {
    let store = Arc::new(InMemoryMailStorage::new());
    EmailMultiDomainService::new(store).expect("init in-memory service")
}

fn call_stdio(
    service: &EmailMultiDomainService,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Value {
    let mut req = json!({
        "id": "req-1",
        "method": method,
        "path": path,
        "headers": { "content-type": "application/json" }
    });
    if let Some(b) = body {
        req["body"] = Value::String(b.to_string());
    }
    handle_request(&req, service)
}

fn decode_body(resp: &Value) -> Value {
    let raw = resp["body"].as_str().expect("string body");
    serde_json::from_str(raw).expect("valid json body")
}

fn encode_dns_labels(name: &str, out: &mut Vec<u8>) {
    for label in name.trim_end_matches('.').split('.') {
        out.push(u8::try_from(label.len()).expect("label len"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

#[test]
fn stdio_health_ui_csp_and_mcp_jsonrpc_lifecycle_cover_all_11_tools() {
    let svc = make_test_service();

    let health = call_stdio(&svc, "GET", "/custom/email-multi-domain/health", None);
    assert_eq!(health["id"], "req-1");
    assert_eq!(health["status"], 200);
    assert_eq!(health["headers"]["cache-control"], NO_STORE_CACHE_CONTROL);
    let h_body = decode_body(&health);
    assert_eq!(h_body["status"], "healthy");
    assert_eq!(h_body["ok"], true);
    assert_eq!(h_body["version"], "0.2.1");

    let ui = call_stdio(&svc, "GET", "/custom/email-multi-domain/ui", None);
    assert_eq!(ui["status"], 200);
    assert_eq!(ui["headers"]["x-content-type-options"], "nosniff");
    assert_eq!(ui["headers"]["cache-control"], NO_STORE_CACHE_CONTROL);
    assert!(ui["headers"]["content-security-policy"]
        .as_str()
        .unwrap_or("")
        .contains("default-src 'self'"));
    let ui_html = ui["body"].as_str().unwrap_or("");
    assert!(ui_html.contains("Multi-Domain Catch-All Email"));
    assert!(ui_html.contains("DNS Config"));
    assert!(ui_html.contains("id=\"refreshBtn\""));
    assert!(ui_html.contains("id=\"autoRefreshBtn\""));
    assert!(ui_html.contains("id=\"syncBadge\""));
    assert!(ui_html.contains("cache: 'no-store'"));
    assert!(ui_html.contains("'_ts='"));
    assert!(ui_html.contains("data-action=\"test-dom\"") || ui_html.contains("/domains/test"));

    // Double-slash path normalization (`//domains` & `//mail?all=1&_ts=123`) must resolve cleanly.
    let double_slash_domains = call_stdio(&svc, "GET", "//domains?_ts=12345", None);
    assert_eq!(double_slash_domains["status"], 200);
    assert_eq!(
        double_slash_domains["headers"]["cache-control"],
        NO_STORE_CACHE_CONTROL
    );

    let batch_resp = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/mcp",
        Some(json!([
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-11-25" }
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }
        ])),
    );
    assert_eq!(batch_resp["status"], 200);
    let batch_arr = decode_body(&batch_resp);
    assert_eq!(batch_arr[0]["result"]["protocolVersion"], "2025-11-25");
    let tools = batch_arr[1]["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 11);

    let add_dom = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({
            "name": "email-multi-domain__add_domains",
            "arguments": {
                "domains": ["genrostore.com", "nghiengacha247.com"],
                "note": "primary pool"
            }
        })),
    );
    assert_eq!(add_dom["status"], 200);
    let add_dom_payload: Value = serde_json::from_str(
        decode_body(&add_dom)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert!(add_dom_payload["count"].as_u64().unwrap_or(0) >= 2);

    // Add a disabled domain and verify both ?enabled=1 and ?enabled_only=1 exclude it.
    let _ = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/domains",
        Some(json!({ "domain": "disabled.example.org", "enabled": false })),
    );
    let list_enabled_1 = decode_body(&call_stdio(
        &svc,
        "GET",
        "/custom/email-multi-domain/domains?enabled=1",
        None,
    ));
    let list_enabled_only = decode_body(&call_stdio(
        &svc,
        "GET",
        "/custom/email-multi-domain/domains?enabled_only=1",
        None,
    ));
    assert_eq!(list_enabled_1["count"], list_enabled_only["count"]);
    assert!(list_enabled_only["domains"]
        .as_array()
        .expect("domains")
        .iter()
        .all(|d| d["domain"] != "disabled.example.org"));

    let gen = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({
            "name": "generate_email",
            "arguments": { "domain": "genrostore.com", "prefix": "muse" }
        })),
    );
    let generated_payload: Value = serde_json::from_str(
        decode_body(&gen)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    let generated_addr = generated_payload["email"]
        .as_str()
        .expect("email")
        .to_string();
    assert!(generated_addr.starts_with("muse_"));
    assert!(generated_addr.ends_with("@genrostore.com"));

    let ingest = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({
            "name": "ingest_inbound_email",
            "arguments": {
                "to": generated_addr,
                "from": "Auth <no-reply@muse.ai>",
                "subject": "OTP Verification",
                "text": "Your one-time verification code is 529104. Click https://muse.ai/verify?code=529104"
            }
        })),
    );
    let ingest_payload: Value = serde_json::from_str(
        decode_body(&ingest)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(ingest_payload["inserted"], 1);
    let msg_id = ingest_payload["messages"][0]["id"]
        .as_str()
        .expect("id")
        .to_string();

    let otp_res = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({
            "name": "wait_for_otp",
            "arguments": { "to": generated_addr, "consume": true }
        })),
    );
    let otp_payload: Value = serde_json::from_str(
        decode_body(&otp_res)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(otp_payload["found"], true);
    assert_eq!(otp_payload["otp"], "529104");

    let get_one = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({ "name": "get_email", "arguments": { "id": msg_id } })),
    );
    let single_msg_payload: Value = serde_json::from_str(
        decode_body(&get_one)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(single_msg_payload["message"]["is_read"], true);

    let list_all = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({ "name": "list_emails", "arguments": { "domain": "genrostore.com" } })),
    );
    let list_payload: Value = serde_json::from_str(
        decode_body(&list_all)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(list_payload["count"], 1);

    let list_doms = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({ "name": "list_domains", "arguments": {} })),
    );
    assert_eq!(list_doms["status"], 200);

    let status_tool = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({ "name": "get_server_status", "arguments": {} })),
    );
    let status_payload: Value = serde_json::from_str(
        decode_body(&status_tool)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(status_payload["email_count"], 1);

    let del_mail = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({ "name": "delete_emails", "arguments": { "id": msg_id } })),
    );
    let del_payload: Value = serde_json::from_str(
        decode_body(&del_mail)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(del_payload["deleted"], 1);

    let rem_dom = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({
            "name": "remove_domain",
            "arguments": { "domain": "nghiengacha247.com", "purge_emails": true }
        })),
    );
    let rem_payload: Value = serde_json::from_str(
        decode_body(&rem_dom)["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(rem_payload["removed"], true);

    let nul_attack = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/mcp",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "get_email",
                "arguments": { "id": "bad\u{0000}id" }
            }
        })),
    );
    assert_eq!(nul_attack["status"], 400);
    assert_eq!(decode_body(&nul_attack)["error"]["code"], -32602);
}

#[test]
fn domain_self_test_verifies_rfc1035_udp_mx_and_a_plus_otp_roundtrip() {
    let svc = make_test_service();
    svc.update_config(&json!({
        "public_server_ip": "132.226.92.23",
        "smtp_hostname": "mail.kingkingone.dpdns.org",
        "strict_domain_allowlist": true,
        "domains": ["kingkingone.dpdns.org", "xinrojohn.qd.je"]
    }))
    .expect("update config");

    // Ephemeral local UDP mock DNS server answering 1 MX query + 1 A query.
    let dns_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock dns");
    dns_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let dns_addr = dns_sock.local_addr().expect("local addr");

    let dns_thread = std::thread::spawn(move || {
        let mut buf = [0_u8; 512];
        for _ in 0..2 {
            let Ok((n, peer)) = dns_sock.recv_from(&mut buf) else {
                break;
            };
            if n < 16 {
                continue;
            }
            let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
            let mut resp = Vec::with_capacity(128);
            resp.extend_from_slice(&buf[0..2]); // tx_id
            resp.extend_from_slice(&0x8180_u16.to_be_bytes()); // standard response, no error
            resp.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT = 1
            resp.extend_from_slice(&1_u16.to_be_bytes()); // ANCOUNT = 1
            resp.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
            resp.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT
            resp.extend_from_slice(&buf[12..n]); // echo original question

            // Answer NAME = pointer to question offset 12 (0xC00C)
            resp.extend_from_slice(&0xC00C_u16.to_be_bytes());
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&1_u16.to_be_bytes()); // CLASS IN
            resp.extend_from_slice(&300_u32.to_be_bytes()); // TTL 300

            if qtype == 15 {
                let mut rdata = Vec::new();
                rdata.extend_from_slice(&10_u16.to_be_bytes());
                encode_dns_labels("mail.kingkingone.dpdns.org", &mut rdata);
                resp.extend_from_slice(&u16::try_from(rdata.len()).expect("rdlen").to_be_bytes());
                resp.extend_from_slice(&rdata);
            } else {
                resp.extend_from_slice(&4_u16.to_be_bytes());
                resp.extend_from_slice(&[132, 226, 92, 23]);
            }
            let _ = dns_sock.send_to(&resp, peer);
        }
    });

    let report = svc
        .test_domain("xinrojohn.qd.je", true, Some(dns_addr))
        .expect("test_domain succeeds");
    dns_thread.join().expect("join mock dns");

    assert_eq!(report["ok"], true);
    assert_eq!(report["allowlist_ok"], true);
    assert_eq!(report["dns_ok"], true);
    assert_eq!(report["pipeline_ok"], true);
    assert_eq!(report["ready_for_internet_mail"], true);
    assert_eq!(report["dns"]["uses_shared_mx"], true);
    assert_eq!(report["dns"]["mx_host"], "mail.kingkingone.dpdns.org.");
    assert_eq!(report["steps"][2]["cleaned"], 1);

    // Probe email must have been automatically cleaned up.
    let snap = svc.status_snapshot().expect("snapshot");
    assert_eq!(snap["email_count"], 0);

    // Verify HTTP /domains/test route & MCP test_domain validation error on missing/bad domain.
    let bad_http = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/domains/test",
        Some(json!({})),
    );
    assert_eq!(bad_http["status"], 400);

    let mcp_bad = call_stdio(
        &svc,
        "POST",
        "/custom/email-multi-domain/tools/call",
        Some(json!({ "name": "test_domain", "arguments": { "domain": "invalid_domain" } })),
    );
    assert_eq!(decode_body(&mcp_bad)["isError"], true);
}

#[test]
fn out_of_process_stdio_binary_roundtrip_succeeds() {
    let temp_dir = std::env::temp_dir().join(format!("emd_stdio_proc_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).expect("mkdir");

    let bin = env!("CARGO_BIN_EXE_email-multi-domain");
    let mut child = Command::new(bin)
        .args(["--smtp-port", "0", "--http-port", "0"])
        .env("EMAIL_MULTI_DOMAIN_BASE_DIR", &temp_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn email-multi-domain");

    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        let req_line = json!({
            "id": "proc-1",
            "method": "GET",
            "path": "/custom/email-multi-domain/health"
        })
        .to_string();
        writeln!(stdin, "{req_line}").expect("write stdin");
    }

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).expect("read stdout");

    let status = child.wait().expect("wait child");
    assert!(status.success());

    let parsed: Value = serde_json::from_str(&resp_line).expect("parse frame");
    assert_eq!(parsed["id"], "proc-1");
    assert_eq!(parsed["status"], 200);
    assert_eq!(parsed["headers"]["cache-control"], NO_STORE_CACHE_CONTROL);
    assert_eq!(decode_body(&parsed)["status"], "healthy");

    if let Err(e) = std::fs::remove_dir_all(&temp_dir) {
        eprintln!("cleanup warning: {e}");
    }
}
