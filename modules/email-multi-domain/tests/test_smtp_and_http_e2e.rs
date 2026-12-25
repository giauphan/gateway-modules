//! End-to-End Integration Tests: Live TCP ESMTP (`STARTTLS`), `SQLite` WAL, Write-Only Webhook Auth, and Instant Long-Polling.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use email_multi_domain::domain::DomainName;
use email_multi_domain::http_server::start_http_listener_on;
use email_multi_domain::service::EmailMultiDomainService;
use email_multi_domain::smtp::start_smtp_listener;
use email_multi_domain::smtp::tls::build_starttls_server_config;
use email_multi_domain::storage::SqliteMailStorage;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct AcceptSelfSignedVerifier;

impl ServerCertVerifier for AcceptSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        let prov = rustls::crypto::ring::default_provider();
        prov.signature_verification_algorithms.supported_schemes()
    }
}

fn send_http_req(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(k);
        raw.push_str(": ");
        raw.push_str(v);
        raw.push_str("\r\n");
    }
    raw.push_str("Connection: close\r\n\r\n");
    raw.push_str(body);
    stream.write_all(raw.as_bytes()).expect("write http");

    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read http");
    let (head, resp_body) = resp.split_once("\r\n\r\n").expect("http split");
    let status_line = head.lines().next().expect("status line");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse()
        .expect("parse code");
    (code, resp_body.to_string())
}

fn read_smtp_reply<R: BufRead>(reader: &mut R) -> String {
    let mut full = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("smtp read_line");
        assert!(n > 0, "unexpected EOF from SMTP server");
        full.push_str(&line);
        if line.len() >= 4 && line.as_bytes()[3] == b' ' {
            return full;
        }
    }
}

#[test]
fn live_esmtp_starttls_long_poll_and_strict_domain_isolation_work_end_to_end() {
    let temp_dir = std::env::temp_dir().join(format!("emd_e2e_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    let db_path = temp_dir.join("gateway.db");

    let storage = Arc::new(SqliteMailStorage::open(&db_path).expect("sqlite open"));
    let service = Arc::new(EmailMultiDomainService::new(storage).expect("service init"));

    service
        .update_config(&json!({
            "api_key": "admin_secret_key_123",
            "inbound_key": "write_only_webhook_tok_456",
            "strict_domain_allowlist": true,
            "public_server_ip": "203.0.113.55",
            "smtp_hostname": "mx.genrostore.com",
            "domains": ["genrostore.com", "kingkingone.dpdns.org"]
        }))
        .expect("update config");

    let blocked_dom = DomainName::parse("disabled.dpdns.org").expect("dom");
    service
        .add_domains(&[blocked_dom], false, "disabled")
        .expect("add disabled");

    let tls_cfg = build_starttls_server_config(&temp_dir, true, "", "", "mx.genrostore.com");
    let mut smtp_handle = start_smtp_listener(
        "127.0.0.1",
        0,
        "mx.genrostore.com".to_string(),
        tls_cfg,
        Arc::clone(&service),
    )
    .expect("bind smtp");
    let mut http_handle =
        start_http_listener_on("127.0.0.1", 0, Arc::clone(&service)).expect("bind http");

    let smtp_port = smtp_handle.port();
    let http_port = http_handle.port();

    let (h_code, h_body) = send_http_req(http_port, "GET", "/health", &[], "");
    assert_eq!(h_code, 200);
    let h_json: Value = serde_json::from_str(&h_body).expect("health json");
    assert_eq!(h_json["ok"], true);
    assert_eq!(h_json["smtp_listening"], true);

    let (unauth_code, _) = send_http_req(
        http_port,
        "GET",
        "/otp?to=alice@genrostore.com&key=write_only_webhook_tok_456",
        &[],
        "",
    );
    assert_eq!(unauth_code, 401);

    let poll_thread = std::thread::spawn(move || {
        let started = Instant::now();
        let (code, body) = send_http_req(
            http_port,
            "GET",
            "/otp?to=alice@genrostore.com&wait=5&consume=1",
            &[("Authorization", "Bearer admin_secret_key_123")],
            "",
        );
        (code, body, started.elapsed())
    });

    std::thread::sleep(Duration::from_millis(80));

    let tcp = TcpStream::connect(("127.0.0.1", smtp_port)).expect("connect smtp");
    tcp.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("smtp timeout");
    let mut reader = BufReader::new(tcp);
    let banner = read_smtp_reply(&mut reader);
    assert!(banner.starts_with("220 "));

    reader
        .get_mut()
        .write_all(b"EHLO client.test\r\n")
        .expect("ehlo");
    let ehlo_resp = read_smtp_reply(&mut reader);
    assert!(ehlo_resp.contains("250-SIZE"));

    if smtp_handle.has_starttls() {
        assert!(ehlo_resp.contains("250-STARTTLS"));
        reader
            .get_mut()
            .write_all(b"STARTTLS\r\n")
            .expect("starttls");
        let tls_ready = read_smtp_reply(&mut reader);
        assert!(tls_ready.starts_with("220 "));

        let raw_tcp = reader.into_inner();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptSelfSignedVerifier))
                .with_no_client_auth(),
        );
        let server_name = ServerName::try_from("mx.genrostore.com").expect("sni");
        let client_conn = ClientConnection::new(client_cfg, server_name).expect("tls client");
        let mut tls_reader = BufReader::new(StreamOwned::new(client_conn, raw_tcp));

        tls_reader
            .get_mut()
            .write_all(b"EHLO secure.client.test\r\n")
            .expect("tls ehlo");
        let post_tls_ehlo = read_smtp_reply(&mut tls_reader);
        assert!(!post_tls_ehlo.contains("STARTTLS"));

        tls_reader
            .get_mut()
            .write_all(b"MAIL FROM:<verify@platform.io> BODY=8BITMIME\r\n")
            .expect("mail from");
        assert!(read_smtp_reply(&mut tls_reader).starts_with("250 "));

        tls_reader
            .get_mut()
            .write_all(b"RCPT TO:<bob@unlisted.org>\r\n")
            .expect("rcpt unlisted");
        assert!(read_smtp_reply(&mut tls_reader).starts_with("550 "));

        tls_reader
            .get_mut()
            .write_all(b"RCPT TO:<bob@disabled.dpdns.org>\r\n")
            .expect("rcpt disabled");
        assert!(read_smtp_reply(&mut tls_reader).starts_with("550 "));

        tls_reader
            .get_mut()
            .write_all(b"RCPT TO:<Alice@GenroStore.com>\r\n")
            .expect("rcpt ok");
        assert!(read_smtp_reply(&mut tls_reader).starts_with("250 "));

        tls_reader.get_mut().write_all(b"DATA\r\n").expect("data");
        assert!(read_smtp_reply(&mut tls_reader).starts_with("354 "));

        let mime_payload = concat!(
            "From: Platform Auth <verify@platform.io>\r\n",
            "To: Alice@GenroStore.com\r\n",
            "Subject: Confirm your login\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "..Leading dot line\r\n",
            "Your verification code is 842917.\r\n",
            "Verify at https://platform.io/verify?token=tok_live_99\r\n",
            ".\r\n"
        );
        tls_reader
            .get_mut()
            .write_all(mime_payload.as_bytes())
            .expect("write mime");
        assert!(read_smtp_reply(&mut tls_reader).starts_with("250 "));

        tls_reader.get_mut().write_all(b"QUIT\r\n").expect("quit");
        assert!(read_smtp_reply(&mut tls_reader).starts_with("221 "));
    } else {
        reader
            .get_mut()
            .write_all(b"MAIL FROM:<verify@platform.io>\r\n")
            .expect("mail from");
        assert!(read_smtp_reply(&mut reader).starts_with("250 "));
        reader
            .get_mut()
            .write_all(b"RCPT TO:<Alice@GenroStore.com>\r\n")
            .expect("rcpt");
        assert!(read_smtp_reply(&mut reader).starts_with("250 "));
        reader.get_mut().write_all(b"DATA\r\n").expect("data");
        assert!(read_smtp_reply(&mut reader).starts_with("354 "));
        reader
            .get_mut()
            .write_all(b"Subject: Login\r\n\r\n..Leading dot line\r\nCode: 842917 https://platform.io/verify?token=tok_live_99\r\n.\r\n")
            .expect("mime");
        assert!(read_smtp_reply(&mut reader).starts_with("250 "));
    }

    let (poll_code, poll_body, elapsed) = poll_thread.join().expect("join poll");
    assert_eq!(poll_code, 200);
    assert!(
        elapsed < Duration::from_millis(1500),
        "wakeup took {elapsed:?}"
    );
    let poll_json: Value = serde_json::from_str(&poll_body).expect("poll json");
    assert_eq!(poll_json["found"], true);
    assert_eq!(poll_json["otp"], "842917");
    assert_eq!(
        poll_json["verify_link"],
        "https://platform.io/verify?token=tok_live_99"
    );
    assert!(poll_json["text"]
        .as_str()
        .unwrap_or("")
        .contains(".Leading dot line"));

    let (second_code, second_body) = send_http_req(
        http_port,
        "GET",
        "/otp?to=alice@genrostore.com&unread=1",
        &[("X-API-Key", "admin_secret_key_123")],
        "",
    );
    assert_eq!(second_code, 200);
    let second_json: Value = serde_json::from_str(&second_body).expect("second json");
    assert_eq!(second_json["found"], false);

    let webhook_payload = json!({
        "recipients": ["u1@kingkingone.dpdns.org"],
        "from": {"text": "Cloudflare Forwarder <cf@service.org>"},
        "subject": "Activation Code",
        "text": "Use passcode 391048 to activate."
    })
    .to_string();
    let (wh_code, wh_body) = send_http_req(
        http_port,
        "POST",
        "/inbound?token=write_only_webhook_tok_456",
        &[("Content-Type", "application/json")],
        &webhook_payload,
    );
    assert_eq!(wh_code, 200);
    let wh_json: Value = serde_json::from_str(&wh_body).expect("wh json");
    assert_eq!(wh_json["inserted"], 1);

    let (txt_code, txt_otp) = send_http_req(
        http_port,
        "GET",
        "/otp?to=u1@kingkingone.dpdns.org&format=text",
        &[("X-API-Key", "admin_secret_key_123")],
        "",
    );
    assert_eq!(txt_code, 200);
    assert_eq!(txt_otp, "391048");

    smtp_handle.shutdown();
    http_handle.shutdown();
    if let Err(e) = std::fs::remove_dir_all(&temp_dir) {
        eprintln!("temp cleanup warning: {e}");
    }
}
