//! Unit & Integration Tests for RFC 5322 / RFC 2047 MIME Parsing, OTP Extraction, Links, and Domain Validation.

#![allow(clippy::expect_used)]

use email_multi_domain::domain::extract::{
    decode_html_entities, extract_links, extract_otp, normalize_since_ms, strip_html,
};
use email_multi_domain::domain::{constant_time_eq, DomainName, EmailAddress};
use email_multi_domain::mime::{decode_rfc2047_words, parse_raw_mime};
use std::borrow::Cow;

#[test]
fn domain_and_email_newtypes_enforce_rfc_validation() {
    let dom = DomainName::parse("  KingKingOne.DPDNS.org. ").expect("valid PSL subdomain");
    assert_eq!(dom.as_str(), "kingkingone.dpdns.org");

    assert!(DomainName::parse("").is_err());
    assert!(DomainName::parse("localhost").is_err());
    assert!(DomainName::parse("-bad.com").is_err());
    assert!(DomainName::parse("127.0.0.1").is_err());

    let email = EmailAddress::parse("Muse User <Test.User+1@GenroStore.com>").expect("valid email");
    assert_eq!(email.as_str(), "test.user+1@genrostore.com");
    assert_eq!(email.domain_str(), "genrostore.com");

    assert!(EmailAddress::parse("missing-at.com").is_err());
    assert!(EmailAddress::parse(".leadingdot@genrostore.com").is_err());
    assert!(EmailAddress::parse("double..dot@genrostore.com").is_err());
}

#[test]
fn constant_time_eq_rejects_empty_and_mismatched_lengths() {
    assert!(!constant_time_eq("", ""));
    assert!(!constant_time_eq("secret", ""));
    assert!(!constant_time_eq("", "secret"));
    assert!(!constant_time_eq("secret", "secret2"));
    assert!(constant_time_eq("fe_7x9m2k8p4v6n", "fe_7x9m2k8p4v6n"));
}

#[test]
fn strip_html_and_entities_preserve_zero_copy_fast_path() {
    let plain = "Plain text without tags or entities";
    assert!(matches!(strip_html(plain), Cow::Borrowed(_)));
    assert!(matches!(decode_html_entities(plain), Cow::Borrowed(_)));

    let html = r#"
        <html>
          <head><style>.hidden { display:none; }</style></head>
          <body>
            <script>console.log("ignore 999999");</script>
            <!-- comment 888888 -->
            <p>Xin ch&agrave;o &amp; welcome!</p>
            <div>Your verification code:&nbsp;<b>482-910</b></div>
            <p>&copy; 2026 GenroStore</p>
          </body>
        </html>
    "#;
    let stripped = strip_html(html);
    assert!(!stripped.contains("999999"));
    assert!(!stripped.contains("888888"));
    assert!(stripped.contains("482-910"));
    assert_eq!(extract_otp("Welcome", &stripped).as_deref(), Some("482910"));
}

#[test]
fn extract_otp_handles_vietnamese_google_and_copyright_years() {
    assert_eq!(
        extract_otp("Mã xác thực tài khoản", "Mã xác nhận của bạn là: 730194").as_deref(),
        Some("730194")
    );
    assert_eq!(
        extract_otp(
            "Google Verification",
            "G-518293 is your Google verification code."
        )
        .as_deref(),
        Some("518293")
    );
    assert_eq!(
        extract_otp("Receipt", "Copyright © 2026 Example Corp. Pin: 9042").as_deref(),
        Some("9042")
    );
    assert_eq!(
        extract_otp("Footer only", "© 2026 Example Inc. Code 55219").as_deref(),
        Some("55219")
    );
}

#[test]
fn extract_links_prioritizes_verification_and_filters_assets() {
    let html = r#"
        <a href="https://cdn.service.com/logo.png">Logo</a>
        <a href="https://service.com/home">Home</a>
        <a href="https://service.com/auth/verify?token=xyz987&amp;uid=42">Verify Email</a>
        <a href="https://service.com/unsubscribe?id=42">Unsubscribe</a>
    "#;
    let (verify, links) = extract_links("", html);
    assert_eq!(
        verify.as_deref(),
        Some("https://service.com/auth/verify?token=xyz987&uid=42")
    );
    assert_eq!(links.len(), 2);
    assert!(!links
        .iter()
        .any(|u| u.contains("logo.png") || u.contains("unsubscribe")));
}

#[test]
fn rfc2047_and_multipart_mime_decode_utf8_qp_base64_and_skip_attachments() {
    let subj = "=?UTF-8?B?TcOjIHjDoWMgdGjhu7Fj?= =?UTF-8?Q?_Muse_AI?=";
    assert_eq!(decode_rfc2047_words(subj), "Mã xác thực Muse AI");

    let raw_mime = concat!(
        "From: \"Muse Security\" <no-reply@muse.ai>\r\n",
        "To: worker_01@genrostore.com\r\n",
        "Subject: =?UTF-8?B?TcOjIHjDoWMgdGjhu7Fj?= =?UTF-8?Q?_Muse_AI?=\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"mix-bound\"\r\n",
        "\r\n",
        "--mix-bound\r\n",
        "Content-Type: multipart/alternative; boundary=\"alt-bound\"\r\n",
        "\r\n",
        "--alt-bound\r\n",
        "Content-Type: text/plain; charset=\"utf-8\"\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "\r\n",
        "Xin ch=C3=A0o! M=C3=A3 OTP c=E1=BB=A7a b=E1=BA=A1n l=C3=A0 =\r\n",
        "619402.\r\n",
        "--alt-bound\r\n",
        "Content-Type: text/html; charset=UTF-8\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "PHA+Q2xpY2sgaGVyZTogPGEgaHJlZj0iaHR0cHM6Ly9tdXNlLmFpL2NvbmZpcm0/dG9rZW49YWJj",
        "MTIzIj5Db25maXJtPC9hPjwvcD4=\r\n",
        "--alt-bound--\r\n",
        "--mix-bound\r\n",
        "Content-Type: text/plain; name=\"secret.txt\"\r\n",
        "Content-Disposition: attachment; filename=\"secret.txt\"\r\n",
        "\r\n",
        "Your OTP is 111111 (inside attachment, must be ignored)\r\n",
        "--mix-bound--\r\n"
    );

    let parsed = parse_raw_mime(raw_mime.as_bytes(), "");
    assert_eq!(parsed.sender, "no-reply@muse.ai");
    assert_eq!(parsed.sender_name, "Muse Security");
    assert_eq!(parsed.subject, "Mã xác thực Muse AI");
    assert_eq!(parsed.otp.as_deref(), Some("619402"));
    assert_eq!(
        parsed.verify_link.as_deref(),
        Some("https://muse.ai/confirm?token=abc123")
    );
    assert_eq!(parsed.header_recipients.len(), 1);
    assert_eq!(
        parsed.header_recipients[0].as_str(),
        "worker_01@genrostore.com"
    );
}

#[test]
fn normalize_since_converts_seconds_and_preserves_milliseconds() {
    assert_eq!(normalize_since_ms(None), 0);
    assert_eq!(normalize_since_ms(Some("-5")), 0);
    assert_eq!(normalize_since_ms(Some("1797240000")), 1_797_240_000_000);
    assert_eq!(normalize_since_ms(Some("1797240000123")), 1_797_240_000_123);
}
