#![allow(clippy::expect_used)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ocr_reader::domain::{
    detect_image_format, extract_by_mode, is_forbidden_ip, sanitize_whitelist,
    validate_and_parse_url, validate_crop, validate_image_bytes, validate_lang, validate_psm,
    CropRect, ImageFormat, OcrLang, OcrMode, PageSegMode,
};
use ocr_reader::engines::parse_tesseract_tsv;
use ocr_reader::multipart::{extract_multipart_boundary, parse_multipart};
use ocr_reader::rpc::decode_base64_image;
use std::net::IpAddr;

#[test]
fn magic_byte_detection_and_rejection() {
    assert_eq!(
        detect_image_format(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00]),
        Some(ImageFormat::Png)
    );
    assert_eq!(
        detect_image_format(&[0xFF, 0xD8, 0xFF, 0xE0]),
        Some(ImageFormat::Jpeg)
    );
    assert_eq!(
        detect_image_format(b"GIF89a\x01\x00"),
        Some(ImageFormat::Gif)
    );
    assert_eq!(
        detect_image_format(b"RIFF\x10\x00\x00\x00WEBP"),
        Some(ImageFormat::Webp)
    );
    assert_eq!(detect_image_format(b"BM\x00\x00"), Some(ImageFormat::Bmp));
    assert_eq!(
        detect_image_format(&[b'I', b'I', 0x2A, 0x00]),
        Some(ImageFormat::Tiff)
    );
    assert_eq!(detect_image_format(b"<svg></svg>"), None);
    assert!(validate_image_bytes(b"<html>nope</html>", 1024).is_err());
    assert!(validate_image_bytes(&[], 1024).is_err());
    assert!(validate_image_bytes(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A], 4).is_err());
}

#[test]
fn base64_data_uri_decode_works() {
    let fake_png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    let uri = format!("data:image/png;base64,{}", STANDARD.encode(fake_png));
    let (decoded, fmt) = decode_base64_image(&uri, 1024).expect("decode data uri");
    assert_eq!(fmt, ImageFormat::Png);
    assert_eq!(decoded, fake_png);
    assert!(decode_base64_image("data:image/png,notbase64", 1024).is_err());
    assert!(decode_base64_image("   ", 1024).is_err());
}

#[test]
fn validation_guards_lang_psm_whitelist_crop() {
    assert_eq!(validate_lang("eng").expect("eng"), "eng");
    assert_eq!(validate_lang("eng+vie").expect("eng+vie"), "eng+vie");
    assert_eq!(
        OcrLang::parse("eng+vie").expect("newtype").as_str(),
        "eng+vie"
    );
    assert!(OcrLang::parse("-c bad").is_err());
    assert!(validate_lang("-c foo").is_err());
    assert!(validate_lang("eng++vie").is_err());
    assert!(validate_lang("eng;rm -rf /").is_err());
    assert_eq!(validate_psm(7).expect("psm 7"), 7);
    assert_eq!(PageSegMode::parse(7).expect("psm newtype").value(), 7);
    assert!(PageSegMode::parse(14).is_err());
    assert!(validate_psm(14).is_err());
    assert_eq!(sanitize_whitelist("0123\n45\t6").expect("clean"), "0123456");
    assert!(validate_crop(
        CropRect {
            x: 10,
            y: 10,
            width: 50,
            height: 20
        },
        100,
        100
    )
    .is_ok());
    assert!(validate_crop(
        CropRect {
            x: 90,
            y: 10,
            width: 50,
            height: 20
        },
        100,
        100
    )
    .is_err());
}

#[test]
fn ssrf_ip_and_url_blocking() {
    for blocked in [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.4.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let ip: IpAddr = blocked.parse().expect("valid ip literal");
        assert!(is_forbidden_ip(ip), "expected blocked IP: {blocked}");
    }

    let public_ip: IpAddr = "93.184.216.34".parse().expect("public ip");
    assert!(!is_forbidden_ip(public_ip));

    assert!(validate_and_parse_url("file:///etc/passwd", true).is_err());
    assert!(validate_and_parse_url("http://127.0.0.1:8080/a.png", true).is_err());
    assert!(validate_and_parse_url("http://localhost/a.png", true).is_err());
    assert!(validate_and_parse_url("https://user:pass@example.com/a.png", true).is_err());
    let ok = validate_and_parse_url("https://example.com/img.png?v=1", true).expect("public url");
    assert!(ok.https);
    assert_eq!(ok.host, "example.com");
    assert_eq!(ok.port, 443);
    assert_eq!(ok.path_and_query, "/img.png?v=1");
}

#[test]
fn extractor_handles_numbers_decimals_codes_and_text() {
    let num = extract_by_mode("48 29\n10", OcrMode::Number, false);
    assert_eq!(num.value.as_deref(), Some("482910"));
    assert_eq!(num.numbers, vec!["48", "29", "10"]);

    let dec = extract_by_mode("Total: -123.45 USD", OcrMode::Number, true);
    assert_eq!(dec.value.as_deref(), Some("-123.45"));
    assert_eq!(dec.numbers, vec!["-123.45"]);

    let code = extract_by_mode("AB 73 K9", OcrMode::Code, false);
    assert_eq!(code.code.as_deref(), Some("AB73K9"));

    let text = extract_by_mode("  OTP   is   918273  \n  Valid  ", OcrMode::Text, false);
    assert_eq!(text.text, "OTP is 918273\nValid");
    assert_eq!(text.numbers, vec!["918273"]);
    assert_eq!(text.candidates, vec!["918273"]);
}

#[test]
fn tesseract_tsv_parser_groups_lines_and_confidence() {
    let tsv = "\
level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext
4\t1\t1\t1\t1\t0\t10\t10\t100\t20\t-1\t
5\t1\t1\t1\t1\t1\t10\t10\t40\t20\t96.0\tHELLO
5\t1\t1\t1\t1\t2\t60\t12\t50\t18\t90.0\t1234
5\t1\t1\t1\t2\t1\t10\t40\t45\t20\t88.0\tWORLD";

    let parsed = parse_tesseract_tsv(tsv);
    assert_eq!(parsed.raw_text, "HELLO 1234\nWORLD");
    assert_eq!(parsed.words.len(), 3);
    assert_eq!(parsed.lines.len(), 2);
    assert_eq!(parsed.lines[0].bbox.x, 10);
    assert_eq!(parsed.lines[0].bbox.width, 100);
    assert!((parsed.confidence - 91.33).abs() < 0.1);
}

#[test]
fn multipart_parser_extracts_image_and_fields() {
    let ct = "multipart/form-data; boundary=----TestBound123";
    let boundary = extract_multipart_boundary(ct).expect("boundary");
    assert_eq!(boundary, "----TestBound123");

    let mut body = Vec::new();
    body.extend_from_slice(b"------TestBound123\r\n");
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"mode\"\r\n\r\n");
    body.extend_from_slice(b"number\r\n");
    body.extend_from_slice(b"------TestBound123\r\n");
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"image\"; filename=\"cap.png\"\r\nContent-Type: image/png\r\n\r\n",
    );
    body.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    body.extend_from_slice(b"\r\n------TestBound123--\r\n");

    let parsed = parse_multipart(&body, &boundary).expect("multipart parse");
    assert_eq!(
        parsed.fields.get("mode").map(String::as_str),
        Some("number")
    );
    assert_eq!(
        parsed.image_bytes.as_deref(),
        Some(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A][..])
    );
}

#[test]
fn ocr_config_normalize_defaults_repairs_blank_fields() {
    let mut cfg = ocr_reader::domain::OcrConfig {
        tesseract_bin: "  ".into(),
        default_lang: String::new(),
        http_host: String::new(),
        max_image_bytes: 0,
        max_image_pixels: 0,
        max_concurrency: 0,
        max_batch_size: 0,
        timeout_ms: 0,
        ..ocr_reader::domain::OcrConfig::default()
    };
    cfg.normalize_defaults();
    assert_eq!(cfg.tesseract_bin, "tesseract");
    assert_eq!(cfg.default_lang, "eng");
    assert_eq!(cfg.http_host, "127.0.0.1");
    assert!(cfg.max_image_bytes >= 1024);
    assert!(cfg.max_image_pixels >= 1024);
    assert!(cfg.max_concurrency >= 1);
    assert!(cfg.max_batch_size >= 1);
    assert!(cfg.timeout_ms >= 500);
}
