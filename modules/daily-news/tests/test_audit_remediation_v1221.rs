use daily_news::date::{parse_boundary_datetime, parse_iso_to_epoch};
use daily_news::domain::{clean_html_entities, extract_main_text, ModuleConfig};
use daily_news::handlers::handle_request;
use daily_news::redis::{
    read_resp_array_strings, read_resp_stream_entries, read_resp_value, RedisFeedProvider,
    RespValue,
};
use daily_news::research_readiness::verification::parse_attestation_envelope;
use daily_news::rpc::try_parse_request_body;
use daily_news::scoring::CandidateScorer;
use daily_news::service::DailyNewsService;
use daily_news::source_capture::{
    extract_article_title, extract_html_published_at, HttpSourceCaptureAdapter,
};
use daily_news::storage::InMemoryStorageAdapter;
use daily_news::ui::sanitize_url;
use daily_news::url::{is_safe_url, parse_flexible_ipv4};
use daily_news::{FeedFetcherPort, LiveFeedFetcher, RawNewsItem, SourceCapturePort};
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn test_cli_version_flags_exit_immediately_without_reading_stdin() {
    for flag in ["--version", "-V"] {
        let child = Command::new(env!("CARGO_BIN_EXE_daily-news"))
            .arg(flag)
            .stdin(Stdio::piped()) // Keep stdin open without EOF to prove non-blocking exit
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("Failed to spawn daily-news with version flag");

        let output = child
            .wait_with_output()
            .expect("Failed waiting on --version");
        assert!(output.status.success(), "Flag {flag} must exit 0");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            stdout.trim(),
            format!("daily-news {}", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn test_run_sh_cross_arch_selection_and_cargo_fallback() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let run_sh_src = fs::read_to_string(manifest_dir.join("run.sh")).expect("read run.sh");

    let tmp = std::env::temp_dir().join(format!("dn_run_sh_test_{}", uuid::Uuid::new_v4()));
    let bin_dir = tmp.join("fake_bin");
    let rel_dir = tmp.join("target").join("release");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&rel_dir).unwrap();

    let run_sh = tmp.join("run.sh");
    fs::write(&run_sh, run_sh_src).unwrap();
    fs::set_permissions(&run_sh, fs::Permissions::from_mode(0o755)).unwrap();

    // Precompiled binary stub: Deliberately invalid / simulated arm64 script marker
    let pre_bin = tmp.join("daily-news");
    fs::write(&pre_bin, "#!/bin/sh\necho PRECOMPILED_ARM64_EXEC\n").unwrap();
    fs::set_permissions(&pre_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // Target release binary stub
    let rel_bin = rel_dir.join("daily-news");
    fs::write(&rel_bin, "#!/bin/sh\necho TARGET_RELEASE_EXEC\n").unwrap();
    fs::set_permissions(&rel_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // Fake `uname` reporting Linux x86_64
    let fake_uname = bin_dir.join("uname");
    fs::write(
        &fake_uname,
        "#!/bin/sh\ncase \"$1\" in -s) echo Linux ;; *) echo x86_64 ;; esac\n",
    )
    .unwrap();
    fs::set_permissions(&fake_uname, fs::Permissions::from_mode(0o755)).unwrap();

    // Fake `cargo` stub
    let fake_cargo = bin_dir.join("cargo");
    fs::write(&fake_cargo, "#!/bin/sh\necho CARGO_FALLBACK_EXEC \"$*\"\n").unwrap();
    fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", bin_dir.display());

    // Case 1: On x86_64, even if ./daily-news is touched AFTER target/release/daily-news,
    // run.sh MUST prefer target/release/daily-news and NEVER execute ./daily-news!
    thread::sleep(Duration::from_millis(20));
    fs::write(&pre_bin, "#!/bin/sh\necho PRECOMPILED_ARM64_EXEC\n").unwrap();
    fs::set_permissions(&pre_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let out_x86 = Command::new("/bin/sh")
        .arg(&run_sh)
        .arg("--version")
        .env("PATH", &test_path)
        .output()
        .unwrap();
    assert!(out_x86.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_x86.stdout).trim(),
        "TARGET_RELEASE_EXEC"
    );

    // Case 2: On x86_64 without target/release/daily-news, run.sh MUST fall back to cargo
    // and MUST NOT attempt to exec ./daily-news!
    fs::remove_file(&rel_bin).unwrap();
    let out_x86_fallback = Command::new("/bin/sh")
        .arg(&run_sh)
        .arg("--version")
        .env("PATH", &test_path)
        .output()
        .unwrap();
    assert!(out_x86_fallback.status.success());
    assert!(String::from_utf8_lossy(&out_x86_fallback.stdout).contains("CARGO_FALLBACK_EXEC"));

    // Case 3: On Linux aarch64, when ./daily-news exists and no target/release exists, exec ./daily-news
    fs::write(
        &fake_uname,
        "#!/bin/sh\ncase \"$1\" in -s) echo Linux ;; *) echo aarch64 ;; esac\n",
    )
    .unwrap();
    fs::set_permissions(&fake_uname, fs::Permissions::from_mode(0o755)).unwrap();
    let out_arm = Command::new("/bin/sh")
        .arg(&run_sh)
        .env("PATH", &test_path)
        .output()
        .unwrap();
    assert!(out_arm.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_arm.stdout).trim(),
        "PRECOMPILED_ARM64_EXEC"
    );

    // Case 4: On aarch64, when target/release/daily-news is newer (-nt), prefer target/release!
    thread::sleep(Duration::from_millis(1100));
    fs::write(&rel_bin, "#!/bin/sh\necho NEWER_TARGET_RELEASE_EXEC\n").unwrap();
    fs::set_permissions(&rel_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let out_arm_newer = Command::new("/bin/sh")
        .arg(&run_sh)
        .env("PATH", &test_path)
        .output()
        .unwrap();
    assert!(out_arm_newer.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_arm_newer.stdout).trim(),
        "NEWER_TARGET_RELEASE_EXEC"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_sync_version_script_supports_module_and_skip_build_flags() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repo root");
    let script_src = fs::read_to_string(repo_root.join("scripts").join("sync-version.sh"))
        .expect("read sync-version.sh");

    let tmp_root = std::env::temp_dir().join(format!("dn_sync_ver_{}", uuid::Uuid::new_v4()));
    let scripts_dir = tmp_root.join("scripts");
    let mod_dir = tmp_root.join("modules").join("sample-mod");
    let docs_dir = mod_dir.join("docs");
    fs::create_dir_all(&scripts_dir).unwrap();
    fs::create_dir_all(&docs_dir).unwrap();

    let script_path = scripts_dir.join("sync-version.sh");
    fs::write(&script_path, script_src).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        mod_dir.join("Cargo.toml"),
        "[package]\nname = \"sample-mod\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        mod_dir.join("Cargo.lock"),
        "[[package]]\nname = \"other\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"sample-mod\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    fs::write(
        mod_dir.join("module.json"),
        "{\n  \"id\": \"sample-mod\",\n  \"version\": \"1.0.0\"\n}\n",
    )
    .unwrap();
    fs::write(
        docs_dir.join("API_REFERENCE.md"),
        "Supported by `sample-mod` (v1.0.0).\n\"version\": \"1.0.0\"\n\"adapter_version\": \"1.0.0\"\n",
    )
    .unwrap();
    fs::write(
        docs_dir.join("MODULE_FLOW_AND_SPEC.md"),
        "**Module Version**: 1.0.0\n",
    )
    .unwrap();
    fs::write(
        docs_dir.join("flowchart.html"),
        "<span class=\"badge-version\">v1.0.0</span>\n",
    )
    .unwrap();
    fs::write(
        tmp_root.join("README.md"),
        "| **`sample-mod`** | Sample | `1.0.0` |\n",
    )
    .unwrap();

    let out = Command::new(&script_path)
        .args(["--module", "sample-mod", "--skip-build", "2.4.6"])
        .output()
        .expect("execute sync-version.sh");
    assert!(
        out.status.success(),
        "sync-version.sh failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(fs::read_to_string(mod_dir.join("Cargo.toml"))
        .unwrap()
        .contains("version = \"2.4.6\""));
    assert!(fs::read_to_string(mod_dir.join("Cargo.lock"))
        .unwrap()
        .contains("name = \"sample-mod\"\nversion = \"2.4.6\""));
    assert!(fs::read_to_string(mod_dir.join("module.json"))
        .unwrap()
        .contains("\"version\": \"2.4.6\""));
    assert!(fs::read_to_string(docs_dir.join("API_REFERENCE.md"))
        .unwrap()
        .contains("(v2.4.6)"));
    assert!(fs::read_to_string(docs_dir.join("MODULE_FLOW_AND_SPEC.md"))
        .unwrap()
        .contains("**Module Version**: 2.4.6"));
    assert!(fs::read_to_string(docs_dir.join("flowchart.html"))
        .unwrap()
        .contains("v2.4.6</span>"));
    assert!(fs::read_to_string(tmp_root.join("README.md"))
        .unwrap()
        .contains("`2.4.6`"));

    let _ = fs::remove_dir_all(&tmp_root);
}

#[test]
fn test_utf8_multibyte_slicing_never_panics_in_attestation_and_html_extractors() {
    // 'İ' (U+0130, 2 UTF-8 bytes) lowercases to "i\u{307}" (3 UTF-8 bytes),
    // which previously shifted byte indices and panicked `&text[start_idx..end_idx]`.
    // Also includes multi-byte line prefixes ("🔍 Note: ...") inside the envelope
    // which previously panicked `line[..prefix.len()]` in `extract_kv`.
    let unicode_audit = concat!(
        "İstanbul Research Lab Ⱥ K 🚀 — Empirical latency audit report.\n",
        "-----BEGIN GATEWAY FETCH ATTESTATION-----\n",
        "🔍 Note: multi-byte prefix line that must not panic extract_kv\n",
        "Ümlaut: value\n",
        "Version: 1\n",
        "URL: https://certik.com/reports/audit-1\n",
        "Final-URL: https://certik.com/reports/audit-1\n",
        "Content-SHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        "Fetched-At: 1796920000\n",
        "Issuer: CertiK\n",
        "Key-ID: gateway-fetcher-root-1\n",
        "Signature: deadbeef01020304\n",
        "-----END GATEWAY FETCH ATTESTATION-----\n"
    );

    let parsed = parse_attestation_envelope(unicode_audit).expect(
        "Attestation preceded by length-changing UTF-8 characters must parse without panicking",
    );
    assert_eq!(parsed.issuer, "CertiK");
    assert_eq!(parsed.url, "https://certik.com/reports/audit-1");

    // HTML title and meta date extraction surrounded by multi-byte UTF-8 and tricky `<title-bar>` / quoted `>`
    let unicode_html = r#"<!DOCTYPE html>
<html>
<head>
<title-bar>🚀 Fake Navigation Title</title-bar>
<title data-expr="a > b">İstanbul &amp; 東京 Rust&#x27;s &#8212; 4x Speedup</title>
<meta name="note" content="🔥🚀✨🎯💡🧠🔬📊"><meta property="article:published_time" content="2026-12-10T08:30:00Z">
</head>
<body><p>日本語テキストと絵文字 🚀 でも安全に抽出されることを確認します。</p></body>
</html>"#;

    let title = extract_article_title(unicode_html).expect("extract title safely");
    assert_eq!(title, "İstanbul & 東京 Rust's — 4x Speedup");
    assert_eq!(
        extract_html_published_at(unicode_html).as_deref(),
        Some("2026-12-10T08:30:00Z")
    );
    let main_text = extract_main_text(unicode_html);
    assert!(main_text.contains("日本語テキストと絵文字"));
    assert_eq!(
        clean_html_entities("&amp;lt;script&amp;gt;"),
        "&lt;script&gt;"
    );
}

/// Accepts at most one connection, giving up after `timeout` so a mock server thread can
/// never block `join()` forever when the client fails closed before connecting.
fn accept_once_within(listener: &TcpListener, timeout: Duration) -> Option<TcpStream> {
    listener.set_nonblocking(true).ok()?;
    let started = Instant::now();
    while started.elapsed() < timeout {
        match listener.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
    None
}

#[test]
fn test_ssrf_blocks_trailing_dot_userinfo_spoofing_flexible_ips_and_protocol_relative_redirects() {
    let tmp_dir = std::env::temp_dir().join(format!("dn_ssrf_v1221_{}", uuid::Uuid::new_v4()));
    let adapter = HttpSourceCaptureAdapter::new(&tmp_dir);

    // 1. Trailing-dot FQDN bypasses
    for blocked_host in [
        "https://localhost./admin",
        "https://sub.localhost./admin",
        "https://api.internal./keys",
        "https://node.local./data",
        "https://metadata.google.internal./computeMetadata/v1/",
    ] {
        assert!(
            adapter.is_safe_capture_url(blocked_host).is_err(),
            "Capture SSRF guard must block trailing-dot local host: {blocked_host}"
        );
    }

    // 2. Userinfo `@` spoofing & WHATWG backslash `\` authority confusion
    let mut allowed = HashSet::new();
    allowed.insert("docs.anthropic.com".to_string());
    for spoofed in [
        "https://docs.anthropic.com@169.254.169.254/latest/meta-data",
        "https://169.254.169.254@docs.anthropic.com/en/docs",
        r"https://evil.example.com\@docs.anthropic.com/en/docs",
        "http://user:pass@127.0.0.1:4444/api",
    ] {
        assert!(
            !is_safe_url(spoofed, Some(&allowed)),
            "is_safe_url(allowed) must reject spoofed authority: {spoofed}"
        );
        assert!(
            !is_safe_url(spoofed, None),
            "is_safe_url(None) must reject userinfo/backslash authority: {spoofed}"
        );
        assert!(
            adapter.is_safe_capture_url(spoofed).is_err(),
            "is_safe_capture_url must reject spoofed authority: {spoofed}"
        );
    }

    // 3. Flexible IPv4 notations (hex, octal, shorthand, CGNAT, 0.0.0.0, broadcast) & IPv6 mappings/zones
    assert_eq!(
        parse_flexible_ipv4("0xa9fea9fe")
            .map(|ip| ip.to_string())
            .as_deref(),
        Some("169.254.169.254")
    );
    assert_eq!(
        parse_flexible_ipv4("0177.0.0.1")
            .map(|ip| ip.to_string())
            .as_deref(),
        Some("127.0.0.1")
    );
    for ip_url in [
        "https://0x7f000001/admin",
        "https://0177.0.0.1/admin",
        "https://127.1/admin",
        "https://0xa9.0xfe.0xa9.0xfe/latest",
        "https://169.254.43518/latest",
        "https://100.64.0.1/cgnat",
        "https://100.127.255.254/cgnat",
        "https://0.0.0.0/zero",
        "https://255.255.255.255/broadcast",
        "https://[::1]/loopback",
        "https://[fc00::1]/ula",
        "https://[fd12:3456::1]/ula",
        "https://[fe80::1]/linklocal",
        "https://[fe80::1%25eth0]/zone",
        "https://[::ffff:169.254.169.254]/mapped",
        "https://[::169.254.169.254]/compat",
        "https://[64:ff9b:1::10.0.0.1]/nat64",
    ] {
        assert!(
            adapter.is_safe_capture_url(ip_url).is_err(),
            "Capture SSRF guard must block restricted IP literal: {ip_url}"
        );
    }

    // 4. Protocol-relative HTTP redirect `Location: //169.254.169.254/latest/meta-data`
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Some(mut stream) = accept_once_within(&listener, Duration::from_secs(5)) {
            let mut req_buf = [0u8; 512];
            let _ = stream.read(&mut req_buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: //169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let test_adapter = HttpSourceCaptureAdapter::new(&tmp_dir).with_allow_http(true);
    let cap_res = test_adapter
        .capture_source(&format!("http://127.0.0.1:{port}/start"))
        .unwrap();
    assert!(
        cap_res.fetch_status.starts_with("SSRF_REDIRECT_BLOCKED"),
        "Protocol-relative redirect to metadata IP must be blocked as SSRF, got: {}",
        cap_res.fetch_status
    );
    let _ = server.join();

    // 5. FeedFetcher & ModuleConfig refuse SSRF bases before any network request:
    // `is_safe_url` rejects metadata IPs and the shared agent's resolver rejects loopback.
    let mut cfg = ModuleConfig::default();
    assert!(
        cfg.apply_updates_validated(&json!({ "reddit_base_url": "http://169.254.169.254" }))
            .is_err(),
        "ModuleConfig must reject SSRF reddit_base_url"
    );
    for blocked_base in ["http://169.254.169.254", "http://127.0.0.1:9"] {
        let fetcher = LiveFeedFetcher::new(Some(blocked_base.to_string()));
        let items = fetcher.fetch_sources(&["github".to_string()], 5).unwrap();
        assert!(
            items.is_empty(),
            "NewsNow base {blocked_base} must fail closed before any request"
        );
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_redis_resp_partial_reads_crlf_binary_safety_errors_and_key_injection_defense() {
    // 1. Unit parser checks: -ERR, $-1 nil bulk strings, embedded CRLF inside payload, and bad trailer rejection
    let err_frame = b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";
    let mut err_reader = BufReader::new(&err_frame[..]);
    assert!(matches!(
        read_resp_value(&mut err_reader),
        Ok(RespValue::Error(msg)) if msg.contains("WRONGTYPE")
    ));
    let mut err_arr_reader = BufReader::new(&err_frame[..]);
    assert!(read_resp_array_strings(&mut err_arr_reader).is_none());

    // Array with $-1 nil element and embedded \r\n inside JSON bulk payload
    let payload_with_crlf =
        "{\"title\":\"Line1\\r\\nLine2\r\nEmbedded\",\"url\":\"https://example.com/1\"}";
    let mixed_array = format!(
        "*3\r\n$-1\r\n${}\r\n{}\r\n$24\r\n{{\"title\":\"Second Entry\"}}\r\n",
        payload_with_crlf.len(),
        payload_with_crlf
    );
    let mut arr_reader = BufReader::new(mixed_array.as_bytes());
    let parsed_list = read_resp_array_strings(&mut arr_reader).expect("parse mixed array");
    assert_eq!(parsed_list.len(), 2);
    assert!(parsed_list[0].contains("Embedded"));
    assert!(parsed_list[1].contains("Second Entry"));

    // Corrupt bulk string missing CRLF trailer must fail closed
    let bad_trailer = b"$5\r\nhelloXX";
    let mut bad_reader = BufReader::new(&bad_trailer[..]);
    assert!(read_resp_value(&mut bad_reader).is_err());

    // Single-JSON-field Redis Stream entry (`payload` field containing JSON object)
    let stream_json =
        r#"{"title":"Stream Single Payload Story","url":"https://openai.com/blog/stream"}"#;
    let stream_resp = format!(
        "*1\r\n*2\r\n$15\r\n1796920000000-0\r\n*2\r\n$7\r\npayload\r\n${}\r\n{}\r\n",
        stream_json.len(),
        stream_json
    );
    let mut stream_reader = BufReader::new(stream_resp.as_bytes());
    let stream_entries = read_resp_stream_entries(&mut stream_reader).expect("parse stream");
    assert_eq!(stream_entries.len(), 1);
    assert_eq!(stream_entries[0].0, "1796920000000-0");

    // 2. CRLF command injection in Redis key blocked in both Config and RedisFeedProvider
    let mut cfg = ModuleConfig::default();
    assert!(
        cfg.apply_updates_validated(&json!({ "redis_key": "news:incoming\r\nFLUSHALL\r\n" }))
            .is_err(),
        "ModuleConfig must reject CRLF injection in redis_key"
    );

    let accepted_conn = Arc::new(AtomicBool::new(false));
    let accepted_clone = accepted_conn.clone();
    let inj_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let inj_port = inj_listener.local_addr().unwrap().port();
    let _ = inj_listener.set_nonblocking(true);

    let bad_provider = RedisFeedProvider::new(
        &format!("redis://127.0.0.1:{inj_port}/0"),
        "news:incoming\r\n*1\r\n$8\r\nFLUSHALL\r\n",
        "list",
    );
    let bad_items = bad_provider.fetch_items(5);
    assert!(bad_items.is_empty());
    if inj_listener.accept().is_ok() {
        accepted_clone.store(true, Ordering::SeqCst);
    }
    assert!(
        !accepted_conn.load(Ordering::SeqCst),
        "RedisFeedProvider must abort before connecting when key contains CRLF"
    );

    // 3. Live TCP partial-read dripping test (2 bytes at a time) with AUTH + XREVRANGE
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Ok((mut sock, _)) = tcp_listener.accept() {
            let mut buf = [0u8; 256];
            // Read AUTH command
            let n = sock.read(&mut buf).unwrap_or(0);
            let auth_req = String::from_utf8_lossy(&buf[..n]);
            assert!(auth_req.contains("AUTH") && auth_req.contains("s3cr3t"));
            sock.write_all(b"+OK\r\n").unwrap();
            sock.flush().unwrap();

            // Read XREVRANGE command
            let _ = sock.read(&mut buf);
            let inner = "{\"title\":\"Dripped Partial Socket News 🚀\",\"url\":\"https://arxiv.org/abs/2612.00001\"}";
            let full_resp = format!(
                "*1\r\n*2\r\n$15\r\n1796920000000-0\r\n*2\r\n$4\r\ndata\r\n${}\r\n{}\r\n",
                inner.len(),
                inner
            );
            for chunk in full_resp.as_bytes().chunks(3) {
                sock.write_all(chunk).unwrap();
                sock.flush().unwrap();
                thread::sleep(Duration::from_millis(1));
            }
        }
    });

    let provider = RedisFeedProvider::new(
        &format!("redis://default:s3cr3t@127.0.0.1:{tcp_port}/0"),
        "news:stream",
        "stream",
    );
    let items = provider.fetch_items(5);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Dripped Partial Socket News 🚀");
    assert_eq!(items[0].url, "https://arxiv.org/abs/2612.00001");
    let _ = server.join();
}

struct EmptyFetcher;
impl FeedFetcherPort for EmptyFetcher {
    fn fetch_raw_items(&self, _limit: usize) -> Result<Vec<RawNewsItem>, String> {
        Ok(vec![])
    }
}

#[test]
fn test_date_edge_cases_rpc_percent_decoding_and_ui_control_char_xss() {
    // Date edge cases
    assert!(parse_iso_to_epoch("2026-12-10t08:30:00z").is_ok());
    assert!(parse_iso_to_epoch("2026-12-10T08:30:00.125+0530").is_ok());
    assert!(parse_iso_to_epoch("2026-12-10T08:30:00+053099").is_err());
    assert!(parse_iso_to_epoch("2026-12-10T08:30:00ZZ").is_err());
    assert!(parse_iso_to_epoch("2026-12-10T08:30:00:00Z").is_err());
    assert!(parse_iso_to_epoch("2026-12-10T08:30:00.xyzZ").is_err());

    let unpadded_start = parse_boundary_datetime("2026-12-5", false).unwrap();
    let unpadded_end = parse_boundary_datetime("2026-12-5", true).unwrap();
    assert_eq!(unpadded_end - unpadded_start, 86399);

    // RPC percent-decoding & preserving string types for numeric `key` and `id`
    let parsed_body = try_parse_request_body(
        &json!({}),
        "from_date=2026-12-01T00%3A00%3A00Z&topics=agent_tool_use%2Ccontext_memory&key=123456&id=50346981&limit=7",
    )
    .expect("parse query");
    assert_eq!(parsed_body["from_date"], "2026-12-01T00:00:00Z");
    assert_eq!(parsed_body["topics"], "agent_tool_use,context_memory");
    assert_eq!(parsed_body["key"].as_str(), Some("123456"));
    assert_eq!(parsed_body["id"].as_str(), Some("50346981"));
    assert_eq!(parsed_body["limit"].as_i64(), Some(7));

    // UI control-character URL injection rejected
    assert_eq!(
        sanitize_url("https://example.com/ok"),
        "https://example.com/ok"
    );
    assert_eq!(sanitize_url("https://example.com/\r\nalert(1)"), "#");
    assert_eq!(sanitize_url("javascript:alert(1)"), "#");

    // Handler inverted date bounds on POST /api/v1/candidates rejected with 400
    let svc = DailyNewsService::new(
        Arc::new(EmptyFetcher),
        Arc::new(InMemoryStorageAdapter::new()),
        CandidateScorer::default(),
    );
    let tmp = std::env::temp_dir().join("dn_cand_bounds_test");
    let resp = handle_request(
        json!({
            "path": "/api/v1/candidates?from_date=2026-12-10&to_date=2026-12-01",
            "method": "POST",
            "body": json!({ "items": [] }).to_string()
        }),
        &svc,
        &tmp,
    );
    assert_eq!(resp["status"], 400);
}
