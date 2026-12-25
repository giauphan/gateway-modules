//! Dedicated regression tests for all Critical and High bug fixes:
//! 1. `rediss://` fail-closed rejection and single `BufReader` pipelined `AUTH` + `SELECT <db>` + `LRANGE`
//! 2. Trailing unsigned attestation text rejection, signed-body-only corroboration, and strict issuer anti-spoofing
//! 3. SQLite `try_is_consumed` active `RESERVED` lease inclusion and `u64::MAX` overflow-safe lease expiry
//! 4. Concurrent `source_capture` UUID staging safety, `ModuleConfig` `redis_url` SSRF validation,
//!    `handoff` strict action + case-insensitive/non-empty `Idempotency-Key`, and `main.rs` 4 MiB stdin framing cap.

use daily_news::domain::{
    compute_sha256, ClaimEvidence, EvidenceRef, ModuleConfig, NormalizedCandidate,
    VerificationRecord,
};
use daily_news::handlers::handle_request;
use daily_news::redis::RedisFeedProvider;
use daily_news::research_readiness::{
    check_audit_provenance_level_with_resolver, create_signed_gateway_attestation,
    global_trust_store, is_audit_artifact_corroborated, is_audit_source_verified_with_resolver,
    parse_attestation_envelope, AuditProvenanceStatus, TrustedKey,
};
use daily_news::scoring::CandidateScorer;
use daily_news::service::DailyNewsService;
use daily_news::source_capture::HttpSourceCaptureAdapter;
use daily_news::storage::SqliteStorageAdapter;
use daily_news::StoragePort;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

mod common;
use common::make_temp_dir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn test_rediss_rejected_fail_closed_and_single_bufreader_preserves_pipelined_bytes() -> TestResult {
    // 1. `rediss://` MUST fail closed BEFORE connecting over plaintext TcpStream
    let connected = Arc::new(AtomicBool::new(false));
    let connected_flag = connected.clone();
    let tls_listener = TcpListener::bind("127.0.0.1:0")?;
    let tls_port = tls_listener.local_addr()?.port();
    tls_listener.set_nonblocking(true)?;

    let tls_provider = RedisFeedProvider::new(
        &format!("rediss://default:top_secret_token@127.0.0.1:{tls_port}/0"),
        "news:incoming",
        "list",
    );
    let tls_items = tls_provider.fetch_items(5);
    assert!(tls_items.is_empty(), "rediss:// must fail closed");
    if tls_listener.accept().is_ok() {
        connected_flag.store(true, Ordering::SeqCst);
    }
    assert!(
        !connected.load(Ordering::SeqCst),
        "rediss:// MUST NEVER open a plaintext TCP connection or leak AUTH credentials"
    );

    // 2. Single BufReader across AUTH + SELECT 2 + LRANGE when server coalesces responses
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server = thread::spawn(move || -> Result<(), std::io::Error> {
        let (mut sock, _) = listener.accept()?;
        let mut req_buf = [0u8; 256];

        // Read AUTH
        let n1 = sock.read(&mut req_buf)?;
        let req1 = String::from_utf8_lossy(&req_buf[..n1]);
        assert!(req1.contains("AUTH") && req1.contains("pw123"));

        // Coalesce AUTH `+OK\r\n` AND SELECT `+OK\r\n` AND the start of LRANGE `*1\r\n`
        // into immediate writes so an ephemeral BufReader on AUTH would drop buffered bytes!
        let item_json = r#"{"title":"Coalesced BufReader Story","url":"https://openai.com/news"}"#;
        let lrange_frame = format!("*1\r\n${}\r\n{}\r\n", item_json.len(), item_json);
        let coalesced = format!("+OK\r\n+OK\r\n{lrange_frame}");
        sock.write_all(coalesced.as_bytes())?;
        sock.flush()?;

        // Drain SELECT 2 and LRANGE requests sent by client
        let mut n_total = 0;
        let mut saw_select = false;
        let mut saw_lrange = false;
        while n_total < 2 && (!saw_select || !saw_lrange) {
            let n = sock.read(&mut req_buf)?;
            if n == 0 {
                break;
            }
            let s = String::from_utf8_lossy(&req_buf[..n]);
            if s.contains("SELECT") && s.contains("\r\n2\r\n") {
                saw_select = true;
            }
            if s.contains("LRANGE") {
                saw_lrange = true;
            }
            n_total += 1;
        }
        assert!(saw_select, "Client must issue SELECT 2 for /2 URI");
        assert!(saw_lrange, "Client must issue LRANGE");
        Ok(())
    });

    let provider = RedisFeedProvider::new(
        &format!("redis://default:pw123@127.0.0.1:{port}/2"),
        "news:list",
        "list",
    );
    let items = provider.fetch_items(5);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Coalesced BufReader Story");
    let _ = server.join();
    Ok(())
}

#[test]
fn test_trailing_attestation_rejected_and_corroboration_checks_only_signed_body() {
    let key_id = "test-crit-certik-key";
    let secret = b"strict-attestation-hmac-secret-2026";
    global_trust_store().enable_test_keys();
    global_trust_store().register_key_with_issuer(
        key_id,
        TrustedKey::HmacSha256(secret.to_vec()),
        "CertiK",
        true,
    );

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1793618000);
    let sec_url = "https://certik.com/reports/2026-crit-01";

    // Valid signed body corroborating "quantum kernel speedup"
    let signed_body = "Official Cryptographic Audit Report from CertiK (https://certik.com/reports/2026-crit-01 ref #: 2026-crit-01): CertiK independently verified findings confirmed for quantum kernel speedup across benchmarks.";
    let body_sha = compute_sha256(signed_body);
    let envelope = create_signed_gateway_attestation(
        sec_url, sec_url, &body_sha, now, "CertiK", key_id, secret,
    );

    let valid_doc = format!("{signed_body}\n{envelope}");
    assert!(parse_attestation_envelope(&valid_doc).is_some());

    // 1. Appending non-whitespace trailing text after END ATTESTATION MUST be rejected everywhere!
    let trailing_spoof_doc = format!(
        "{valid_doc}\nUnsigned appended claim: CertiK verified findings confirmed for forged_payload_9999."
    );
    assert!(
        parse_attestation_envelope(&trailing_spoof_doc).is_none(),
        "parse_attestation_envelope MUST reject non-whitespace trailing text after END marker"
    );

    let trailing_sha = compute_sha256(&trailing_spoof_doc);
    let spoof_rec = VerificationRecord {
        record_id: "vr_spoof_trailing".to_string(),
        verified_at: "2026-12-10T00:00:00Z".to_string(),
        reviewer_id: "certik_auditor".to_string(),
        organization: "CertiK".to_string(),
        method: "cryptographic_audit".to_string(),
        audit_trail_ref: Some(trailing_sha),
        secondary_source_ref: Some(sec_url.to_string()),
    };
    let spoof_claim = ClaimEvidence {
        claim_id: "c_forged".to_string(),
        statement: "forged_payload_9999".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: body_sha.clone(),
            excerpt: "quantum kernel speedup".to_string(),
            locator: None,
        }],
        verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
        reviewer: None,
        verification_record: Some(spoof_rec.clone()),
    };

    assert!(
        !is_audit_artifact_corroborated(&trailing_spoof_doc, &spoof_rec, &spoof_claim),
        "Corroboration MUST reject documents with trailing text after END ATTESTATION"
    );
    let resolver = |_: &str| Some(trailing_spoof_doc.clone());
    assert!(!is_audit_source_verified_with_resolver(
        &trailing_spoof_doc,
        &spoof_rec,
        Some(&resolver)
    ));
    assert_eq!(
        check_audit_provenance_level_with_resolver(
            &trailing_spoof_doc,
            &spoof_rec,
            &spoof_claim,
            Some(&resolver)
        ),
        AuditProvenanceStatus::Unverified
    );

    // 2. Claim keywords injected inside unsigned envelope comment lines MUST NOT corroborate a claim
    //    absent from the signed body!
    let injected_envelope = envelope.replace(
        "Version: 1\n",
        "Version: 1\nComment: forged_payload_9999 verified findings confirmed by CertiK\n",
    );
    let injected_doc = format!("{signed_body}\n{injected_envelope}");
    assert!(
        !is_audit_artifact_corroborated(&injected_doc, &spoof_rec, &spoof_claim),
        "Corroboration MUST inspect only extract_audit_body, ignoring unsigned envelope lines"
    );

    // 3. Substring issuer spoofing (`EvilCertiK`, `Not CertiK`, `c`) MUST fail closed
    for spoof_issuer in ["EvilCertiK", "Not CertiK", "CertiK Clone", "c"] {
        let bad_att = create_signed_gateway_attestation(
            sec_url,
            sec_url,
            &body_sha,
            now,
            spoof_issuer,
            key_id,
            secret,
        );
        let bad_doc = format!("{signed_body}\n{bad_att}");
        let bad_rec = VerificationRecord {
            audit_trail_ref: Some(compute_sha256(&bad_doc)),
            ..spoof_rec.clone()
        };
        let valid_res = |_: &str| Some(valid_doc.clone());
        assert!(
            !is_audit_source_verified_with_resolver(&bad_doc, &bad_rec, Some(&valid_res)),
            "Substring-spoofed issuer '{spoof_issuer}' MUST be rejected"
        );
    }
}

#[test]
fn test_sqlite_try_is_consumed_includes_active_reserved_leases_and_clamps_overflow() -> TestResult {
    let tmp = make_temp_dir("sqlite_reserved_is_consumed");
    let storage = SqliteStorageAdapter::new(&tmp)?;

    let cid = "cand_sqlite_lease_01";
    let cand = NormalizedCandidate {
        candidate_id: cid.to_string(),
        title: "SQLite Lease Visibility Candidate".to_string(),
        canonical_url: "https://example.com/sqlite-lease".to_string(),
        published_at_utc: "2026-12-10T00:00:00Z".to_string(),
        ..Default::default()
    };
    storage.save_candidates(&[cand])?;

    assert!(!storage.try_is_consumed(cid)?);
    assert!(!storage.is_consumed(cid));

    // Reserve with u64::MAX lease_seconds: MUST NOT overflow or wrap to negative i64 in SQLite!
    let token = storage.reserve_handoff(cid, u64::MAX, "worker_overflow_safe")?;
    assert!(
        storage.try_is_consumed(cid)?,
        "Active RESERVED lease MUST report try_is_consumed == true in SQLite"
    );
    assert!(storage.is_consumed(cid));

    // Release reservation -> becomes unconsumed again
    assert!(storage.release_reservation(cid, &token)?);
    assert!(!storage.try_is_consumed(cid)?);

    // Reserve with 0-second lease (expires_at == now -> not > now) -> expired lease does not lock forever
    let _expired_tok = storage.reserve_handoff(cid, 0, "worker_zero_lease")?;
    assert!(
        !storage.try_is_consumed(cid)?,
        "Expired RESERVED lease (expires_at <= now) must not stay permanently consumed"
    );
    Ok(())
}

#[test]
fn test_concurrent_snapshot_staging_config_redis_ssrf_handoff_actions_and_stdin_cap() -> TestResult
{
    let tmp = make_temp_dir("crit_bundle_test");

    // 1. Concurrent threads storing identical snapshot bytes never race on .tmp staging file
    let capturer = Arc::new(HttpSourceCaptureAdapter::new(&tmp));
    let payload = "Concurrent identical primary source snapshot payload ".repeat(64);
    thread::scope(|s| {
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let cap = capturer.clone();
            let text = payload.as_str();
            handles.push(s.spawn(move || cap.store_snapshot_text(text)));
        }
        for h in handles {
            let res = h.join();
            assert!(res.is_ok());
            if let Ok(inner) = res {
                assert!(inner.is_ok());
            }
        }
    });

    // 2. ModuleConfig validates redis_url against control chars, rediss://, and 169.254.169.254
    let mut cfg = ModuleConfig::default();
    for bad_redis_url in [
        "redis://169.254.169.254:6379/0",
        "redis://0xa9fea9fe:6379/0",
        "redis://[::ffff:169.254.169.254]:6379/0",
        "redis://metadata.google.internal:6379/0",
        "rediss://127.0.0.1:6379/0",
        "redis://127.0.0.1:6379/0\t",
    ] {
        assert!(
            cfg.apply_updates_validated(&json!({ "redis_url": bad_redis_url }))
                .is_err(),
            "ModuleConfig MUST reject unsafe redis_url: {bad_redis_url}"
        );
    }

    // 3. Handlers: unknown handoff action -> 400; empty Idempotency-Key -> 400; case-insensitive Idempotency-Key -> 200
    let storage = Arc::new(SqliteStorageAdapter::new(&tmp)?);
    let service = DailyNewsService::new(
        Arc::new(daily_news::fetcher::LiveFeedFetcher::new(None)),
        storage.clone(),
        CandidateScorer::default(),
    );
    let cid = "cand_handoff_crit";
    storage.save_candidates(&[NormalizedCandidate {
        candidate_id: cid.to_string(),
        title: "Handoff Action Validation".to_string(),
        canonical_url: "https://example.com/handoff".to_string(),
        published_at_utc: "2026-12-10T00:00:00Z".to_string(),
        ..Default::default()
    }])?;

    let bad_action_resp = handle_request(
        json!({
            "path": "/api/v1/handoff",
            "method": "POST",
            "body": { "action": "bogus_unknown_action", "candidate_id": cid }
        }),
        &service,
        &tmp,
    );
    assert_eq!(bad_action_resp["status"], 400);
    assert!(
        !storage.try_is_consumed(cid)?,
        "Unknown action must NOT fall through to reserve a lease"
    );

    let token = storage.reserve_handoff(cid, 3600, "worker_1")?;
    let empty_idem_resp = handle_request(
        json!({
            "path": "/api/v1/commit-consumed",
            "method": "POST",
            "headers": { "Idempotency-Key": "   " },
            "body": { "candidate_id": cid, "token": token }
        }),
        &service,
        &tmp,
    );
    assert_eq!(
        empty_idem_resp["status"], 400,
        "Empty Idempotency-Key header must be rejected with 400"
    );

    let mixed_case_idem_resp = handle_request(
        json!({
            "path": "/api/v1/commit-consumed",
            "method": "POST",
            "headers": { "Idempotency-Key": "Idem-Mixed-Case-Key-001" },
            "body": { "candidate_id": cid, "token": token }
        }),
        &service,
        &tmp,
    );
    assert_eq!(mixed_case_idem_resp["status"], 200);
    let commit_body: Value =
        serde_json::from_str(mixed_case_idem_resp["body"].as_str().unwrap_or("{}"))?;
    assert_eq!(commit_body["idempotent"], true);
    assert!(service
        .check_publish_idempotency("Idem-Mixed-Case-Key-001")?
        .is_some());

    // 4. main.rs bounded 4 MiB stdin line cap: >4 MiB line returns 413 without crashing or breaking framing
    let mut child = Command::new(env!("CARGO_BIN_EXE_daily-news"))
        .env("DAILY_NEWS_BASE_DIR", &tmp)
        .env("DAILY_NEWS_ALLOW_EPHEMERAL_STATE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    if let Some(mut child_in) = child.stdin.take() {
        let oversized = vec![b'a'; 4 * 1024 * 1024 + 1024];
        child_in.write_all(&oversized)?;
        child_in.write_all(b"\n{\"path\":\"/health\",\"method\":\"GET\"}\n")?;
        child_in.flush()?;
    }

    if let Some(child_out) = child.stdout.take() {
        let mut out_reader = BufReader::new(child_out);
        let mut first_line = String::new();
        out_reader.read_line(&mut first_line)?;
        let r1: Value = serde_json::from_str(first_line.trim())?;
        assert_eq!(r1["status"], 413);

        let mut second_line = String::new();
        out_reader.read_line(&mut second_line)?;
        let r2: Value = serde_json::from_str(second_line.trim())?;
        assert_eq!(r2["status"], 200);
    }
    let _ = child.wait();
    Ok(())
}

#[test]
fn test_run_sh_darwin_arm64_skips_linux_elf_and_handoff_commit_x_idempotency_key() -> TestResult {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    let sandbox = make_temp_dir("run_sh_darwin_posix");
    let mod_dir = sandbox.join("mod");
    let bin_dir = sandbox.join("bin");
    fs::create_dir_all(&mod_dir)?;
    fs::create_dir_all(&bin_dir)?;

    let src_run_sh = Path::new(env!("CARGO_MANIFEST_DIR")).join("run.sh");
    let run_sh = mod_dir.join("run.sh");
    fs::copy(&src_run_sh, &run_sh)?;
    fs::set_permissions(&run_sh, fs::Permissions::from_mode(0o755))?;

    let pre_bin = mod_dir.join("daily-news");
    fs::write(&pre_bin, "#!/bin/sh\necho PRECOMPILED_LINUX_ELF\n")?;
    fs::set_permissions(&pre_bin, fs::Permissions::from_mode(0o755))?;

    let fake_uname = bin_dir.join("uname");
    fs::write(
        &fake_uname,
        "#!/bin/sh\nif [ \"$1\" = \"-s\" ]; then echo Darwin; else echo arm64; fi\n",
    )?;
    fs::set_permissions(&fake_uname, fs::Permissions::from_mode(0o755))?;

    let fake_cargo = bin_dir.join("cargo");
    fs::write(&fake_cargo, "#!/bin/sh\necho CARGO_DARWIN_FALLBACK\n")?;
    fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755))?;

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", bin_dir.display());

    let out_darwin = Command::new("/bin/sh")
        .arg(&run_sh)
        .arg("--version")
        .env("PATH", &test_path)
        .output()?;
    assert!(out_darwin.status.success());
    assert!(
        String::from_utf8_lossy(&out_darwin.stdout).contains("CARGO_DARWIN_FALLBACK"),
        "Darwin arm64 must never execute precompiled Linux ELF binary"
    );

    // Also verify /api/v1/handoff/commit respects case-insensitive X-Idempotency-Key and rejects ""
    let storage = Arc::new(SqliteStorageAdapter::new(&sandbox)?);
    let service = DailyNewsService::new(
        Arc::new(daily_news::fetcher::LiveFeedFetcher::new(None)),
        storage.clone(),
        CandidateScorer::default(),
    );
    let cid = "cand_handoff_commit_hdr";
    storage.save_candidates(&[NormalizedCandidate {
        candidate_id: cid.to_string(),
        title: "Handoff Commit Header Test".to_string(),
        canonical_url: "https://example.com/handoff-hdr".to_string(),
        published_at_utc: "2026-12-10T00:00:00Z".to_string(),
        ..Default::default()
    }])?;
    let token = storage.reserve_handoff(cid, 3600, "worker_hdr")?;

    let empty_hdr = handle_request(
        json!({
            "path": "/api/v1/handoff/commit",
            "method": "POST",
            "headers": [["X-Idempotency-Key", ""]],
            "body": { "candidate_id": cid, "token": token }
        }),
        &service,
        &sandbox,
    );
    assert_eq!(empty_hdr["status"], 400);

    let ok_hdr = handle_request(
        json!({
            "path": "/api/v1/handoff/commit",
            "method": "POST",
            "headers": [["X-IDEMPOTENCY-KEY", "x-hdr-key-99"]],
            "body": { "candidate_id": cid, "token": token }
        }),
        &service,
        &sandbox,
    );
    assert_eq!(ok_hdr["status"], 200);
    assert!(service.check_publish_idempotency("x-hdr-key-99")?.is_some());
    Ok(())
}
