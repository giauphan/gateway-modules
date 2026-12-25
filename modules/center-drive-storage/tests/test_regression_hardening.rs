//! Deterministic Regression & AppSec Hardening Suite (`BUG-01..12` + `v0.1.1` ADC/Vault/Snapshot)
//! derived from the 40-subagent E2E & 40-subagent Test-Plan/CI campaigns.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic
)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use serde_json::{json, Value};

use center_drive_storage::crypto::{resolve_master_keyfile_path, TokenVault, TOKEN_PREFIX};
use center_drive_storage::domain::{
    plan_rebalance_moves, AccountId, DomainError, DriveAccountRecord, DriveAuthMode,
    FolderPlacementPolicy, SafeFileName, StoredFileRecord, VirtualPath, LEASE_SENTINEL_UPLOAD,
};
use center_drive_storage::handlers::{handle_request, strip_namespace};
use center_drive_storage::http_server::start_http_listener;
use center_drive_storage::multipart::parse_multipart_upload;
use center_drive_storage::ports::{
    AcquireLeaseRequest, DriveApiPort, FileFilter, PendingOAuthFlowRecord, StoragePort,
};
use center_drive_storage::service::account_ops::{
    extract_state_and_code, is_loopback_redirect_uri,
};
use center_drive_storage::service::{strip_bearer_prefix, CenterDriveService};
use center_drive_storage::storage::SqliteDriveStorage;
use center_drive_storage::transport::ssrf_fetcher::is_internal_hostname;
use center_drive_storage::transport::{
    is_forbidden_ssrf_ip, GoogleDriveV3Client, LiveGoogleOAuthClient, SsrfGuardedUrlFetcher,
};

const MASTER_KEY: &str = "regression-master-key-32bytes!!!";
const GIB: u64 = 1024 * 1024 * 1024;
const FIVE_TIB: u64 = 5 * 1024 * GIB;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("{prefix}_{}_{nanos}_{seq}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn db_path(&self) -> PathBuf {
        self.0.join("regression.sqlite3")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_test_service(dir: &TempDir) -> (Arc<SqliteDriveStorage>, Arc<CenterDriveService>) {
    let vault = TokenVault::from_optional_secret(Some(MASTER_KEY));
    let store = Arc::new(SqliteDriveStorage::open(&dir.db_path(), vault).unwrap());
    let svc = Arc::new(CenterDriveService::new(
        store.clone(),
        Arc::new(GoogleDriveV3Client::default()),
        Arc::new(LiveGoogleOAuthClient::new(None, None, None)),
        Arc::new(SsrfGuardedUrlFetcher::production()),
    ));
    (store, svc)
}

fn make_account(id: &str, limit: u64, used: u64) -> DriveAccountRecord {
    DriveAccountRecord {
        id: AccountId::parse(id).unwrap(),
        email: format!("{id}@example.com"),
        display_name: id.to_string(),
        auth_mode: DriveAuthMode::DirectToken,
        access_token: Some("ya29.test_access_token".to_string()),
        refresh_token: Some("1//test_refresh_token".to_string()),
        token_expires_at: Some(2_000_000_000),
        quota_limit_bytes: limit,
        quota_used_bytes: used,
        quota_trash_bytes: 0,
        reserved_bytes: 0,
        weight: 1,
        enabled: true,
        root_drive_folder_id: None,
        cooldown_until: None,
        cooldown_reason: None,
        upload_count: 0,
        last_assigned_at: None,
        last_synced_at: Some(1_000),
        created_at: 1_000,
        updated_at: 1_000,
    }
}

fn make_file(
    id: &str,
    name: &str,
    vf_id: &str,
    folder: &str,
    acc: &DriveAccountRecord,
    sz: u64,
) -> StoredFileRecord {
    let full = if folder == "/" {
        format!("/{name}")
    } else {
        format!("{folder}/{name}")
    };
    StoredFileRecord {
        id: id.into(),
        file_name: name.into(),
        virtual_folder_id: vf_id.into(),
        virtual_folder_path: folder.into(),
        virtual_full_path: full,
        account_id: acc.id.clone(),
        account_email: acc.email.clone(),
        drive_file_id: format!("drv_{id}"),
        drive_folder_id: "drv_fld".into(),
        mime_type: "application/octet-stream".into(),
        size_bytes: sz,
        sha256_hex: "aa".repeat(32),
        web_view_link: None,
        web_content_link: None,
        created_at: 1_000,
        updated_at: 1_000,
    }
}

#[test]
fn reg_01_strip_bearer_utf8_multibyte_and_control_chars_never_panic() {
    for (inp, exp) in [
        ("aaaa🔥b", "aaaa🔥b"),
        ("áéíó", "áéíó"),
        ("中文测试token", "中文测试token"),
        ("Bearer 🔥secret🔥", "🔥secret🔥"),
        ("  bEaReR   secret123  ", "secret123"),
        ("BEARER\tsecret123", "secret123"),
        ("Bearer ", ""),
        ("Bearer", ""),
    ] {
        assert_eq!(strip_bearer_prefix(inp), exp);
    }
    let dir = TempDir::new("cds_reg_01");
    let (_, svc) = build_test_service(&dir);
    svc.update_config(&json!({ "admin_token": "Bearer" }))
        .unwrap();
    assert!(svc.check_admin_auth(Some("Bearer ")).is_err());
    assert!(svc.check_admin_auth(Some("aaaa🔥b")).is_err());
    assert!(svc.check_admin_auth(Some("Bearer \r\nBearer")).is_err());
    assert!(svc.check_admin_auth(Some("Bearer Bearer")).is_ok());
}

#[test]
fn reg_02_ui_dataset_xss_safe_http_url_and_wcag_aa_contrast() {
    let dir = TempDir::new("cds_reg_02");
    let (_, svc) = build_test_service(&dir);
    let resp = handle_request(&json!({ "method": "GET", "path": "/ui" }), &svc);
    assert_eq!(resp["status"], 200);
    let html = resp["body"].as_str().unwrap();

    for expected in [
        r#"data-folder="${esc(f.path)}""#,
        r#"onclick="pickFolder(this.dataset.folder)""#,
        r#"data-acc="${esc(a.id)}""#,
        r#"data-fid="${esc(f.id)}""#,
        "function safeHttpUrl(",
        r#"rel="noopener noreferrer""#,
        "--btn-primary-bg: #2563EB;",
        ".hero-kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }",
        "tabular-nums",
    ] {
        assert!(html.contains(expected), "missing UI guard: {expected}");
    }
    for banned in ["alert(", "confirm(", "prompt("] {
        assert!(!html.contains(banned), "forbidden dialog in UI: {banned}");
    }
    assert!(html.chars().all(|ch| (ch as u32) < 0x1F300));
}

#[test]
fn reg_03_multipart_lf_trailing_cr_earliest_split_and_dot_filenames() {
    let boundary = "----CDSReg03Boundary";
    let ct = format!("multipart/form-data; boundary={boundary}");
    let payload_cr = b"BINARY_HEAD\r\n\r\nAFTER_INNER_CRLF\x00\xff\r";
    let mut raw = Vec::new();
    raw.extend_from_slice(format!("--{boundary}\n").as_bytes());
    raw.extend_from_slice(
        b"Content-Disposition: form-data; name=\"file\"; filename=\"..\"\nContent-Type: application/octet-stream\n\n",
    );
    raw.extend_from_slice(payload_cr);
    raw.extend_from_slice(format!("\n--{boundary}--\n").as_bytes());

    let parsed = parse_multipart_upload(&ct, &raw).unwrap();
    assert_eq!(parsed.file_bytes.as_slice(), payload_cr);
    assert_eq!(parsed.file_name, "upload.bin");

    let mut raw_dot = Vec::new();
    raw_dot.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    raw_dot.extend_from_slice(
        b"Content-Disposition: form-data; name=\"file\"; filename=\".\"\r\n\r\nbody\n\ntail\r\n",
    );
    raw_dot.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let parsed_dot = parse_multipart_upload(&ct, &raw_dot).unwrap();
    assert_eq!(parsed_dot.file_name, "upload.bin");
    assert_eq!(parsed_dot.file_bytes.as_slice(), b"body\n\ntail");
}

#[test]
fn reg_04_http_server_rejects_excess_headers_431_and_bad_content_length_400() {
    let dir = TempDir::new("cds_reg_04");
    let (_, svc) = build_test_service(&dir);
    let mut server = start_http_listener("127.0.0.1", 0, svc).unwrap();
    let addr = server.local_addr();

    let send_raw = |req: &[u8]| -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(req).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };

    let mut ok_req = String::from("GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for i in 1..128 {
        ok_req.push_str(&format!("X-H-{i}: v\r\n"));
    }
    ok_req.push_str("\r\n");
    assert!(send_raw(ok_req.as_bytes()).starts_with("HTTP/1.1 200 "));

    let mut over_req = String::from("POST /config HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for i in 1..=128 {
        over_req.push_str(&format!("X-H-{i}: v\r\n"));
    }
    over_req.push_str("\r\n{}");
    assert!(send_raw(over_req.as_bytes()).starts_with("HTTP/1.1 431 "));

    let bad_cl = b"POST /config HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: invalid\r\n\r\n";
    assert!(send_raw(bad_cl).starts_with("HTTP/1.1 400 "));
    server.shutdown();
}

#[test]
fn reg_05_ssrf_blocks_nat64_teredo_v4compat_sitelocal_and_trailing_dot_fqdn() {
    for raw_ip in [
        "169.254.169.254",
        "100.64.0.1",
        "198.18.0.1",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::127.0.0.1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "2002:a9fe:a9fe::",
        "fec0::1",
        "fc00::1",
        "fe80::1",
    ] {
        let ip: IpAddr = raw_ip.parse().unwrap();
        assert!(is_forbidden_ssrf_ip(ip), "must block {raw_ip}");
    }
    assert!(!is_forbidden_ssrf_ip("8.8.8.8".parse().unwrap()));
    assert!(!is_forbidden_ssrf_ip(
        "2001:4860:4860::8888".parse().unwrap()
    ));

    for host in [
        "localhost",
        "localhost.",
        "LOCALHOST..",
        "localhost.localdomain.",
        "metadata.google.internal.",
        "nas.local.",
    ] {
        assert!(
            is_internal_hostname(host),
            "must block internal host {host}"
        );
    }
    assert!(!is_internal_hostname("www.googleapis.com."));
}

#[test]
fn reg_06_oauth_fragment_missing_code_ipv6_loopback_and_verifier_wipe() {
    let (st, code) = extract_state_and_code(
        "",
        "http://127.0.0.1:8792/oauth/callback?state=st-1&code=4%2Fauth_ok#",
    )
    .unwrap();
    assert_eq!((st.as_str(), code.as_str()), ("st-1", "4/auth_ok"));
    assert!(extract_state_and_code(
        "st-1",
        "http://127.0.0.1:8792/cb?error=access_denied&state=st-1"
    )
    .is_err());
    assert!(extract_state_and_code("st-1", "http://127.0.0.1:8792/cb?state=st-1").is_err());

    for ok_uri in [
        "http://127.0.0.1:8792/cb",
        "http://localhost:20129/cb",
        "http://[::1]:8792/cb",
        "http://[::1]/cb",
    ] {
        assert!(is_loopback_redirect_uri(ok_uri));
    }
    assert!(!is_loopback_redirect_uri("http://127.0.0.1.evil.com/cb"));
    assert!(!is_loopback_redirect_uri("http://127.0.0.1@evil.com/cb"));

    let dir = TempDir::new("cds_reg_06");
    let (store, _) = build_test_service(&dir);
    let flow = PendingOAuthFlowRecord {
        state: "state-secret-1".into(),
        account_id: AccountId::parse("acct-1").unwrap(),
        auto_derive_id: true,
        code_verifier: "pkce-secret-verifier-must-be-wiped".into(),
        redirect_uri: "http://127.0.0.1:8792/cb".into(),
        flow_mode: "popup".into(),
        status: "pending".into(),
        resolved_email: None,
        expires_at: 2_000,
    };
    store.save_oauth_flow(&flow).unwrap();
    store
        .mark_oauth_flow_completed(&flow, Some("u@example.com"), 2_300)
        .unwrap();
    let stored = store
        .get_oauth_flow("state-secret-1", 1_500)
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, "completed");
    assert!(stored.code_verifier.is_empty());
}

#[test]
fn reg_07_08_sqlite_indexes_delete_account_auto_reap_and_escaped_like() {
    let dir = TempDir::new("cds_reg_07_08");
    let (store, _) = build_test_service(&dir);

    let eqp_lease = store
        .explain_query_plan("DELETE FROM mod_center_drive_storage__lease WHERE expires_at <= 500")
        .unwrap();
    assert!(eqp_lease.contains("idx_cds_lease_expires_at") && !eqp_lease.contains("SCAN "));
    let eqp_vf = store
        .explain_query_plan(
            "SELECT COUNT(*) FROM mod_center_drive_storage__file WHERE virtual_folder_id = 'vf-1'",
        )
        .unwrap();
    assert!(eqp_vf.contains("idx_cds_file_vfolder_id") && !eqp_vf.contains("SCAN "));

    let acc = make_account("acct-reap", 10 * GIB, GIB);
    store.upsert_account(&acc).unwrap();
    store
        .acquire_lease(&AcquireLeaseRequest {
            account_id: &acc.id,
            size_bytes: 64 * 1024 * 1024,
            reserve_margin_bytes: 0,
            max_fill_ratio: 0.95,
            sentinel: LEASE_SENTINEL_UPLOAD,
            ttl_secs: 30,
            now: 1_000,
        })
        .unwrap();
    assert!(matches!(
        store.delete_account_at(&acc.id, 1_015),
        Err(DomainError::Conflict(_))
    ));
    assert!(store.delete_account_at(&acc.id, 1_030).unwrap());

    let acc2 = make_account("acct-like", 10 * GIB, GIB);
    store.upsert_account(&acc2).unwrap();
    let vf = store
        .upsert_virtual_folder(
            &VirtualPath::parse("/reports").unwrap(),
            FolderPlacementPolicy::AutoBalance,
            None,
            1_000,
        )
        .unwrap();
    for (id, name) in [
        ("f-1", "discount_50%.csv"),
        ("f-2", "discount_500.csv"),
        ("f-3", "report_v1.pdf"),
        ("f-4", "reportXv1.pdf"),
    ] {
        let lease = store
            .acquire_lease(&AcquireLeaseRequest {
                account_id: &acc2.id,
                size_bytes: 128,
                reserve_margin_bytes: 0,
                max_fill_ratio: 0.95,
                sentinel: LEASE_SENTINEL_UPLOAD,
                ttl_secs: 30,
                now: 1_000,
            })
            .unwrap();
        let rec = make_file(id, name, &vf.id, "/reports", &acc2, 128);
        store
            .commit_uploaded_file(&rec, &lease.lease_id, 1_001)
            .unwrap();
    }

    let pct_hits = store
        .list_files(&FileFilter {
            query: Some("%".into()),
            ..FileFilter::default()
        })
        .unwrap();
    assert_eq!(pct_hits.len(), 1);
    assert_eq!(pct_hits[0].file_name, "discount_50%.csv");

    let under_hits = store
        .list_files(&FileFilter {
            query: Some("report_v1".into()),
            ..FileFilter::default()
        })
        .unwrap();
    assert_eq!(under_hits.len(), 1);
    assert_eq!(under_hits[0].file_name, "report_v1.pdf");
}

#[test]
fn reg_09_10_11_12_namespace_control_chars_rebalance_tiebreak_and_manifest() {
    assert_eq!(strip_namespace("/custom/center-drive-storage"), "/");
    assert_eq!(
        strip_namespace("/custom/center-drive-storage/health"),
        "/health"
    );
    assert_eq!(
        strip_namespace("/custom/center-drive-storage-extra/health"),
        "/custom/center-drive-storage-extra/health"
    );

    assert_eq!(
        VirtualPath::parse("  /renders/2026 ").unwrap().as_str(),
        "/renders/2026"
    );
    assert!(VirtualPath::parse("/renders/2026\n").is_err());
    assert!(VirtualPath::parse("\r/renders/2026").is_err());
    assert_eq!(
        SafeFileName::parse("  clip.mp4  ").unwrap().as_str(),
        "clip.mp4"
    );
    assert!(SafeFileName::parse("clip.mp4\n").is_err());
    assert!(SafeFileName::parse("\tclip.mp4").is_err());

    let src = make_account("acct-src", 10 * GIB, 9 * GIB);
    let dst_b = make_account("acct-dst-b", 10 * GIB, 2 * GIB);
    let dst_a = make_account("acct-dst-a", 10 * GIB, 2 * GIB);
    let file = make_file("f-move-1", "big.bin", "vf-1", "/", &src, GIB);
    let moves_ba = plan_rebalance_moves(
        &[src.clone(), dst_b.clone(), dst_a.clone()],
        std::slice::from_ref(&file),
        &[],
        0.80,
        5,
        0,
        1_000,
    );
    let moves_ab = plan_rebalance_moves(
        &[src, dst_a, dst_b],
        std::slice::from_ref(&file),
        &[],
        0.80,
        5,
        0,
        1_000,
    );
    assert_eq!(moves_ba[0].to_account_id.as_str(), "acct-dst-a");
    assert_eq!(moves_ab[0].to_account_id.as_str(), "acct-dst-a");

    let manifest: Value = serde_json::from_str(include_str!("../module.json")).unwrap();
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    let upsert_tool = manifest["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "upsert_drive_account")
        .unwrap();
    let vq = &upsert_tool["inputSchema"]["properties"]["verify_quota"];
    assert_eq!(vq["default"], json!(false));
    assert!(vq["description"]
        .as_str()
        .unwrap()
        .contains("(default: false)"));
}

#[test]
fn reg_13_vault_keyfile_auto_provisioning_0600_and_health_flag() {
    let dir = TempDir::new("cds_reg_13");
    let gw_state = dir.0.join("gw_state");
    let keyfile = resolve_master_keyfile_path(&dir.0, Some(&gw_state));
    assert_eq!(
        keyfile,
        gw_state.join(".keys/center-drive-storage.master.key")
    );

    let vault_1 = TokenVault::from_keyfile(&keyfile).unwrap();
    assert!(vault_1.is_enabled());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_mode = std::fs::metadata(&keyfile).unwrap().permissions().mode() & 0o777;
        let dir_mode = std::fs::metadata(keyfile.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    let sealed = vault_1.seal_token("1//live_refresh_secret").unwrap();
    assert!(sealed.starts_with(TOKEN_PREFIX));
    let vault_2 = TokenVault::from_keyfile(&keyfile).unwrap();
    assert_eq!(
        vault_2.open_token(&sealed).unwrap(),
        "1//live_refresh_secret"
    );

    let store = Arc::new(SqliteDriveStorage::open(&dir.db_path(), vault_2).unwrap());
    let svc = CenterDriveService::new(
        store,
        Arc::new(GoogleDriveV3Client::default()),
        Arc::new(LiveGoogleOAuthClient::new(None, None, None)),
        Arc::new(SsrfGuardedUrlFetcher::production()),
    );
    let h_resp = handle_request(&json!({ "method": "GET", "path": "/health" }), &svc);
    let h_json: Value = serde_json::from_str(h_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(h_json["vault_encrypted"], true);
}

fn read_simple_http(stream: &mut TcpStream) -> Option<(String, String, HashMap<String, String>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let (mut buf, mut chunk) = (Vec::with_capacity(2048), [0u8; 1024]);
    let head_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.split("\r\n");
    let mut req_line = lines.next()?.split_whitespace();
    let method = req_line.next()?.to_string();
    let target = req_line.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut got = buf.len() - head_end;
    while got < len {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    Some((method, target, headers))
}

fn send_json_http(stream: &mut TcpStream, status: u16, payload: &Value) {
    let body = payload.to_string();
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
}

#[test]
fn reg_14_15_adc_quota_project_discovery_and_colab_snapshot_fault_tolerant_import() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let stop = Arc::new(AtomicBool::new(false));
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let (stop_c, crm_c) = (Arc::clone(&stop), Arc::clone(&crm_calls));

    let srv = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_c.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut s) = incoming else { continue };
            let Some((method, target, hdrs)) = read_simple_http(&mut s) else {
                continue;
            };
            let path = target.split('?').next().unwrap_or(&target);
            let auth = hdrs.get("authorization").map_or("", String::as_str);
            let qproj = hdrs.get("x-goog-user-project").map_or("", String::as_str);

            match (method.as_str(), path) {
                ("POST", "/token") => {
                    if auth.contains("revoked") {
                        send_json_http(&mut s, 400, &json!({ "error": "invalid_grant" }));
                    } else {
                        send_json_http(
                            &mut s,
                            200,
                            &json!({ "access_token": "ya29.fresh_5tb", "expires_in": 3600 }),
                        );
                    }
                }
                ("GET", "/v1/projects") => {
                    crm_c.fetch_add(1, Ordering::Relaxed);
                    let list = if auth.contains("nodrive") {
                        json!({ "projects": [{ "projectId": "disabled-proj-1" }] })
                    } else {
                        json!({
                            "projects": [
                                { "projectId": "disabled-proj-1" },
                                { "projectId": "blissful-mantis-486004-b4" }
                            ]
                        })
                    };
                    send_json_http(&mut s, 200, &list);
                }
                ("GET", "/drive/v3/about") => {
                    if auth.contains("expired_once") {
                        send_json_http(
                            &mut s,
                            401,
                            &json!({ "error": { "errors": [{ "reason": "authError" }] } }),
                        );
                    } else if qproj.is_empty() {
                        send_json_http(
                            &mut s,
                            403,
                            &json!({ "error": { "message": "The drive.googleapis.com API requires a quota project, which is not set by default." } }),
                        );
                    } else if qproj != "blissful-mantis-486004-b4" || auth.contains("nodrive") {
                        send_json_http(
                            &mut s,
                            403,
                            &json!({ "error": { "errors": [{ "reason": "accessNotConfigured" }], "message": "Google Drive API has not been used in project before or it is disabled." } }),
                        );
                    } else {
                        send_json_http(
                            &mut s,
                            200,
                            &json!({
                                "user": { "emailAddress": "pool5tb@example.com", "displayName": "Pool 5TB" },
                                "storageQuota": { "limit": FIVE_TIB.to_string(), "usage": (6 * GIB).to_string(), "usageInDriveTrash": "0" }
                            }),
                        );
                    }
                }
                ("GET", "/drive/v3/files") => {
                    assert_eq!(qproj, "blissful-mantis-486004-b4");
                    send_json_http(
                        &mut s,
                        200,
                        &json!({ "files": [{ "id": "fld_cached_1", "name": "root" }] }),
                    );
                }
                _ => send_json_http(&mut s, 404, &json!({ "error": "not_found" })),
            }
        }
    });

    let drive = Arc::new(GoogleDriveV3Client::with_crm_and_base_urls(
        format!("{base}/drive/v3"),
        format!("{base}/upload/drive/v3"),
        format!("{base}/v1"),
    ));
    let quota = drive.fetch_about_quota("ya29.direct_adc").unwrap();
    assert_eq!(quota.limit_bytes, FIVE_TIB);
    assert_eq!(crm_calls.load(Ordering::Relaxed), 1);
    let fld = drive
        .ensure_folder("ya29.direct_adc", "CenterDriveStorage", None)
        .unwrap();
    assert_eq!(fld, "fld_cached_1");
    assert_eq!(crm_calls.load(Ordering::Relaxed), 1);

    let dir = TempDir::new("cds_reg_15");
    let empty_prof = dir.0.join("empty_profiles");
    std::fs::create_dir_all(&empty_prof).unwrap();
    let vault = TokenVault::from_optional_secret(Some(MASTER_KEY));
    let store = Arc::new(SqliteDriveStorage::open(&dir.db_path(), vault).unwrap());

    {
        let raw_conn = Connection::open(dir.db_path()).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TABLE colab_cron_snapshot (id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL, updated_at INTEGER NOT NULL);",
            )
            .unwrap();
        let snap = json!({
            "colab_accounts": [
                {
                    "id": "playgamelade8",
                    "colab_profile": "playgamelade8",
                    "access_token": "ya29.expired_once",
                    "refresh_token": "1//valid_rt",
                    "enabled": true
                },
                {
                    "id": "nodrive_acct",
                    "colab_profile": "nodrive_acct",
                    "access_token": "ya29.nodrive",
                    "refresh_token": "1//nodrive_rt",
                    "enabled": true
                }
            ]
        });
        raw_conn
            .execute(
                "INSERT INTO colab_cron_snapshot (id, payload, updated_at) VALUES (1, ?1, 1000)",
                [snap.to_string()],
            )
            .unwrap();
    }

    let oauth = Arc::new(LiveGoogleOAuthClient::new(
        Some(format!("{base}/token")),
        Some(format!("{base}/userinfo")),
        Some(empty_prof),
    ));
    let svc = CenterDriveService::new(
        store,
        drive,
        oauth,
        Arc::new(SsrfGuardedUrlFetcher::production()),
    );
    svc.update_config(&json!({ "oauth_client_id": "adc-client.apps.googleusercontent.com" }))
        .unwrap();
    assert!(svc
        .update_config(&json!({ "quota_project_id": "bad\r\nproj" }))
        .is_err());

    let resp = handle_request(
        &json!({ "method": "POST", "path": "/custom/center-drive-storage/accounts/import-profiles", "body": "{}" }),
        &svc,
    );
    assert_eq!(resp["status"], 200);
    let body: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["skipped_count"], 1);
    assert_eq!(body["accounts"][0]["id"], "prof-playgamelade8");
    assert_eq!(body["accounts"][0]["quota_limit_bytes"], FIVE_TIB);

    let raw_conn = Connection::open(dir.db_path()).unwrap();
    let (acc_enc, ref_enc): (String, String) = raw_conn
        .query_row(
            "SELECT access_token_enc, refresh_token_enc FROM mod_center_drive_storage__account WHERE id = 'prof-playgamelade8'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(acc_enc.starts_with(TOKEN_PREFIX));
    assert!(ref_enc.starts_with(TOKEN_PREFIX));

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(base.trim_start_matches("http://"));
    let _ = srv.join();
}
