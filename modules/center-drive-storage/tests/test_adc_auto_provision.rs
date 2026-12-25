//! `v0.1.4` 2-Tier ADC `X-Goog-User-Project` Auto-Provisioning E2E Tests:
//! 1. Tier 1: Self-project `serviceusage.googleapis.com/v1/projects/{id}/services/drive.googleapis.com:enable`
//!    during `complete_oauth_login` so a `400 GiB` account records `400 GiB` immediately instead of `15 GiB` fallback.
//! 2. Tier 2: Pool sponsor project (`blissful-mantis-486004-b4`) `:getIamPolicy` -> `:setIamPolicy`
//!    granting `roles/serviceusage.serviceUsageConsumer` (with `409` `etag` conflict retry + expired sponsor
//!    refresh + propagation polling) for `0`-project Gmail accounts (`CRM: {}`) and ToS-blocked accounts.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic
)]

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

use center_drive_storage::crypto::TokenVault;
use center_drive_storage::handlers::handle_request;
use center_drive_storage::service::CenterDriveService;
use center_drive_storage::storage::SqliteDriveStorage;
use center_drive_storage::transport::{
    sanitize_iam_user_email, AdcEndpointConfig, GoogleDriveV3Client, LiveGoogleOAuthClient,
    SsrfGuardedUrlFetcher, IAM_ROLE_SERVICE_USAGE_CONSUMER,
};

const GB_DEC: u64 = 1_000_000_000;
const TIB_BIN: u64 = 1024 * 1024 * 1024 * 1024;

#[derive(Default)]
struct AdcCloudMockState {
    drive_enabled_projects: HashSet<String>,
    project_iam_consumers: HashMap<String, HashSet<String>>,
    enable_calls: Vec<String>,
    set_iam_calls: usize,
    force_iam_conflict_once: bool,
    pending_propagation: HashMap<(String, String), usize>,
    files: HashMap<String, Vec<u8>>,
    next_id: usize,
    sponsor_refreshed: bool,
}

struct AdcCloudMock {
    base: String,
    state: Arc<Mutex<AdcCloudMockState>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for AdcCloudMock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.base.trim_start_matches("http://"));
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

fn spawn_adc_cloud_mock() -> AdcCloudMock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut init = AdcCloudMockState {
        force_iam_conflict_once: true,
        ..AdcCloudMockState::default()
    };
    init.drive_enabled_projects
        .insert("blissful-mantis-486004-b4".to_string());
    init.project_iam_consumers.insert(
        "blissful-mantis-486004-b4".to_string(),
        HashSet::from(["user:playgamelade8@gmail.com".to_string()]),
    );
    init.project_iam_consumers.insert(
        "gen-lang-client-0273686736".to_string(),
        HashSet::from(["user:zero99ck8@gmail.com".to_string()]),
    );

    let state = Arc::new(Mutex::new(init));
    let stop = Arc::new(AtomicBool::new(false));
    let (st_c, stop_c) = (Arc::clone(&state), Arc::clone(&stop));

    let worker = thread::spawn(move || {
        for sock in listener.incoming().flatten() {
            if stop_c.load(Ordering::Acquire) {
                break;
            }
            handle_adc_conn(sock, &st_c);
        }
    });

    AdcCloudMock {
        base: format!("http://127.0.0.1:{port}"),
        state,
        stop,
        worker: Some(worker),
    }
}

fn handle_adc_conn(mut sock: TcpStream, state: &Arc<Mutex<AdcCloudMockState>>) {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut raw = Vec::new();
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        match sock.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            }
        }
    };
    let head_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = head_str.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("");
    let full_path = first.next().unwrap_or("");
    let path = full_path.split('?').next().unwrap_or(full_path);

    let mut hdrs = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_len: usize = hdrs
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = raw[hdr_end..].to_vec();
    while body.len() < body_len {
        match sock.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(body_len);

    let tok = hdrs
        .get("authorization")
        .map(|s| s.trim_start_matches("Bearer ").trim())
        .unwrap_or("");
    let quota_proj = hdrs.get("x-goog-user-project").cloned();

    let (status, payload) = route_adc_request(state, method, path, tok, quota_proj, &body);
    let resp = format!(
        "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = sock.write_all(resp.as_bytes());
    let _ = sock.write_all(&payload);
}

fn token_identity(tok: &str) -> Option<(&'static str, &'static str, u64, u64)> {
    match tok {
        "ya29.zero99" => Some((
            "zero99ck8@gmail.com",
            "Nguyen Giau",
            400 * GB_DEC,
            2_350_000_000,
        )),
        "ya29.gikhac" => Some(("gikhac12345@gmail.com", "Gi Khac", 15 * GB_DEC, 120_000_000)),
        "ya29.tosblocked" => Some((
            "tosblocked@gmail.com",
            "ToS Blocked",
            200 * GB_DEC,
            500_000_000,
        )),
        "ya29.sponsor-fresh" => Some((
            "playgamelade8@gmail.com",
            "PlayGame 8",
            5 * TIB_BIN,
            6_475_040_122,
        )),
        _ => None,
    }
}

fn route_adc_request(
    state: &Arc<Mutex<AdcCloudMockState>>,
    method: &str,
    path: &str,
    tok: &str,
    quota_proj: Option<String>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let body_str = String::from_utf8_lossy(body);

    match (method, path) {
        ("POST", "/oauth/token") => {
            if body_str.contains("grant_type=refresh_token") && body_str.contains("rt-sponsor") {
                state.lock().unwrap().sponsor_refreshed = true;
                return (
                    200,
                    json!({
                        "access_token": "ya29.sponsor-fresh",
                        "refresh_token": "1//rt-sponsor",
                        "expires_in": 3600
                    })
                    .to_string()
                    .into_bytes(),
                );
            }
            if body_str.contains("code=code-zero99") {
                return (
                    200,
                    json!({
                        "access_token": "ya29.zero99",
                        "refresh_token": "1//rt-zero99",
                        "expires_in": 3600
                    })
                    .to_string()
                    .into_bytes(),
                );
            }
            (400, br#"{"error":"invalid_grant"}"#.to_vec())
        }
        ("GET", "/oidc/userinfo") => {
            let Some((email, name, _, _)) = token_identity(tok) else {
                return (401, br#"{"error":"unauthorized"}"#.to_vec());
            };
            (
                200,
                json!({ "email": email, "email_verified": true, "name": name })
                    .to_string()
                    .into_bytes(),
            )
        }
        ("GET", "/crm/v1/projects") => {
            let resp = match tok {
                "ya29.zero99" => json!({
                    "projects": [{ "projectId": "gen-lang-client-0273686736", "lifecycleState": "ACTIVE" }]
                }),
                "ya29.tosblocked" => json!({
                    "projects": [{ "projectId": "gen-lang-client-tos", "lifecycleState": "ACTIVE" }]
                }),
                "ya29.sponsor-fresh" => json!({
                    "projects": [{ "projectId": "blissful-mantis-486004-b4", "lifecycleState": "ACTIVE" }]
                }),
                "ya29.gikhac" => json!({}),
                _ => json!({}),
            };
            (200, resp.to_string().into_bytes())
        }
        ("POST", p) if p.starts_with("/serviceusage/v1/projects/") && p.ends_with(":enable") => {
            let proj = p
                .trim_start_matches("/serviceusage/v1/projects/")
                .trim_end_matches("/services/drive.googleapis.com:enable");
            if tok == "ya29.zero99" && proj == "gen-lang-client-0273686736" {
                let mut st = state.lock().unwrap();
                st.enable_calls.push(proj.to_string());
                st.drive_enabled_projects.insert(proj.to_string());
                st.pending_propagation
                    .insert(("zero99ck8@gmail.com".to_string(), proj.to_string()), 1);
                return (200, br#"{"name":"operations/su.1","done":true}"#.to_vec());
            }
            (
                403,
                br#"{"error":{"status":"PERMISSION_DENIED","message":"Must accept GCP Terms of Service"}}"#
                    .to_vec(),
            )
        }
        ("POST", p) if p.starts_with("/crm/v1/projects/") && p.ends_with(":getIamPolicy") => {
            let proj = p
                .trim_start_matches("/crm/v1/projects/")
                .trim_end_matches(":getIamPolicy");
            if tok != "ya29.sponsor-fresh" || proj != "blissful-mantis-486004-b4" {
                return (403, br#"{"error":{"status":"PERMISSION_DENIED"}}"#.to_vec());
            }
            let req_json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            assert_eq!(req_json["options"]["requestedPolicyVersion"], 3);
            let st = state.lock().unwrap();
            let mut members: Vec<String> = st
                .project_iam_consumers
                .get(proj)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect();
            members.sort();
            let policy = json!({
                "version": 3,
                "etag": "BwZTestEtagV1",
                "bindings": [
                    {
                        "role": "roles/owner",
                        "members": ["user:playgamelade8@gmail.com"]
                    },
                    {
                        "role": IAM_ROLE_SERVICE_USAGE_CONSUMER,
                        "members": ["user:conditional@example.com"],
                        "condition": { "title": "temp", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')" }
                    },
                    {
                        "role": IAM_ROLE_SERVICE_USAGE_CONSUMER,
                        "members": members
                    }
                ]
            });
            (200, policy.to_string().into_bytes())
        }
        ("POST", p) if p.starts_with("/crm/v1/projects/") && p.ends_with(":setIamPolicy") => {
            let proj = p
                .trim_start_matches("/crm/v1/projects/")
                .trim_end_matches(":setIamPolicy");
            if tok != "ya29.sponsor-fresh" || proj != "blissful-mantis-486004-b4" {
                return (403, br#"{"error":{"status":"PERMISSION_DENIED"}}"#.to_vec());
            }
            let mut st = state.lock().unwrap();
            st.set_iam_calls += 1;
            if st.force_iam_conflict_once {
                st.force_iam_conflict_once = false;
                return (
                    409,
                    br#"{"error":{"status":"ABORTED","message":"etag mismatch"}}"#.to_vec(),
                );
            }
            let parsed: Value = serde_json::from_slice(body).unwrap();
            let bindings = parsed["policy"]["bindings"].as_array().unwrap();
            assert_eq!(parsed["policy"]["version"], 3);
            let mut updated = HashSet::new();
            for b in bindings {
                if b["role"] == IAM_ROLE_SERVICE_USAGE_CONSUMER && b.get("condition").is_none() {
                    for m in b["members"].as_array().unwrap() {
                        let mem = m.as_str().unwrap().to_string();
                        if let Some(email) = mem.strip_prefix("user:") {
                            st.pending_propagation
                                .entry((email.to_string(), proj.to_string()))
                                .or_insert(1);
                        }
                        updated.insert(mem);
                    }
                }
            }
            st.project_iam_consumers.insert(proj.to_string(), updated);
            (200, parsed["policy"].to_string().into_bytes())
        }
        ("GET", "/drive/v3/about") => {
            if let Err((code, err_body)) = check_adc_gate(state, tok, quota_proj.as_deref()) {
                return (code, err_body);
            }
            let (email, name, limit, usage) = token_identity(tok).unwrap();
            (
                200,
                json!({
                    "user": { "emailAddress": email, "displayName": name },
                    "storageQuota": {
                        "limit": limit.to_string(),
                        "usage": usage.to_string(),
                        "usageInDriveTrash": "0"
                    }
                })
                .to_string()
                .into_bytes(),
            )
        }
        ("GET", "/drive/v3/files") => {
            if let Err((code, err_body)) = check_adc_gate(state, tok, quota_proj.as_deref()) {
                return (code, err_body);
            }
            (200, br#"{"files":[]}"#.to_vec())
        }
        ("POST", "/drive/v3/files") => {
            if let Err((code, err_body)) = check_adc_gate(state, tok, quota_proj.as_deref()) {
                return (code, err_body);
            }
            let mut st = state.lock().unwrap();
            st.next_id += 1;
            let id = format!("dir_{}", st.next_id);
            (200, json!({ "id": id }).to_string().into_bytes())
        }
        ("POST", "/upload/drive/v3/files") => {
            if let Err((code, err_body)) = check_adc_gate(state, tok, quota_proj.as_deref()) {
                return (code, err_body);
            }
            let mut st = state.lock().unwrap();
            st.next_id += 1;
            let id = format!("file_{}", st.next_id);
            let payload = extract_second_part(body);
            let sz = payload.len();
            st.files.insert(id.clone(), payload);
            (
                200,
                json!({
                    "id": id,
                    "name": "sponsored.bin",
                    "mimeType": "application/octet-stream",
                    "size": sz.to_string()
                })
                .to_string()
                .into_bytes(),
            )
        }
        ("GET", p) if p.starts_with("/drive/v3/files/") => {
            if let Err((code, err_body)) = check_adc_gate(state, tok, quota_proj.as_deref()) {
                return (code, err_body);
            }
            let id = p.trim_start_matches("/drive/v3/files/");
            let st = state.lock().unwrap();
            match st.files.get(id) {
                Some(bytes) => (200, bytes.clone()),
                None => (404, br#"{"error":"not_found"}"#.to_vec()),
            }
        }
        _ => (404, br#"{"error":"not_found"}"#.to_vec()),
    }
}

fn check_adc_gate(
    state: &Arc<Mutex<AdcCloudMockState>>,
    tok: &str,
    quota_proj: Option<&str>,
) -> Result<(), (u16, Vec<u8>)> {
    let Some((email, _, _, _)) = token_identity(tok) else {
        return Err((
            401,
            br#"{"error":{"errors":[{"reason":"authError"}]}}"#.to_vec(),
        ));
    };
    let Some(proj) = quota_proj.filter(|s| !s.is_empty()) else {
        return Err((
            403,
            br#"{"error":{"status":"PERMISSION_DENIED","message":"Google Drive API requires a quota project, which is not set by default."}}"#
                .to_vec(),
        ));
    };
    let mut st = state.lock().unwrap();
    if !st.drive_enabled_projects.contains(proj) {
        return Err((
            403,
            json!({
                "error": {
                    "status": "PERMISSION_DENIED",
                    "errors": [{ "reason": "accessNotConfigured" }],
                    "message": format!("Google Drive API has not been used in project {proj} before or it is disabled.")
                }
            })
            .to_string()
            .into_bytes(),
        ));
    }
    let member = format!("user:{email}");
    let allowed = st
        .project_iam_consumers
        .get(proj)
        .is_some_and(|set| set.contains(&member));
    if !allowed {
        return Err((
            403,
            json!({
                "error": {
                    "status": "PERMISSION_DENIED",
                    "message": format!("Caller does not have required permission to use project {proj}. Grant the caller the roles/serviceusage.serviceUsageConsumer role")
                }
            })
            .to_string()
            .into_bytes(),
        ));
    }
    if let Some(rem) = st
        .pending_propagation
        .get_mut(&(email.to_string(), proj.to_string()))
    {
        if *rem > 0 {
            *rem -= 1;
            return Err((
                403,
                br#"{"error":{"status":"PERMISSION_DENIED","message":"serviceusage.services.use propagating"}}"#
                    .to_vec(),
            ));
        }
    }
    Ok(())
}

fn extract_second_part(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let boundary = text.lines().next().unwrap_or("").trim().as_bytes();
    let mut offsets = Vec::new();
    let mut idx = 0usize;
    while let Some(rel) = raw[idx..]
        .windows(boundary.len())
        .position(|w| w == boundary)
    {
        offsets.push(idx + rel);
        idx += rel + boundary.len();
    }
    if offsets.len() >= 3 {
        let mid = &raw[offsets[1] + boundary.len()..offsets[2]];
        if let Some(h) = mid.windows(4).position(|w| w == b"\r\n\r\n") {
            return mid[h + 4..]
                .strip_suffix(b"\r\n")
                .unwrap_or(&mid[h + 4..])
                .to_vec();
        }
    }
    raw.to_vec()
}

fn build_test_service(mock: &AdcCloudMock, tag: &str) -> (CenterDriveService, std::path::PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("cds_v014_{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    let vault = TokenVault::from_optional_secret(Some("v014-test-key-32-bytes-secret!!!"));
    let storage = Arc::new(SqliteDriveStorage::open(&dir.join("db.sqlite3"), vault).unwrap());
    let drive = Arc::new(GoogleDriveV3Client::with_adc_endpoints(
        format!("{}/drive/v3", mock.base),
        format!("{}/upload/drive/v3", mock.base),
        AdcEndpointConfig {
            crm_base_url: format!("{}/crm/v1", mock.base),
            serviceusage_base_url: format!("{}/serviceusage/v1", mock.base),
            userinfo_url: format!("{}/oidc/userinfo", mock.base),
            propagation_delay: Duration::ZERO,
        },
    ));
    let oauth = Arc::new(LiveGoogleOAuthClient::new(
        Some(format!("{}/oauth/token", mock.base)),
        Some(format!("{}/oidc/userinfo", mock.base)),
        None,
    ));
    let fetcher = Arc::new(SsrfGuardedUrlFetcher::new_for_test_loopback());
    let svc = CenterDriveService::new(storage, drive, oauth, fetcher)
        .with_clock(Arc::new(|| 1_798_130_000));
    let _ = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/center-drive-storage/config",
            "body": json!({
                "oauth_client_id": "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",
                "oauth_client_secret": "d-FL95Q19q7MQmFpd7hHD0Ty"
            }).to_string()
        }),
        &svc,
    );
    (svc, dir)
}

#[test]
fn tier1_self_project_auto_enables_drive_api_during_oauth_login() {
    assert_eq!(
        sanitize_iam_user_email("  Zero99CK8@gmail.com "),
        Some("zero99ck8@gmail.com".to_string())
    );
    assert_eq!(sanitize_iam_user_email("allUsers"), None);
    assert_eq!(sanitize_iam_user_email("bad:role@example.com"), None);

    let mock = spawn_adc_cloud_mock();
    let (svc, dir) = build_test_service(&mock, "tier1");

    let start_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/center-drive-storage/oauth/start",
            "body": json!({ "redirect_uri": "https://gw.example.com/custom/center-drive-storage/oauth/callback" }).to_string()
        }),
        &svc,
    );
    assert_eq!(start_resp["status"], 200);
    let start_json: Value = serde_json::from_str(start_resp["body"].as_str().unwrap()).unwrap();
    let state_tok = start_json["oauth"]["state"].as_str().unwrap();

    let ex_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/center-drive-storage/oauth/exchange",
            "body": json!({ "state": state_tok, "code": "code-zero99" }).to_string()
        }),
        &svc,
    );
    assert_eq!(ex_resp["status"], 200, "exchange response: {ex_resp}");
    let ex_json: Value = serde_json::from_str(ex_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(ex_json["account"]["email"], "zero99ck8@gmail.com");
    assert_eq!(ex_json["account"]["quota_limit_bytes"], 400 * GB_DEC);
    assert_eq!(ex_json["account"]["quota_used_bytes"], 2_350_000_000_u64);
    assert_eq!(ex_json["account"]["health_status"], "healthy");
    assert_eq!(
        mock.state.lock().unwrap().enable_calls,
        vec!["gen-lang-client-0273686736".to_string()]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tier2_pool_sponsor_grants_iam_consumer_for_zero_project_and_tos_blocked_accounts() {
    let mock = spawn_adc_cloud_mock();
    let (svc, dir) = build_test_service(&mock, "tier2");

    // Insert sponsor without access_token (refresh_token only) so collect_pool_sponsor_tokens
    // automatically mints ya29.sponsor-fresh when sponsoring gikhac12345@gmail.com!
    for acc in [
        json!({
            "account_id": "prof-playgamelade8",
            "email": "playgamelade8@gmail.com",
            "refresh_token": "rt-sponsor",
            "quota_limit_bytes": 5 * TIB_BIN,
            "quota_used_bytes": 6_475_040_122_u64,
            "verify_quota": false
        }),
        json!({
            "account_id": "gikhac12345@gmail.com",
            "email": "gikhac12345@gmail.com",
            "access_token": "ya29.gikhac",
            "verify_quota": false
        }),
        json!({
            "account_id": "tosblocked@gmail.com",
            "email": "tosblocked@gmail.com",
            "access_token": "ya29.tosblocked",
            "verify_quota": false
        }),
    ] {
        let r = handle_request(
            &json!({
                "method": "POST",
                "path": "/custom/center-drive-storage/accounts",
                "body": acc.to_string()
            }),
            &svc,
        );
        assert_eq!(r["status"], 200);
    }

    assert!(mock.state.lock().unwrap().sponsor_refreshed);

    let sync_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/center-drive-storage/accounts/sync",
            "body": "{}"
        }),
        &svc,
    );
    assert_eq!(sync_resp["status"], 200, "sync failed: {sync_resp}");
    let sync_json: Value = serde_json::from_str(sync_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(sync_json["ok"], true);
    assert_eq!(sync_json["count"], 3);

    let by_id: HashMap<String, Value> = sync_json["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["id"].as_str().unwrap().to_string(), v.clone()))
        .collect();
    assert_eq!(
        by_id["gikhac12345@gmail.com"]["quota_limit_bytes"],
        15 * GB_DEC
    );
    assert_eq!(
        by_id["gikhac12345@gmail.com"]["quota_used_bytes"],
        120_000_000_u64
    );
    assert_eq!(
        by_id["tosblocked@gmail.com"]["quota_limit_bytes"],
        200 * GB_DEC
    );
    assert!(
        mock.state.lock().unwrap().set_iam_calls >= 3,
        "1st 409 retry + 2 IAM grants expected"
    );

    // Upload directly onto the 0-project IAM-sponsored account and download back cleanly.
    let up_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/center-drive-storage/files/upload",
            "body": json!({
                "file_name": "zero_proj_ok.bin",
                "folder_path": "/adc-sponsored/verify",
                "placement_policy": "pinned_account",
                "preferred_account_id": "gikhac12345@gmail.com",
                "content_base64": STANDARD.encode(b"sponsored-zero-project-payload")
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(up_resp["status"], 200, "upload failed: {up_resp}");
    let up_json: Value = serde_json::from_str(up_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        up_json["result"]["file"]["account_id"],
        "gikhac12345@gmail.com"
    );
    let file_id = up_json["result"]["file"]["id"].as_str().unwrap();

    let dl_resp = handle_request(
        &json!({
            "method": "GET",
            "path": format!("/custom/center-drive-storage/files/{file_id}/download")
        }),
        &svc,
    );
    assert_eq!(dl_resp["status"], 200);
    assert_eq!(
        STANDARD
            .decode(dl_resp["body_b64"].as_str().unwrap())
            .unwrap(),
        b"sponsored-zero-project-payload"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
