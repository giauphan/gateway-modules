//! Loopback Google OAuth2 + Drive v3 Wire E2E, Rebalance, 13 MCP Tools & UI Hygiene Tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic
)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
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
    GoogleDriveV3Client, LiveGoogleOAuthClient, SsrfGuardedUrlFetcher,
};

const TEST_MASTER_KEY: &str = "test-master-key-32bytes-secret!!";
const GIB: u64 = 1024 * 1024 * 1024;

type ParsedHttpReq = (String, String, HashMap<String, String>, Vec<u8>);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn db_path(&self) -> PathBuf {
        self.0.join("cds_e2e.sqlite3")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct FakeDriveState {
    next_id: usize,
    folders: HashMap<(String, String), String>,
    files: HashMap<String, Vec<u8>>,
    folder_create_calls: usize,
    delete_calls: usize,
    token_refresh_calls: usize,
    expire_drive2_once: bool,
    source_blob: Vec<u8>,
}

struct FakeGoogleServer {
    base_url: String,
    state: Arc<Mutex<FakeDriveState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for FakeGoogleServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(
            &self.base_url.trim_start_matches("http://").parse().unwrap(),
            Duration::from_millis(100),
        );
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http(stream: &mut TcpStream) -> Option<ParsedHttpReq> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let (mut buf, mut chunk) = (Vec::with_capacity(4096), [0u8; 2048]);
    let header_end = loop {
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
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split_whitespace();
    let (method, target) = (parts.next()?.to_string(), parts.next()?.to_string());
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
    let mut body = buf[header_end..].to_vec();
    while body.len() < len {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(len);
    Some((method, target, headers, body))
}

fn write_http(stream: &mut TcpStream, status: u16, ct: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        401 => "Unauthorized",
        403 => "Forbidden",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn extract_multipart_payload(body: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(body);
    let first_line = text.lines().next().unwrap_or("");
    let delim = first_line.trim().as_bytes();
    let mut parts = Vec::new();
    let mut cur = 0usize;
    while let Some(rel) = body[cur..].windows(delim.len()).position(|w| w == delim) {
        parts.push(cur + rel);
        cur += rel + delim.len();
    }
    if parts.len() >= 3 {
        let seg = &body[parts[1] + delim.len()..parts[2]];
        if let Some(pos) = seg.windows(4).position(|w| w == b"\r\n\r\n") {
            let mut payload = &seg[pos + 4..];
            if let Some(s) = payload.strip_suffix(b"\r\n") {
                payload = s;
            }
            return payload.to_vec();
        }
    }
    body.to_vec()
}

fn start_fake_google(source_blob: Vec<u8>) -> FakeGoogleServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(FakeDriveState {
        source_blob,
        expire_drive2_once: true,
        ..FakeDriveState::default()
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let (st_c, stop_c) = (Arc::clone(&state), Arc::clone(&stop));

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_c.load(Ordering::Acquire) {
                break;
            }
            if let Ok(mut s) = incoming {
                if let Some((m, t, h, b)) = read_http(&mut s) {
                    serve_google(&mut s, &st_c, &m, &t, &h, &b);
                }
            }
        }
    });

    FakeGoogleServer {
        base_url: format!("http://127.0.0.1:{}", addr.port()),
        state,
        stop,
        handle: Some(handle),
    }
}

fn serve_google(
    s: &mut TcpStream,
    state: &Arc<Mutex<FakeDriveState>>,
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let auth = headers
        .get("authorization")
        .map(String::as_str)
        .unwrap_or("");
    let txt = String::from_utf8_lossy(body);

    match (method, path) {
        ("GET", "/source/asset.bin") => {
            let blob = state.lock().unwrap().source_blob.clone();
            write_http(s, 200, "application/octet-stream", &blob);
        }
        ("POST", "/token") => {
            let mut st = state.lock().unwrap();
            let tag = if txt.contains("grant_type=refresh_token") {
                st.token_refresh_calls += 1;
                if txt.contains("drive-2") {
                    "drive-2-refreshed"
                } else {
                    "drive-1-refreshed"
                }
            } else if txt.contains("code-full") {
                "drive-full"
            } else if txt.contains("code-2") {
                "drive-2-stale"
            } else {
                "drive-1"
            };
            let resp = json!({
                "access_token": format!("ya29.{tag}"),
                "refresh_token": format!("1//{tag}"),
                "expires_in": 3600
            });
            write_http(s, 200, "application/json", resp.to_string().as_bytes());
        }
        ("GET", "/userinfo") => {
            let email = if auth.contains("drive-full") {
                "drive-full@example.com"
            } else if auth.contains("drive-2") {
                "drive-2@example.com"
            } else {
                "drive-1@example.com"
            };
            let resp = json!({ "email": email, "name": email });
            write_http(s, 200, "application/json", resp.to_string().as_bytes());
        }
        ("GET", "/drive/v3/about") => {
            let (email, limit, usage) = if auth.contains("drive-full") {
                ("drive-full@example.com", 60 * GIB, 2 * GIB)
            } else if auth.contains("drive-2") {
                ("drive-2@example.com", 50 * GIB, 5 * GIB)
            } else {
                ("drive-1@example.com", 15 * GIB, 5 * GIB)
            };
            let resp = json!({
                "user": { "emailAddress": email, "displayName": email },
                "storageQuota": {
                    "limit": limit.to_string(),
                    "usage": usage.to_string(),
                    "usageInDriveTrash": "0"
                }
            });
            write_http(s, 200, "application/json", resp.to_string().as_bytes());
        }
        ("GET", "/drive/v3/files") => {
            let mut st = state.lock().unwrap();
            if auth.contains("drive-2-stale") && st.expire_drive2_once {
                st.expire_drive2_once = false;
                let err = json!({ "error": { "errors": [{ "reason": "authError" }] } });
                write_http(s, 401, "application/json", err.to_string().as_bytes());
                return;
            }
            let key = (auth.to_string(), query.to_string());
            let files = match st.folders.get(&key) {
                Some(id) => json!([{ "id": id, "name": "cached" }]),
                None => json!([]),
            };
            write_http(
                s,
                200,
                "application/json",
                json!({ "files": files }).to_string().as_bytes(),
            );
        }
        ("POST", "/drive/v3/files") => {
            let mut st = state.lock().unwrap();
            st.next_id += 1;
            st.folder_create_calls += 1;
            let fid = format!("gdfolder_{}", st.next_id);
            let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let name = parsed.get("name").and_then(Value::as_str).unwrap_or("dir");
            st.folders
                .insert((auth.to_string(), name.to_string()), fid.clone());
            write_http(
                s,
                200,
                "application/json",
                json!({ "id": fid }).to_string().as_bytes(),
            );
        }
        ("POST", "/upload/drive/v3/files") => {
            if auth.contains("drive-full") {
                let err = json!({
                    "error": { "errors": [{ "reason": "storageQuotaExceeded" }] }
                });
                write_http(s, 403, "application/json", err.to_string().as_bytes());
                return;
            }
            let mut st = state.lock().unwrap();
            st.next_id += 1;
            let fid = format!("gdfile_{}", st.next_id);
            let payload = extract_multipart_payload(body);
            let sz = payload.len();
            st.files.insert(fid.clone(), payload);
            let resp = json!({
                "id": fid,
                "name": "uploaded.bin",
                "mimeType": "application/octet-stream",
                "size": sz.to_string(),
                "webViewLink": format!("https://drive.google.com/file/d/{fid}/view")
            });
            write_http(s, 200, "application/json", resp.to_string().as_bytes());
        }
        ("GET", p) if p.starts_with("/drive/v3/files/") => {
            let id = p.trim_start_matches("/drive/v3/files/");
            let st = state.lock().unwrap();
            if let Some(bytes) = st.files.get(id) {
                write_http(s, 200, "application/octet-stream", bytes);
            } else {
                write_http(s, 404, "application/json", br#"{"error":"not_found"}"#);
            }
        }
        ("DELETE", p) if p.starts_with("/drive/v3/files/") => {
            let id = p.trim_start_matches("/drive/v3/files/");
            let mut st = state.lock().unwrap();
            st.files.remove(id);
            st.delete_calls += 1;
            write_http(s, 204, "text/plain", b"");
        }
        _ => write_http(s, 404, "application/json", br#"{"error":"not_found"}"#),
    }
}

fn call_json(service: &CenterDriveService, method: &str, path: &str, body: Value) -> (u16, Value) {
    let resp = handle_request(
        &json!({
            "method": method,
            "path": path,
            "headers": { "content-type": "application/json" },
            "body": body.to_string()
        }),
        service,
    );
    let st = u16::try_from(resp["status"].as_u64().unwrap()).unwrap();
    let parsed: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap_or(Value::Null);
    (st, parsed)
}

#[test]
fn full_oauth_load_balanced_upload_failover_refresh_rebalance_and_mcp_e2e() {
    let fake = start_fake_google(b"remote-url-fetched-video-payload".to_vec());
    let tmp = TempDir::new("cds_full_e2e");
    let vault = TokenVault::from_optional_secret(Some(TEST_MASTER_KEY));
    let storage = Arc::new(SqliteDriveStorage::open(&tmp.db_path(), vault).unwrap());
    let drive = Arc::new(GoogleDriveV3Client::with_base_urls(
        format!("{}/drive/v3", fake.base_url),
        format!("{}/upload/drive/v3", fake.base_url),
    ));
    let oauth = Arc::new(LiveGoogleOAuthClient::new(
        Some(format!("{}/token", fake.base_url)),
        Some(format!("{}/userinfo", fake.base_url)),
        None,
    ));
    let fetcher = Arc::new(SsrfGuardedUrlFetcher::new_for_test_loopback());
    let service = CenterDriveService::new(storage, drive, oauth, fetcher);

    let (st_cfg, _) = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/config",
        json!({
            "oauth_client_id": "test-client.apps.googleusercontent.com",
            "oauth_client_secret": "test-client-secret-local",
            "strategy": "most_free_space"
        }),
    );
    assert_eq!(st_cfg, 200);

    for code in ["code-1", "code-2", "code-full"] {
        let (st_s, start_body) = call_json(
            &service,
            "POST",
            "/custom/center-drive-storage/oauth/start",
            json!({ "redirect_uri": "http://127.0.0.1:20129/custom/center-drive-storage/oauth/callback" }),
        );
        assert_eq!(st_s, 200);
        let state_tok = start_body["oauth"]["state"].as_str().unwrap();
        let (st_e, ex_body) = call_json(
            &service,
            "POST",
            "/custom/center-drive-storage/oauth/exchange",
            json!({ "state": state_tok, "code": code }),
        );
        assert_eq!(st_e, 200, "OAuth exchange failed: {ex_body}");
    }

    let (st_u1, u1) = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/files/upload",
        json!({
            "file_name": "render_scene_01.mp4",
            "folder_path": "/projects/video-renders/december",
            "content_base64": STANDARD.encode(b"mp4-binary-scene-01-bytes")
        }),
    );
    assert_eq!(st_u1, 200, "upload 1 failed: {u1}");
    assert!(u1["result"]["failover_occurred"].as_bool().unwrap());
    assert_eq!(u1["result"]["file"]["account_email"], "drive-2@example.com");
    let folders_after_first = fake.state.lock().unwrap().folder_create_calls;
    assert_eq!(
        folders_after_first, 8,
        "4 folders attempted on drive-full before upload 403 + 4 materialized on drive-2"
    );
    assert!(
        fake.state.lock().unwrap().token_refresh_calls >= 1,
        "401 on drive-2 must auto-refresh token"
    );

    let boundary = "----CdsE2eBoundary99";
    let non_utf8_blob: &[u8] = b"\x89PNG\r\n\x1a\n\x00\xff\xfe\xfdRAW_BINARY_PIXELS";
    let mut mp_raw = Vec::new();
    mp_raw.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"folder_path\"\r\n\r\n/projects/video-renders/december\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"frame.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .as_bytes(),
    );
    mp_raw.extend_from_slice(non_utf8_blob);
    mp_raw.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let mp_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/center-drive-storage/files/upload",
            "headers": [
                ["Content-Type", format!("multipart/form-data; boundary={boundary}")],
                ["X-Gateway-Sendfile-Capable", "1"]
            ],
            "body": String::from_utf8_lossy(&mp_raw),
            "body_b64": STANDARD.encode(&mp_raw)
        }),
        &service,
    );
    assert_eq!(mp_resp["status"], 200);
    let mp_json: Value = serde_json::from_str(mp_resp["body"].as_str().unwrap()).unwrap();
    let png_id = mp_json["result"]["file"]["id"].as_str().unwrap();
    assert_eq!(
        fake.state.lock().unwrap().folder_create_calls,
        folders_after_first,
        "cached SQLite FolderBinding must avoid redundant Drive folder RPCs"
    );
    let png_dl = handle_request(
        &json!({
            "method": "GET",
            "path": format!("/custom/center-drive-storage/files/{png_id}/download")
        }),
        &service,
    );
    assert_eq!(png_dl["status"], 200);
    assert_eq!(
        STANDARD
            .decode(png_dl["body_b64"].as_str().unwrap())
            .unwrap(),
        non_utf8_blob
    );

    let (st_mcp, mcp_res) = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "save_file_balanced",
                "arguments": {
                    "file_name": "asset_from_url.bin",
                    "folder_path": "/projects/video-renders/december",
                    "source_url": format!("{}/source/asset.bin", fake.base_url)
                }
            }
        }),
    );
    assert_eq!(st_mcp, 200);
    assert_eq!(mcp_res["result"]["isError"], false);

    let (st_ov, _) = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/accounts",
        json!({
            "account_id": "drive-overloaded",
            "email": "drive-1@example.com",
            "access_token": "ya29.drive-1",
            "quota_limit_bytes": 10 * GIB,
            "quota_used_bytes": 8 * GIB,
            "verify_quota": false
        }),
    );
    assert_eq!(st_ov, 200);
    let (_, pinned_up) = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/files/upload",
        json!({
            "file_name": "movable_chunk.bin",
            "folder_path": "/staging/hot",
            "preferred_account_id": "drive-overloaded",
            "placement_policy": "folder_affinity",
            "content_text": "rebalance-me-across-drives"
        }),
    );
    let movable_id = pinned_up["result"]["file"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/accounts",
        json!({
            "account_id": "drive-overloaded",
            "email": "drive-1@example.com",
            "access_token": "ya29.drive-1",
            "quota_limit_bytes": 10 * GIB,
            "quota_used_bytes": 9500 * 1024 * 1024_u64,
            "verify_quota": false
        }),
    );

    let (_, dry) = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/storage/rebalance",
        json!({ "target_max_fill_ratio": 0.85, "dry_run": true }),
    );
    assert!(dry["report"]["proposed_moves"].as_u64().unwrap() >= 1);

    let (_, exec_reb) = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/storage/rebalance",
        json!({ "target_max_fill_ratio": 0.85, "dry_run": false }),
    );
    assert!(exec_reb["report"]["executed_moves"].as_u64().unwrap() >= 1);

    let dl = handle_request(
        &json!({
            "method": "GET",
            "path": format!("/custom/center-drive-storage/files/{movable_id}/download")
        }),
        &service,
    );
    assert_eq!(dl["status"], 200);
    let dl_bytes = STANDARD.decode(dl["body_b64"].as_str().unwrap()).unwrap();
    assert_eq!(dl_bytes, b"rebalance-me-across-drives");

    let del = handle_request(
        &json!({
            "method": "DELETE",
            "path": format!("/custom/center-drive-storage/files/{movable_id}")
        }),
        &service,
    );
    assert_eq!(del["status"], 200);
    assert!(fake.state.lock().unwrap().delete_calls >= 2);

    let (_, tools_rpc) = call_json(
        &service,
        "POST",
        "/custom/center-drive-storage/mcp",
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    assert_eq!(tools_rpc["result"]["tools"].as_array().unwrap().len(), 13);

    for ui_path in [
        "/custom/center-drive-storage/ui",
        "/custom/center-drive-storage/docs",
        "/custom/center-drive-storage/openapi.json",
    ] {
        let r = handle_request(&json!({ "method": "GET", "path": ui_path }), &service);
        assert_eq!(r["status"], 200, "{ui_path}");
        let html = r["body"].as_str().unwrap();
        if ui_path.ends_with("/ui") {
            assert!(html.contains("tabular-nums"));
            assert!(html.contains("prefers-reduced-motion"));
            assert!(!html.contains("alert("));
            assert!(!html.contains("confirm("));
            assert!(!html.contains("prompt("));
            assert!(
                html.chars().all(|c| (c as u32) < 0x1F300),
                "UI chrome must contain zero raw OS emojis"
            );
        }
    }
}

#[test]
fn binary_and_launcher_stdio_stream_smoke() {
    let bin = env!("CARGO_BIN_EXE_center-drive-storage");
    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver.stdout).trim(),
        concat!("center-drive-storage ", env!("CARGO_PKG_VERSION"))
    );

    let tmp = TempDir::new("cds_stdio_smoke");
    let frames = [
        json!({"id": "smoke-health", "method": "GET", "path": "/custom/center-drive-storage/health"}),
        json!({
            "id": "smoke-mcp-init",
            "method": "POST",
            "path": "/custom/center-drive-storage/mcp",
            "headers": {"content-type": "application/json"},
            "body": json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}}
            }).to_string()
        }),
        json!({
            "id": "smoke-mcp-tools",
            "method": "POST",
            "path": "/custom/center-drive-storage/mcp",
            "headers": {"content-type": "application/json"},
            "body": json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).to_string()
        }),
    ];
    let mut payload = String::new();
    for f in &frames {
        payload.push_str(&f.to_string());
        payload.push('\n');
    }

    let mut child = Command::new(bin)
        .env("CENTER_DRIVE_BASE_DIR", &tmp.0)
        .env("CENTER_DRIVE_HTTP_PORT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["status"], 200);
    let health_body: Value = serde_json::from_str(lines[0]["body"].as_str().unwrap()).unwrap();
    assert_eq!(health_body["status"], "healthy");
    assert_eq!(health_body["vault_encrypted"], true);
    let tools_body: Value = serde_json::from_str(lines[2]["body"].as_str().unwrap()).unwrap();
    assert_eq!(tools_body["result"]["tools"].as_array().unwrap().len(), 13);
}
