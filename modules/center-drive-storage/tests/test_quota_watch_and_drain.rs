//! `v0.1.3` Regression & Feature Suite:
//! 1. Non-sensitive `drive.file` + `cloud-platform` OAuth2 scopes & `764086051850-` auto-remote redirect
//! 2. Periodic `5 TB -> 15 GB / 5 GB` quota-downgrade detection & automatic emergency evacuation
//! 3. 1-Click `0-byte` `Drain Account` HTTP & MCP `drain_drive_account` (including `force_unpin`)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use center_drive_storage::crypto::TokenVault;
use center_drive_storage::domain::DomainError;
use center_drive_storage::handlers::handle_request;
use center_drive_storage::ports::{
    DriveApiPort, DriveQuotaInfo, DriveUploadedFile, OAuthPort, OAuthTokenBundle, UrlFetchPort,
};
use center_drive_storage::service::CenterDriveService;
use center_drive_storage::storage::SqliteDriveStorage;
use center_drive_storage::transport::{
    oauth_scopes_for_client, ADC_DRIVE_OAUTH_SCOPES, DRIVE_OAUTH_SCOPES, REMOTE_OOB_REDIRECT_URI,
};

const GIB: u64 = 1024 * 1024 * 1024;
const TIB: u64 = 1024 * GIB;

#[derive(Default)]
struct InMemDriveCloud {
    quotas: Mutex<HashMap<String, (String, u64, u64)>>,
    blobs: Mutex<HashMap<(String, String), Vec<u8>>>,
    seq: AtomicU64,
}

impl InMemDriveCloud {
    fn set_quota(&self, token: &str, email: &str, limit: u64, used: u64) {
        self.quotas
            .lock()
            .unwrap()
            .insert(token.to_owned(), (email.to_owned(), limit, used));
    }
}

impl DriveApiPort for InMemDriveCloud {
    fn fetch_about_quota(&self, access_token: &str) -> Result<DriveQuotaInfo, DomainError> {
        let map = self.quotas.lock().unwrap();
        let (email, limit, used) = map
            .get(access_token)
            .cloned()
            .unwrap_or_else(|| ("unknown@example.com".into(), 15 * GIB, 0));
        Ok(DriveQuotaInfo {
            email: Some(email.clone()),
            display_name: Some(email),
            limit_bytes: limit,
            usage_bytes: used,
            trash_bytes: 0,
        })
    }

    fn ensure_folder(
        &self,
        _access_token: &str,
        name: &str,
        _parent_drive_id: Option<&str>,
    ) -> Result<String, DomainError> {
        let id = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(format!("dir_{name}_{id}"))
    }

    fn upload_file(
        &self,
        access_token: &str,
        _parent_drive_id: &str,
        file_name: &str,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<DriveUploadedFile, DomainError> {
        let id = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let fid = format!("file_{id}");
        self.blobs
            .lock()
            .unwrap()
            .insert((access_token.to_owned(), fid.clone()), bytes.to_vec());
        Ok(DriveUploadedFile {
            drive_file_id: fid.clone(),
            name: file_name.to_owned(),
            mime_type: mime_type.to_owned(),
            size_bytes: bytes.len() as u64,
            web_view_link: Some(format!("https://drive.google.com/file/d/{fid}/view")),
            web_content_link: None,
        })
    }

    fn download_file(
        &self,
        access_token: &str,
        drive_file_id: &str,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, DomainError> {
        self.blobs
            .lock()
            .unwrap()
            .get(&(access_token.to_owned(), drive_file_id.to_owned()))
            .cloned()
            .ok_or_else(|| DomainError::NotFound {
                kind: "drive_file",
                id: drive_file_id.to_owned(),
            })
    }

    fn delete_file(&self, access_token: &str, drive_file_id: &str) -> Result<(), DomainError> {
        self.blobs
            .lock()
            .unwrap()
            .remove(&(access_token.to_owned(), drive_file_id.to_owned()));
        Ok(())
    }
}

struct StubOAuth;

impl OAuthPort for StubOAuth {
    fn exchange_code(
        &self,
        _cid: &str,
        _csec: Option<&str>,
        code: &str,
        _verifier: &str,
        _redir: &str,
    ) -> Result<OAuthTokenBundle, DomainError> {
        Ok(OAuthTokenBundle {
            access_token: format!("tok-{code}"),
            refresh_token: Some(format!("rt-{code}")),
            expires_in_secs: Some(3600),
            email: Some(format!("{code}@example.com")),
            display_name: Some(code.to_owned()),
        })
    }

    fn refresh_access_token(
        &self,
        _cid: &str,
        _csec: Option<&str>,
        rt: &str,
    ) -> Result<OAuthTokenBundle, DomainError> {
        Ok(OAuthTokenBundle {
            access_token: format!("refreshed-{rt}"),
            refresh_token: None,
            expires_in_secs: Some(3600),
            email: None,
            display_name: None,
        })
    }

    fn scan_local_profiles(&self) -> Result<Vec<(String, OAuthTokenBundle)>, DomainError> {
        Ok(Vec::new())
    }
}

struct NoopUrlFetch;

impl UrlFetchPort for NoopUrlFetch {
    fn fetch_bytes(
        &self,
        _url: &str,
        _max: usize,
    ) -> Result<(Vec<u8>, Option<String>), DomainError> {
        Err(DomainError::Validation("disabled in unit test".into()))
    }
}

fn build_harness() -> (CenterDriveService, Arc<InMemDriveCloud>, Arc<AtomicU64>) {
    let vault = TokenVault::from_optional_secret(Some("v013-test-master-key-32-bytes!!!"));
    let storage = Arc::new(SqliteDriveStorage::open_in_memory(vault).unwrap());
    let cloud = Arc::new(InMemDriveCloud::default());
    let now_clock = Arc::new(AtomicU64::new(1_800_000_000));
    let clock_ref = Arc::clone(&now_clock);
    let svc = CenterDriveService::new(
        storage,
        Arc::clone(&cloud) as Arc<dyn DriveApiPort>,
        Arc::new(StubOAuth),
        Arc::new(NoopUrlFetch),
    )
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));
    (svc, cloud, now_clock)
}

fn rpc_json(svc: &CenterDriveService, method: &str, path: &str, body: Value) -> (u16, Value) {
    let resp = handle_request(
        &json!({
            "method": method,
            "path": path,
            "headers": { "content-type": "application/json" },
            "body": body.to_string()
        }),
        svc,
    );
    let st = u16::try_from(resp["status"].as_u64().unwrap()).unwrap();
    let val: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    (st, val)
}

#[test]
fn oauth_uses_non_sensitive_drive_file_scope_and_auto_remote_redirect_for_cloud_sdk() {
    let (svc, _, _) = build_harness();
    let cloud_sdk_cid = "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com";

    assert_eq!(
        oauth_scopes_for_client(cloud_sdk_cid),
        ADC_DRIVE_OAUTH_SCOPES
    );
    assert!(ADC_DRIVE_OAUTH_SCOPES.contains("auth/drive.file"));
    assert!(ADC_DRIVE_OAUTH_SCOPES.contains("auth/cloud-platform"));
    assert!(!ADC_DRIVE_OAUTH_SCOPES.contains("auth/drive "));

    assert_eq!(
        oauth_scopes_for_client("123456-custom.apps.googleusercontent.com"),
        DRIVE_OAUTH_SCOPES
    );
    assert!(DRIVE_OAUTH_SCOPES.contains("auth/drive.file"));
    assert!(!DRIVE_OAUTH_SCOPES.contains("auth/drive "));

    let (st_cfg, _) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/config",
        json!({ "oauth_client_id": cloud_sdk_cid }),
    );
    assert_eq!(st_cfg, 200);

    // Remote Cloudflare Tunnel origin + flow_mode="auto" -> must auto-switch to sdk.cloud.google.com remote copy-paste!
    let (st_rem, rem) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/oauth/start",
        json!({
            "flow_mode": "auto",
            "redirect_uri": "https://gateway.genrostore.com/custom/center-drive-storage/oauth/callback"
        }),
    );
    assert_eq!(st_rem, 200);
    assert_eq!(rem["oauth"]["flow_mode"], "remote");
    assert_eq!(rem["oauth"]["redirect_uri"], REMOTE_OOB_REDIRECT_URI);
    let rem_url = rem["oauth"]["auth_url"].as_str().unwrap();
    assert!(rem_url.contains("token_usage=remote"));
    assert!(rem_url.contains("drive.file"));
    assert!(rem_url.contains("cloud-platform"));
    assert!(!rem_url.contains("auth%2Fdrive%20"));

    // Localhost origin + flow_mode="auto" -> must keep popup callback on localhost!
    let (st_loc, loc) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/oauth/start",
        json!({
            "flow_mode": "auto",
            "redirect_uri": "http://localhost:20129/custom/center-drive-storage/oauth/callback"
        }),
    );
    assert_eq!(st_loc, 200);
    assert_eq!(loc["oauth"]["flow_mode"], "popup");
    assert_eq!(
        loc["oauth"]["redirect_uri"],
        "http://localhost:20129/custom/center-drive-storage/oauth/callback"
    );
}

#[test]
fn periodic_quota_watch_detects_5tb_to_15gb_and_5gb_drop_and_auto_evacuates() {
    let (svc, cloud, clock) = build_harness();
    cloud.set_quota("tok-5tb", "edu-5tb@example.com", 5 * TIB, 20 * GIB);
    cloud.set_quota("tok-backup", "backup-2tb@example.com", 2 * TIB, 10 * GIB);

    let _ = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/config",
        json!({
            "quota_sync_interval_secs": 300,
            "auto_rebalance_on_quota_drop": true
        }),
    );
    for (id, tok) in [("acc-5tb", "tok-5tb"), ("acc-backup", "tok-backup")] {
        let (st, _) = rpc_json(
            &svc,
            "POST",
            "/custom/center-drive-storage/accounts",
            json!({ "account_id": id, "access_token": tok, "verify_quota": true }),
        );
        assert_eq!(st, 200);
    }

    // Store 3 files specifically onto acc-5tb before plan expires
    let mut uploaded_ids = Vec::new();
    for idx in 1..=3 {
        let (st, up) = rpc_json(
            &svc,
            "POST",
            "/custom/center-drive-storage/files/upload",
            json!({
                "file_name": format!("video_part_{idx}.mp4"),
                "folder_path": "/renders/batch",
                "preferred_account_id": "acc-5tb",
                "placement_policy": "folder_affinity",
                "content_text": format!("lossless-video-payload-segment-{idx}")
            }),
        );
        assert_eq!(st, 200);
        assert_eq!(up["result"]["file"]["account_id"], "acc-5tb");
        uploaded_ids.push(up["result"]["file"]["id"].as_str().unwrap().to_string());
    }

    // Not due yet (only 60s elapsed < 300s interval)
    clock.fetch_add(60, Ordering::Relaxed);
    assert_eq!(svc.run_periodic_quota_watch_if_due().unwrap(), 0);

    // Google downgrades acc-5tb from 5 TiB -> 5 GiB while usage is 18 GiB (360% over quota!)
    cloud.set_quota("tok-5tb", "edu-5tb@example.com", 5 * GIB, 18 * GIB);
    clock.fetch_add(300, Ordering::Relaxed);
    let synced_count = svc.run_periodic_quota_watch_if_due().unwrap();
    assert_eq!(synced_count, 2);

    // Verify alert recorded and all 3 files automatically evacuated onto acc-backup!
    let (st_al, al_body) = rpc_json(
        &svc,
        "GET",
        "/custom/center-drive-storage/accounts/alerts",
        json!({}),
    );
    assert_eq!(st_al, 200);
    let alerts = al_body["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["account_id"], "acc-5tb");
    assert_eq!(alerts[0]["previous_limit_bytes"], 5 * TIB);
    assert_eq!(alerts[0]["new_limit_bytes"], 5 * GIB);
    assert_eq!(alerts[0]["over_quota"], true);
    assert_eq!(alerts[0]["auto_evacuated_files"], 3);

    for (idx, fid) in uploaded_ids.iter().enumerate() {
        let f = svc.get_file(fid).unwrap();
        assert_eq!(f.account_id.as_str(), "acc-backup");
        let (_, bytes) = svc.download_file_bytes(fid, None).unwrap();
        assert_eq!(
            bytes,
            format!("lossless-video-payload-segment-{}", idx + 1).as_bytes()
        );
    }

    // New uploads automatically avoid the over-quota downgraded acc-5tb
    let (st_new, up_new) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/files/upload",
        json!({
            "file_name": "fresh_after_drop.txt",
            "folder_path": "/renders/batch",
            "content_text": "routed-to-healthy-backup"
        }),
    );
    assert_eq!(st_new, 200);
    assert_eq!(up_new["result"]["file"]["account_id"], "acc-backup");

    // Clear alerts cleanly
    let (st_clr, clr) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/accounts/alerts/clear",
        json!({ "account_id": "acc-5tb" }),
    );
    assert_eq!(st_clr, 200);
    assert_eq!(clr["cleared"], 1);
    assert!(svc.list_quota_alerts().unwrap().is_empty());
}

#[test]
fn drain_account_evacuates_100_percent_to_zero_bytes_across_http_and_mcp_including_pinned() {
    let (svc, cloud, _) = build_harness();
    cloud.set_quota(
        "tok-expiring",
        "expiring-soon@example.com",
        5 * TIB,
        10 * GIB,
    );
    cloud.set_quota("tok-target", "healthy-target@example.com", 2 * TIB, 5 * GIB);

    for (id, tok) in [
        ("acc-expiring", "tok-expiring"),
        ("acc-target", "tok-target"),
    ] {
        let (st, _) = rpc_json(
            &svc,
            "POST",
            "/custom/center-drive-storage/accounts",
            json!({ "account_id": id, "access_token": tok, "verify_quota": true }),
        );
        assert_eq!(st, 200);
    }

    // Upload 1 normal file + 1 zero-byte marker + 1 strictly pinned_account file on acc-expiring
    let (_, f1) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/files/upload",
        json!({
            "file_name": "archive_01.tar",
            "folder_path": "/archives",
            "preferred_account_id": "acc-expiring",
            "placement_policy": "folder_affinity",
            "content_text": "archive-payload-bytes-01"
        }),
    );
    assert_eq!(f1["result"]["file"]["account_id"], "acc-expiring");

    let (_, f_zero) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/files/upload",
        json!({
            "file_name": ".keep",
            "folder_path": "/archives",
            "preferred_account_id": "acc-expiring",
            "content_text": ""
        }),
    );
    assert_eq!(f_zero["result"]["file"]["account_id"], "acc-expiring");

    let (_, f_pin) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/files/upload",
        json!({
            "file_name": "pinned_master.mkv",
            "folder_path": "/strict-vault",
            "preferred_account_id": "acc-expiring",
            "placement_policy": "pinned_account",
            "content_text": "strictly-pinned-important-asset"
        }),
    );
    assert_eq!(f_pin["result"]["file"]["account_id"], "acc-expiring");

    // 1. Dry-run preview with force_unpin=false reports 2 movable + 1 pinned skipped without disabling account
    let (st_dry, dry) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/accounts/acc-expiring/drain",
        json!({ "dry_run": true, "force_unpin": false }),
    );
    assert_eq!(st_dry, 200);
    assert_eq!(dry["report"]["proposed_moves"], 2);
    assert_eq!(dry["report"]["pinned_skipped_files"], 1);
    assert_eq!(dry["report"]["remaining_files"], 1);

    // 2. Execute full 0-byte Drain via MCP tool `drain_drive_account` (force_unpin=true, disable_source=true)
    let (st_mcp, mcp_out) = rpc_json(
        &svc,
        "POST",
        "/custom/center-drive-storage/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "drain_drive_account",
                "arguments": {
                    "account_id": "acc-expiring",
                    "dry_run": false,
                    "disable_source": true,
                    "force_unpin": true
                }
            }
        }),
    );
    assert_eq!(st_mcp, 200);
    assert_eq!(mcp_out["result"]["isError"], false);
    let inner: Value =
        serde_json::from_str(mcp_out["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["report"]["source_disabled"], true);
    assert_eq!(inner["report"]["executed_moves"], 3);
    assert_eq!(inner["report"]["remaining_files"], 0);
    assert_eq!(inner["report"]["remaining_bytes"], 0);

    // Verify source account is disabled and holds 0 files, while acc-target holds all 3 files intact!
    let accounts = svc.list_accounts().unwrap();
    let src_acc = accounts
        .iter()
        .find(|a| a.id.as_str() == "acc-expiring")
        .unwrap();
    assert!(!src_acc.enabled);

    let (_, left_on_src) = rpc_json(
        &svc,
        "GET",
        "/custom/center-drive-storage/files?account_id=acc-expiring",
        json!({}),
    );
    assert_eq!(left_on_src["count"], 0);

    let (_, moved_to_dst) = rpc_json(
        &svc,
        "GET",
        "/custom/center-drive-storage/files?account_id=acc-target",
        json!({}),
    );
    assert_eq!(moved_to_dst["count"], 3);
}
