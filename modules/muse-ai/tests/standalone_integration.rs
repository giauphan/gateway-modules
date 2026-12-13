//! End-to-end integration & security regression tests for standalone `muse-ai` module.

use base64::Engine as _;
use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn setup_isolated_service() -> (std::path::PathBuf, MuseStandaloneService) {
    let dir = std::env::temp_dir().join(format!("muse_standalone_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("MUSE_AI_DISABLE_BG_CLEANUP", "1");
    std::env::set_var("MUSE_AI_QUIET_LOGS", "1");
    std::env::set_var("GW_STATE_DIR", dir.join("state"));
    std::env::set_var("GW_MODULE_DB_PATH", dir.join("gateway.db"));
    std::env::set_var("GW_MODULE_DB_PREFIX", "mod_muse_ai__");
    let svc = MuseStandaloneService::new(dir.clone()).unwrap();
    (dir, svc)
}

fn parse_rpc_body(resp: &Value) -> Value {
    let s = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    serde_json::from_str(s).unwrap_or_else(|_| json!({}))
}

#[test]
fn standalone_health_models_and_mcp_tools_catalog() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, svc) = setup_isolated_service();

    let health_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/health" }),
        &svc,
    );
    assert_eq!(health_resp["status"], 200);
    let health_body = parse_rpc_body(&health_resp);
    assert_eq!(health_body["module_id"], "muse-ai");
    assert_eq!(health_body["sqlite_table"], "mod_muse_ai__account");

    let models_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/v1/models" }),
        &svc,
    );
    assert_eq!(models_resp["status"], 200);
    let models_body = parse_rpc_body(&models_resp);
    assert_eq!(models_body["data"].as_array().unwrap().len(), 4);

    let tools_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/tools" }),
        &svc,
    );
    assert_eq!(tools_resp["status"], 200);
    let tools_body = parse_rpc_body(&tools_resp);
    assert_eq!(tools_body["tools"].as_array().unwrap().len(), 10);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn standalone_har_import_sqlite_persistence_and_masked_ws_url_protection() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, svc) = setup_isolated_service();

    let inner_session = json!({
        "vm_id": "vm-77",
        "endpoint_url": "wss://vm-77.metaaivm.com/v1/noise?auth_token=secret_tok_77"
    })
    .to_string();

    let sample_har = json!({
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://muse.ai/api/session",
                        "headers": [
                            { "name": "Cookie", "value": "hatch_sess=standalone_secret_cookie_1" }
                        ],
                        "cookies": []
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "text": inner_session
                        }
                    }
                }
            ]
        }
    });

    let har_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/har/import?account_id=acc-har-1&label=Primary",
            "body": sample_har.to_string()
        }),
        &svc,
    );
    assert_eq!(har_resp["status"], 200);
    let har_body = parse_rpc_body(&har_resp);
    assert_eq!(har_body["account_id"], "acc-har-1");
    assert_eq!(har_body["has_cookie"], true);

    // Edit label while sending masked ws_url placeholder — secret ws_url must be preserved!
    let edit_resp = handle_request(
        &json!({
            "method": "PUT",
            "path": "/custom/muse-ai/accounts/acc-har-1",
            "body": json!({
                "label": "Renamed Primary",
                "ws_url": "wss://vm-77.metaaivm.com/v1/noise?[credentials masked]"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(edit_resp["status"], 200);

    // Re-open service from same SQLite DB to verify persistence across restarts
    let svc_reloaded = MuseStandaloneService::new(dir.clone()).unwrap();
    let stored = svc_reloaded
        .pool()
        .accounts()
        .into_iter()
        .find(|a| a.id == "acc-har-1")
        .expect("persisted account in SQLite");
    assert_eq!(stored.label, "Renamed Primary");
    assert_eq!(stored.cookie, "hatch_sess=standalone_secret_cookie_1");
    assert!(
        stored.ws_url.contains("auth_token=secret_tok_77"),
        "Secret ws_url must survive masked UI edit & SQLite reload: {}",
        stored.ws_url
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn standalone_security_guards_and_binary_media_rewriting() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, svc) = setup_isolated_service();

    // 1. Multipart local file read blocked
    let boundary = "----StandaloneBoundary99";
    let multipart_body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"prompt\"\r\n\r\n\
         test\r\n\
         --{boundary}\r\n\
         Content-Disposition: form-data; name=\"image\"\r\n\r\n\
         /etc/passwd\r\n\
         --{boundary}--\r\n"
    );
    let mp_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/v1/create-video",
            "headers": [["Content-Type", format!("multipart/form-data; boundary={boundary}")]],
            "body": multipart_body
        }),
        &svc,
    );
    assert_eq!(mp_resp["status"], 400);

    // 2. Path traversal on /v1/videos/{id}/content blocked
    let trav_resp = handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/videos/..%2Fescape/content"
        }),
        &svc,
    );
    assert_eq!(trav_resp["status"], 400);

    // 3. Binary media body_b64 + /custom/muse-ai URL rewriting
    let img_rec = muse_ai::museai::ImageJobRecord {
        job_id: "img-sa-1".into(),
        owner_id: "default-owner".into(),
        model: "nano-banana-pro".into(),
        requested_model: "nano-banana-pro".into(),
        prompt: "aurora".into(),
        aspect_ratio: "1:1".into(),
        thread_id: None,
        requested_thread_id: None,
        created_at: 100,
        last_activity_at: 100,
        status: "completed".into(),
        media_validated: true,
        output_verified: true,
        image_url: "/muse-ai/v1/images/img-sa-1/content".into(),
        submission_key: None,
        error: None,
    };
    muse_ai::museai::save_image_job(&img_rec).unwrap();
    let png_bytes = b"\x89PNG\r\n\x1a\nstandalone_png";
    muse_ai::museai::save_image_media("img-sa-1", png_bytes, "png").unwrap();

    let meta_resp = handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/images/img-sa-1",
            "headers": [["Host", "gw.example.com"], ["X-Forwarded-Proto", "https"]]
        }),
        &svc,
    );
    assert_eq!(meta_resp["status"], 200);
    let meta_json = parse_rpc_body(&meta_resp);
    assert_eq!(
        meta_json["image_url"],
        "/custom/muse-ai/v1/images/img-sa-1/content"
    );
    assert_eq!(
        meta_json["full_image_url"],
        "https://gw.example.com/custom/muse-ai/v1/images/img-sa-1/content"
    );

    let bin_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/v1/images/img-sa-1/content" }),
        &svc,
    );
    assert_eq!(bin_resp["status"], 200);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(bin_resp["body_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, png_bytes);

    // 4. Pool fail-fast wait check & MCP cleanup_threads purges expired image job + media
    let t0 = Instant::now();
    let _ = svc
        .pool()
        .acquire_with_wait(&[], Some("nonexistent"), Duration::from_secs(5));
    assert!(t0.elapsed() < Duration::from_millis(200));

    let mcp_cleanup = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/tools/call",
            "headers": [["x-mcp-tool", "cleanup_threads"]],
            "body": json!({ "older_than_secs": 10 }).to_string()
        }),
        &svc,
    );
    assert_eq!(mcp_cleanup["status"], 200);
    let cleanup_json = parse_rpc_body(&mcp_cleanup);
    assert_eq!(cleanup_json["isError"], false);
    assert_eq!(cleanup_json["result"]["jobs_purged"], 1);
    assert!(!muse_ai::museai::has_image_media("img-sa-1"));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn standalone_tgbot_thumbnail_webp_to_jpeg_metadata_and_redaction() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, svc) = setup_isolated_service();

    // 1. Telegram attachment URL accepted & bot token redacted
    let tg_url = "https://api.telegram.org/file/bot123456:ABC-SecretToken99/photos/file_7";
    let parsed = muse_ai::providers::museai::video::parse_and_validate_video_request(
        serde_json::to_vec(&json!({
            "prompt": "Animate photo",
            "image_url": tg_url
        }))
        .unwrap()
        .as_slice(),
    )
    .unwrap();
    assert!(parsed
        .attachment_url
        .as_deref()
        .unwrap()
        .contains("bot[REDACTED]"));
    assert!(!parsed
        .attachment_url
        .as_deref()
        .unwrap()
        .contains("SecretToken99"));

    // 2. Generate tiny WebP via ffmpeg, save as img-webp-sa, test metadata + ?format=jpg
    let tmp_webp = dir.join("sample.webp");
    let st = std::process::Command::new("ffmpeg")
        .args([
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=teal:s=96x64:d=0.1",
            "-frames:v",
            "1",
        ])
        .arg(&tmp_webp)
        .status()
        .unwrap();
    assert!(st.success());
    let webp_bytes = std::fs::read(&tmp_webp).unwrap();
    muse_ai::museai::save_image_media("img-webp-sa", &webp_bytes, "webp").unwrap();
    muse_ai::museai::save_image_job(&muse_ai::museai::ImageJobRecord {
        job_id: "img-webp-sa".into(),
        owner_id: "default-owner".into(),
        model: "nano-banana-pro".into(),
        requested_model: "nano-banana-pro".into(),
        prompt: "teal box".into(),
        aspect_ratio: "16:9".into(),
        thread_id: None,
        requested_thread_id: None,
        created_at: 200,
        last_activity_at: 200,
        status: "completed".into(),
        media_validated: true,
        output_verified: true,
        image_url: "/muse-ai/v1/images/img-webp-sa/content".into(),
        submission_key: None,
        error: None,
    })
    .unwrap();

    let img_meta = parse_rpc_body(&handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/images/img-webp-sa",
            "headers": [["Host", "gw.example.com"], ["X-Forwarded-Proto", "https"]]
        }),
        &svc,
    ));
    assert_eq!(img_meta["mime_type"], "image/webp");
    assert_eq!(img_meta["width"], 96);
    assert_eq!(img_meta["height"], 64);
    assert_eq!(
        img_meta["jpeg_url"],
        "/custom/muse-ai/v1/images/img-webp-sa/content?format=jpg"
    );

    let jpg_resp = handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/images/img-webp-sa/content?format=jpg"
        }),
        &svc,
    );
    assert_eq!(jpg_resp["status"], 200);
    let jpg_bytes = base64::engine::general_purpose::STANDARD
        .decode(jpg_resp["body_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(&jpg_bytes[..3], &[0xFF, 0xD8, 0xFF]);

    // 3. Generate tiny MP4, save as vid-sa-1, test metadata + /v1/videos/{id}/thumbnail
    let mp4_path = muse_ai::providers::museai::video::video_media_path("vid-sa-1");
    std::fs::create_dir_all(mp4_path.parent().unwrap()).unwrap();
    let st_vid = std::process::Command::new("ffmpeg")
        .args([
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=navy:s=360x640:r=24:d=1.0",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ])
        .arg(&mp4_path)
        .status()
        .unwrap();
    assert!(st_vid.success());
    muse_ai::museai::save_video_job(&muse_ai::museai::VideoJobRecord {
        job_id: "vid-sa-1".into(),
        owner_id: "default-owner".into(),
        model: "muse-video".into(),
        requested_model: "muse-video".into(),
        prompt: "navy vertical".into(),
        aspect_ratio: "9:16".into(),
        duration: 10,
        thread_id: None,
        created_at: 300,
        last_activity_at: 300,
        pinned: false,
        status: "completed".into(),
        media_validated: true,
        output_verified: true,
        video_url: "/muse-ai/v1/videos/vid-sa-1/content".into(),
        revisions: Vec::new(),
        approval_status: None,
        approval_id: None,
        submission_key: None,
        last_checked_at: Some(300),
        attachment_url: None,
        attachment_urls: Vec::new(),
        error: None,
    })
    .unwrap();

    let vid_meta = parse_rpc_body(&handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/videos/vid-sa-1",
            "headers": [["Host", "gw.example.com"], ["X-Forwarded-Proto", "https"]]
        }),
        &svc,
    ));
    assert_eq!(vid_meta["width"], 360);
    assert_eq!(vid_meta["height"], 640);
    assert_eq!(vid_meta["supports_streaming"], true);
    assert_eq!(
        vid_meta["thumbnail_url"],
        "/custom/muse-ai/v1/videos/vid-sa-1/thumbnail"
    );

    let thumb_resp = handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/videos/vid-sa-1/thumbnail"
        }),
        &svc,
    );
    assert_eq!(thumb_resp["status"], 200);
    let thumb_bytes = base64::engine::general_purpose::STANDARD
        .decode(thumb_resp["body_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(&thumb_bytes[..3], &[0xFF, 0xD8, 0xFF]);
    assert!(thumb_bytes.len() < 200 * 1024);

    let _ = std::fs::remove_dir_all(dir);
}
