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
#[test]
fn standalone_mt1_mt2_mt3_mt4_multithread_stress_and_wal_concurrency() {
    use std::collections::HashSet;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, svc) = setup_isolated_service();
    let svc = Arc::new(svc);

    // 1. MT-1: 12 concurrent threads generating DataUri + Telegram file_0.jpg attachment items
    let tiny_png_b64 =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    let b1 = Arc::new(Barrier::new(12));
    let paths_out = Arc::new(Mutex::new(Vec::new()));
    let mut t1 = Vec::new();
    for tid in 0..12usize {
        let b = Arc::clone(&b1);
        let out = Arc::clone(&paths_out);
        t1.push(thread::spawn(move || {
            b.wait();
            let raw = serde_json::to_vec(&json!({
                "prompt": format!("Standalone MT1 {tid}"),
                "images": [
                    format!("data:image/png;base64,{tiny_png_b64}"),
                    format!("https://api.telegram.org/file/bot9988:Tok{tid}/photos/file_0.jpg")
                ]
            }))
            .unwrap();
            let parsed =
                muse_ai::providers::museai::video::parse_and_validate_video_request(&raw).unwrap();
            let val: Value = serde_json::from_slice(&parsed.request_json).unwrap();
            let arr = val["attachment_items"].as_array().unwrap();
            let p0 = arr[0]["path"].as_str().unwrap().to_string();
            let p1 = arr[1]["path"].as_str().unwrap().to_string();
            let scoped = muse_ai::providers::museai::video::resolve_scoped_vm_workspace_path(
                Some(&p0),
                "img.png",
                Some(&format!("{}-{tid:02x}", parsed.allocated_job_id)),
            );
            out.lock().unwrap().push((p0, p1, scoped));
        }));
    }
    for h in t1 {
        h.join().unwrap();
    }
    let collected = paths_out.lock().unwrap();
    let mut seen = HashSet::new();
    for (p0, p1, sc) in collected.iter() {
        assert!(seen.insert(p0.clone()));
        assert!(seen.insert(p1.clone()));
        assert!(seen.insert(sc.clone()));
    }

    // 2. MT-2 + WAL SQLite: 8 concurrent threads upserting accounts + polling stale-boundary video job
    let now = muse_ai::providers::museai::lifecycle::now_secs();
    let stale_ts = now.saturating_sub(muse_ai::museai::STALE_SUBMITTING_SECS + 10);
    muse_ai::providers::museai::video::save_video_media(
        "vid-sa-race",
        b"\x00\x00\x00\x18ftypmp42standalone",
    )
    .unwrap();
    muse_ai::museai::save_video_job(&muse_ai::museai::VideoJobRecord {
        job_id: "vid-sa-race".into(),
        owner_id: "tg-42".into(),
        model: "seedance-2.0".into(),
        requested_model: "muse-video".into(),
        prompt: "aurora".into(),
        aspect_ratio: "16:9".into(),
        duration: 10,
        thread_id: None,
        created_at: stale_ts,
        last_activity_at: stale_ts,
        pinned: true,
        status: "submitting".into(),
        media_validated: false,
        output_verified: false,
        video_url: String::new(),
        revisions: Vec::new(),
        approval_status: None,
        approval_id: None,
        submission_key: None,
        last_checked_at: Some(stale_ts),
        attachment_url: None,
        attachment_urls: Vec::new(),
        error: None,
    })
    .unwrap();

    let b2 = Arc::new(Barrier::new(9));
    let done = Arc::new(AtomicBool::new(false));
    let mut t2 = Vec::new();
    {
        let b = Arc::clone(&b2);
        let d = Arc::clone(&done);
        t2.push(thread::spawn(move || {
            b.wait();
            let res = muse_ai::providers::museai::video::build_video_result_with_job_id(
                "vid-sa-race".into(),
                "seedance-2.0",
                "muse-video",
                "aurora",
                "16:9",
                10,
                "https://57004190-bb16-4e36-8c1f-695a4de1d5e1.metaaivm.com/fs/raw/workspace/your_files/a.mp4",
                "tg-42",
                None,
                None,
            )
            .unwrap();
            assert_eq!(res["status"], "completed");
            d.store(true, Ordering::Release);
        }));
    }
    for idx in 0..8usize {
        let b = Arc::clone(&b2);
        let s = Arc::clone(&svc);
        let d = Arc::clone(&done);
        t2.push(thread::spawn(move || {
            b.wait();
            let acc_resp = handle_request(
                &json!({
                    "method": "POST",
                    "path": "/custom/muse-ai/accounts",
                    "body": json!({
                        "accounts": [{
                            "id": format!("wal-acc-{idx}"),
                            "label": format!("WAL {idx}"),
                            "cookie": format!("hatch_sess=wal_cookie_{idx}")
                        }]
                    }).to_string()
                }),
                &s,
            );
            assert_eq!(acc_resp["status"], 200);
            let _ = handle_request(
                &json!({ "method": "GET", "path": "/custom/muse-ai/v1/videos/vid-sa-race" }),
                &s,
            );
            if d.load(Ordering::Acquire) {
                let rec = muse_ai::museai::load_video_job("vid-sa-race").unwrap();
                assert_eq!(rec.status, "completed");
            }
        }));
    }
    for h in t2 {
        h.join().unwrap();
    }
    let final_job = muse_ai::museai::load_video_job("vid-sa-race").unwrap();
    assert_eq!(final_job.status, "completed");
    assert!(final_job.pinned);

    // Verify all 8 concurrent WAL account writes actually persisted to SQLite (not just in memory)
    let reloaded_svc = muse_ai::standalone::service::MuseStandaloneService::new(dir.clone())
        .expect("reload service from WAL SQLite");
    let persisted_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/accounts" }),
        &reloaded_svc,
    );
    assert_eq!(persisted_resp["status"], 200);
    let persisted_body = parse_rpc_body(&persisted_resp);
    let persisted_ids: HashSet<String> = persisted_body["accounts"]
        .as_array()
        .expect("accounts array")
        .iter()
        .filter_map(|a| a["id"].as_str().map(str::to_string))
        .collect();
    for idx in 0..8usize {
        let expected_id = format!("wal-acc-{idx}");
        assert!(
            persisted_ids.contains(&expected_id),
            "SQLite WAL must persist {expected_id}, got: {persisted_ids:?}"
        );
    }

    // 3. MT-3 + MT-4: Singleflight bootstrap + bounded webhook delivery
    let hook_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hook_addr = hook_listener.local_addr().unwrap();
    let hook_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hook_stop = Arc::new(AtomicBool::new(false));
    let hi = Arc::clone(&hook_ids);
    let hs = Arc::clone(&hook_stop);
    let hook_srv = thread::spawn(move || {
        while !hs.load(Ordering::Acquire) {
            let Ok((mut st, _)) = hook_listener.accept() else {
                break;
            };
            if let Ok(req) = muse_ai::http::read_request(&mut st) {
                if let Ok(body_json) = serde_json::from_slice::<Value>(&req.body) {
                    if let Some(jid) = body_json["id"]
                        .as_str()
                        .or_else(|| body_json["job_id"].as_str())
                    {
                        hi.lock().unwrap().push(jid.to_string());
                    }
                }
                let _ = st.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        }
    });

    let hook_cfg = muse_ai::providers::museai::webhook::WebhookConfig {
        callback_url: format!("http://{hook_addr}/tg-hook"),
        callback_secret: Some("sa-secret".into()),
        callback_metadata: None,
    };
    for i in 0..16usize {
        muse_ai::providers::museai::webhook::dispatch_webhook_async(
            Some(&hook_cfg),
            "image.completed",
            &format!("img-wh-{i}"),
            json!({ "id": format!("img-wh-{i}"), "status": "completed" }),
        );
    }
    assert!(muse_ai::providers::museai::webhook::wait_for_webhooks_idle(
        Duration::from_secs(10)
    ));
    hook_stop.store(true, Ordering::Release);
    let _ = std::net::TcpStream::connect(hook_addr);
    let _ = hook_srv.join();
    let mut received_ids = hook_ids.lock().unwrap().clone();
    received_ids.sort();
    let mut expected_ids: Vec<String> = (0..16usize).map(|i| format!("img-wh-{i}")).collect();
    expected_ids.sort();
    assert_eq!(received_ids, expected_ids);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn standalone_mt5_multiprocess_stdio_stream_shares_singleton_daemon() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("muse_daemon_mp_{}", uuid::Uuid::new_v4()));
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::env::set_var("GW_STATE_DIR", &state_dir);

    let bin = env!("CARGO_BIN_EXE_muse-ai");
    let mut workers = Vec::new();
    for _ in 0..4 {
        let mut child = Command::new(bin)
            .env("MUSE_AI_BASE_DIR", &dir)
            .env("GW_STATE_DIR", &state_dir)
            .env("GW_MODULE_DB_PATH", dir.join("gateway.db"))
            .env("GW_MODULE_DB_PREFIX", "mod_muse_ai__")
            .env("MUSE_AI_DISABLE_BG_CLEANUP", "1")
            .env("MUSE_AI_QUIET_LOGS", "1")
            .env("MUSE_AI_DAEMON_IDLE_SECS", "30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn muse-ai stdio-stream relay worker");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        workers.push((child, stdin, stdout));
    }

    let send_rpc = |stdin: &mut std::process::ChildStdin,
                    stdout: &mut BufReader<std::process::ChildStdout>,
                    req: &Value|
     -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).expect("valid JSON-RPC line from relay worker")
    };

    // Worker 0 adds an account into the shared pool
    let (_, ref mut w0_in, ref mut w0_out) = workers[0];
    let add_resp = send_rpc(
        w0_in,
        w0_out,
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/accounts",
            "body": json!({
                "accounts": [{
                    "id": "shared-daemon-acc",
                    "label": "Shared Singleton Account",
                    "cookie": "hatch_sess=shared_daemon_cookie_1"
                }]
            }).to_string()
        }),
    );
    assert_eq!(add_resp["status"], 200);

    // All 4 separate OS stdio-stream worker processes MUST hit the exact same daemon PID
    // and immediately see `shared-daemon-acc` in memory!
    let mut daemon_pids = Vec::new();
    for (_, ref mut stdin, ref mut stdout) in workers.iter_mut() {
        let health = send_rpc(
            stdin,
            stdout,
            &json!({ "method": "GET", "path": "/custom/muse-ai/health" }),
        );
        assert_eq!(health["status"], 200);
        let body = parse_rpc_body(&health);
        let pid = body["pid"].as_u64().expect("daemon pid in /health");
        assert_eq!(body["accounts"]["total"], 1);
        daemon_pids.push(pid);

        let accounts_resp = send_rpc(
            stdin,
            stdout,
            &json!({ "method": "GET", "path": "/custom/muse-ai/accounts" }),
        );
        assert_eq!(accounts_resp["status"], 200);
        let accounts_body = parse_rpc_body(&accounts_resp);
        let has_shared = accounts_body["accounts"]
            .as_array()
            .expect("accounts array")
            .iter()
            .any(|a| a["id"].as_str() == Some("shared-daemon-acc"));
        assert!(
            has_shared,
            "every relay worker must see worker 0's shared-daemon-acc"
        );
    }
    assert_eq!(daemon_pids.len(), 4);
    for pid in &daemon_pids[1..] {
        assert_eq!(
            *pid, daemon_pids[0],
            "all stdio-stream workers must share the same singleton daemon PID"
        );
    }

    for (mut child, stdin, _) in workers {
        drop(stdin);
        let _ = child.wait();
    }

    assert!(
        muse_ai::standalone::daemon::shutdown_daemon_if_running(&dir),
        "singleton daemon should acknowledge graceful shutdown"
    );
    let _ = std::fs::remove_dir_all(dir);
}
