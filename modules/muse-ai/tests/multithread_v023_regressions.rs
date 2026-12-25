//! Multi-threaded `tg-bot` concurrency & streaming regressions for `muse-ai v0.2.3` (`BUG-M1`..`BUG-M5`).

use base64::Engine as _;
use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::media_routes::parse_single_byte_range;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::json;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

static V023_LOCK: Mutex<()> = Mutex::new(());

fn setup_service() -> (std::path::PathBuf, Arc<MuseStandaloneService>) {
    let dir = std::env::temp_dir().join(format!("muse_v023_test_{}", uuid::Uuid::new_v4()));
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::env::set_var("MUSE_AI_DISABLE_BG_CLEANUP", "1");
    std::env::set_var("MUSE_AI_QUIET_LOGS", "1");
    std::env::set_var("GW_STATE_DIR", &state_dir);
    std::env::set_var("GW_MODULE_DB_PATH", dir.join("gateway.db"));
    std::env::set_var("GW_MODULE_DB_PREFIX", "mod_muse_ai__");
    let svc = Arc::new(MuseStandaloneService::new(dir.clone()).unwrap());
    (dir, svc)
}

#[test]
fn bug_m1_rotating_proxy_guard_url_expands_retries_without_local_cooldown() {
    let rr_url = "http://static_ip~~unmetered~rr:guard@127.0.0.1:3128";
    assert!(muse_ai::providers::museai::chat::proxy_routing::is_rotating_proxy_guard_url(rr_url));
    let attempts = muse_ai::providers::museai::chat::proxy_routing::expand_failover_attempts(vec![
        rr_url.to_string(),
    ]);
    assert_eq!(attempts.len(), 3);
    let picked = muse_ai::providers::museai::chat::proxy_routing::select_single_proxy(
        "http://127.0.0.1:3128, http://127.0.0.1:3129",
    );
    assert!(picked.is_some());
}

#[test]
fn bug_m2_http_range_partial_streaming_and_head_content_length() {
    let _g = V023_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, svc) = setup_service();

    assert_eq!(parse_single_byte_range("bytes=0-99", 500), Some((0, 99)));
    assert_eq!(parse_single_byte_range("bytes=400-", 500), Some((400, 499)));
    assert_eq!(parse_single_byte_range("bytes=-50", 500), Some((450, 499)));
    assert!(parse_single_byte_range("bytes=600-700", 500).is_none());

    let payload: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
    muse_ai::providers::museai::video::save_video_media("vid-range-1", &payload).unwrap();

    // 1. HEAD must return Content-Length = 1024 without reading body
    let head_resp = handle_request(
        &json!({
            "method": "HEAD",
            "path": "/custom/muse-ai/v1/videos/vid-range-1/content"
        }),
        &svc,
    );
    assert_eq!(head_resp["status"], 200);
    assert_eq!(head_resp["headers"]["content-length"], "1024");
    assert_eq!(head_resp["body_b64"], "");

    // 2. GET with Range: bytes=100-199 -> 206 Partial Content with exact 100 bytes
    let range_resp = handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/videos/vid-range-1/content",
            "headers": [["Range", "bytes=100-199"]]
        }),
        &svc,
    );
    assert_eq!(range_resp["status"], 206);
    assert_eq!(range_resp["headers"]["content-range"], "bytes 100-199/1024");
    let slice = base64::engine::general_purpose::STANDARD
        .decode(range_resp["body_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(slice, &payload[100..=199]);

    // 3. Out-of-bounds Range -> 416 Range Not Satisfiable
    let oob_resp = handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/videos/vid-range-1/content",
            "headers": [["Range", "bytes=2048-4096"]]
        }),
        &svc,
    );
    assert_eq!(oob_resp["status"], 416);
    assert_eq!(oob_resp["headers"]["content-range"], "bytes */1024");

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bug_m3_m5_concurrent_ffmpeg_singleflight_and_atomic_account_patches() {
    let _g = V023_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, svc) = setup_service();

    // Seed 1 account, then have 2 threads concurrently patch different fields (`label` vs `vm_id`)
    // plus 6 threads concurrently requesting `?format=jpg` on an uncached WebP image!
    let seed = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/accounts",
            "body": json!({
                "accounts": [{
                    "id": "acc-atomic-1",
                    "label": "Initial Label",
                    "vm_id": "vm-initial",
                    "cookie": "hatch_sess=atomic_cookie_1"
                }]
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(seed["status"], 200);

    let tmp_webp = dir.join("concurrent.webp");
    let st = std::process::Command::new("ffmpeg")
        .args([
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=coral:s=64x64:d=0.1",
            "-frames:v",
            "1",
        ])
        .arg(&tmp_webp)
        .status()
        .unwrap();
    assert!(st.success());
    let webp_bytes = std::fs::read(&tmp_webp).unwrap();
    muse_ai::museai::save_image_media("img-sf-webp", &webp_bytes, "webp").unwrap();

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    {
        let b = Arc::clone(&barrier);
        let s = Arc::clone(&svc);
        handles.push(thread::spawn(move || {
            b.wait();
            let r = handle_request(
                &json!({
                    "method": "PUT",
                    "path": "/custom/muse-ai/accounts/acc-atomic-1",
                    "body": json!({ "label": "Updated Label" }).to_string()
                }),
                &s,
            );
            assert_eq!(r["status"], 200);
        }));
    }
    {
        let b = Arc::clone(&barrier);
        let s = Arc::clone(&svc);
        handles.push(thread::spawn(move || {
            b.wait();
            let r = handle_request(
                &json!({
                    "method": "PUT",
                    "path": "/custom/muse-ai/accounts/acc-atomic-1",
                    "body": json!({ "vm_id": "vm-updated-99" }).to_string()
                }),
                &s,
            );
            assert_eq!(r["status"], 200);
        }));
    }

    for _ in 0..6 {
        let b = Arc::clone(&barrier);
        let s = Arc::clone(&svc);
        handles.push(thread::spawn(move || {
            b.wait();
            let r = handle_request(
                &json!({
                    "method": "GET",
                    "path": "/custom/muse-ai/v1/images/img-sf-webp/content?format=jpg"
                }),
                &s,
            );
            assert_eq!(r["status"], 200);
            let jpg = base64::engine::general_purpose::STANDARD
                .decode(r["body_b64"].as_str().unwrap())
                .unwrap();
            assert_eq!(&jpg[..3], &[0xFF, 0xD8, 0xFF]);
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // Both concurrent field patches must survive in memory AND on SQLite reload!
    let reloaded = MuseStandaloneService::new(dir.clone()).unwrap();
    let acc = reloaded
        .pool()
        .accounts()
        .into_iter()
        .find(|a| a.id == "acc-atomic-1")
        .unwrap();
    assert_eq!(acc.label, "Updated Label");
    assert_eq!(acc.vm_id, "vm-updated-99");
    assert_eq!(acc.cookie, "hatch_sess=atomic_cookie_1");

    // Hot-reload queue limits check (scale-up 8 -> 10 synchronous, then scale-down 10 -> 6)
    let cfg_up = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/config",
            "body": json!({ "queue_workers": 10, "max_queue_depth": 120 }).to_string()
        }),
        &svc,
    );
    assert_eq!(cfg_up["status"], 200);
    assert_eq!(svc.queue().worker_count(), 10);
    assert_eq!(svc.queue().max_depth(), 120);

    let cfg_down = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/config",
            "body": json!({ "queue_workers": 6, "max_queue_depth": 96 }).to_string()
        }),
        &svc,
    );
    assert_eq!(cfg_down["status"], 200);
    for _ in 0..40 {
        if svc.queue().worker_count() == 6 {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(svc.queue().worker_count(), 6);
    assert_eq!(svc.queue().max_depth(), 96);

    let _ = std::fs::remove_dir_all(dir);
}
