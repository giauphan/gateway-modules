//! E2E regression suite for `muse-ai v0.4.0`:
//! 1. Capability-scoped cooldowns (`Video` 7-day cap & region block vs. `Chat` / `Image`).
//! 2. Durable SQLite rolling 168h video clip ledger & smart `oldest_clip_at + 7d` unlock.
//! 3. HTTP `412` token quota failover & 30-account (>16) lowest-`clips_7d` selection.
//! 4. Muse Video 2 single-clip `15s`–`30s` planning & duration prompt injection.
//! 5. Post-probe automatic I2V continuation fallback when an account returns a short clip for 20s/30s.
//! 6. Standalone `/v1/accounts`, `/v1/accounts/cooldown/reset` (`scope`), and MCP `list_accounts` telemetry.
//! 7. Oversized `> 45 MiB` MP4 automatic `4.5 Mbps` H.264 `+faststart` Telegram-safe normalization.
//! 8. CVM `ServiceFrameKind::Reset { code: 5 }` (`Muse chat reset code=5`) pooled failover & cooldown E2E.

use muse_ai::config::Config;
use muse_ai::museai::accounts::{
    CooldownResetScope, MuseAccount, MuseAccountPool, MuseVideoLedger, PoolCapability,
    DEFAULT_7D_FALLBACK_COOLDOWN_SECS, MIN_7D_ROLLING_COOLDOWN_SECS, ROLLING_VIDEO_WINDOW_SECS,
};
use muse_ai::museai::chat::{
    classify_chat_stream_reset, classify_muse_limit_text, dispatch_across_pool_with_runner,
    is_muse_video_region_unsupported_text, is_retryable_account_error,
    should_mark_account_cooldown, ArtifactWait, MuseLimitKind,
};
use muse_ai::museai::protocol::{
    decode_service_frame, encode_service_frame_reset, ServiceFrameKind,
};
use muse_ai::museai::video::{
    build_video_prompt, create_video_with_completion, ensure_video_aspect_ratio,
    parse_multi_scene_plan, probe_video_duration_secs, video_media_path,
    TELEGRAM_SAFE_VIDEO_MAX_BYTES,
};
use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static GW_STATE_ENV_LOCK: Mutex<()> = Mutex::new(());

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sample_account(id: &str, idx: usize) -> MuseAccount {
    MuseAccount {
        id: id.to_string(),
        label: format!("Account {id}"),
        base_url: "https://muse.ai".to_string(),
        cookie: format!("datr=test_cookie_{id}_{idx};"),
        ws_url: "wss://hatch.metaaivm.com/v1/noise".to_string(),
        vm_id: format!("vm-test-{id}"),
        access_token: format!("tok_{id}_{idx}"),
        notary_token: format!("notary_{id}_{idx}"),
        proxy_url: None,
        enabled: true,
    }
}

fn write_synthetic_mp4(dest: &Path, color: &str, duration_secs: &str) {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    let v_src = format!("color=c={color}:s=720x1280:d={duration_secs}:r=24");
    let a_src = format!("sine=frequency=440:duration={duration_secs}");
    let status = Command::new("ffmpeg")
        .args([
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            &v_src,
            "-f",
            "lavfi",
            "-i",
            &a_src,
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-shortest",
        ])
        .arg(dest)
        .status()
        .expect("spawn ffmpeg");
    assert!(
        status.success(),
        "ffmpeg synthetic mp4 creation must succeed"
    );
}

fn append_iso_bmff_free_box(mp4_path: &Path, box_size_bytes: u32) {
    assert!(
        box_size_bytes >= 8,
        "ISO-BMFF box requires >= 8-byte header"
    );
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mp4_path)
        .expect("open mp4 for free box padding");
    let orig_len = file.seek(SeekFrom::End(0)).expect("seek end");
    file.write_all(&box_size_bytes.to_be_bytes())
        .expect("write box size");
    file.write_all(b"free").expect("write free fourcc");
    file.set_len(orig_len + u64::from(box_size_bytes))
        .expect("extend sparse free box");
    file.flush().expect("flush padded mp4");
}

fn top_level_mp4_atoms(mp4_path: &Path) -> Vec<String> {
    let mut file = std::fs::File::open(mp4_path).expect("open mp4 atoms");
    let total_len = file.metadata().expect("mp4 metadata").len();
    let mut pos = 0_u64;
    let mut atoms = Vec::new();
    while pos + 8 <= total_len {
        file.seek(SeekFrom::Start(pos)).expect("seek atom");
        let mut hdr = [0_u8; 8];
        file.read_exact(&mut hdr).expect("read atom header");
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let fourcc = String::from_utf8_lossy(&hdr[4..8]).to_string();
        let box_len = if size32 == 1 {
            let mut ext = [0_u8; 8];
            file.read_exact(&mut ext).expect("read 64-bit atom size");
            u64::from_be_bytes(ext)
        } else if size32 == 0 {
            total_len - pos
        } else {
            u64::from(size32)
        };
        atoms.push(fourcc);
        if box_len < 8 {
            break;
        }
        pos = pos.saturating_add(box_len);
    }
    atoms
}

#[test]
fn verbatim_7d_video_caps_and_region_blocks_preserve_chat_and_image_eligibility() {
    let msg_weekly =
        "You’ve reached your weekly video generation limit. Upgrade now to create more videos.";
    let msg_last_7d =
        "Your video limit for the last 7 days has been reached. Please try again later.";
    let msg_region_en =
        "Sorry, video generation is not available for the country/region this account is in.";
    let msg_region_zh = "当前帐号所在地区不支持视频生成";

    assert_eq!(
        classify_muse_limit_text(msg_weekly, ArtifactWait::Video),
        Some(MuseLimitKind::VideoRolling7DayCap)
    );
    assert_eq!(
        classify_muse_limit_text(msg_last_7d, ArtifactWait::Video),
        Some(MuseLimitKind::VideoRolling7DayCap)
    );
    assert_eq!(
        classify_muse_limit_text(msg_region_en, ArtifactWait::Video),
        Some(MuseLimitKind::VideoRegionUnsupported)
    );
    assert_eq!(
        classify_muse_limit_text(msg_region_zh, ArtifactWait::Video),
        Some(MuseLimitKind::VideoRegionUnsupported)
    );
    assert!(is_muse_video_region_unsupported_text(msg_region_en));
    assert!(is_muse_video_region_unsupported_text(msg_region_zh));

    let pool = MuseAccountPool::new(
        vec![sample_account("acc-a", 1), sample_account("acc-b", 2)],
        2,
        120,
        300,
    );
    assert_eq!(pool.healthy_account_count(), 2);
    assert_eq!(pool.video_eligible_account_count(), 2);

    let cd_secs = pool.mark_video_7d_limit_reached("acc-a", msg_weekly);
    assert!(cd_secs >= MIN_7D_ROLLING_COOLDOWN_SECS);
    assert_eq!(pool.healthy_account_count(), 2);
    assert_eq!(pool.video_eligible_account_count(), 1);
    assert_eq!(pool.video_cooldown_count(), 1);
    assert_eq!(pool.cooldown_count(), 0);

    let video_lease = pool
        .acquire_with_wait_for_capability(&[], None, PoolCapability::Video, Duration::from_secs(1))
        .expect("video lease should pick acc-b");
    assert_eq!(video_lease.account_id(), "acc-b");

    let image_lease = pool
        .acquire_with_wait_for_capability(
            &["acc-b"],
            None,
            PoolCapability::Image,
            Duration::from_secs(1),
        )
        .expect("acc-a must remain eligible for Image generation");
    assert_eq!(image_lease.account_id(), "acc-a");
    drop(image_lease);

    let chat_lease = pool
        .acquire_with_wait_for_capability(
            &["acc-b"],
            None,
            PoolCapability::Chat,
            Duration::from_secs(1),
        )
        .expect("acc-a must remain eligible for Chat completions");
    assert_eq!(chat_lease.account_id(), "acc-a");
}

#[test]
fn sqlite_rolling_7d_ledger_persists_clip_counts_and_cooldowns_across_pool_restart() {
    let dir = std::env::temp_dir().join(format!("muse_v040_ledger_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("muse_test.db");

    let ledger = Arc::new(MuseVideoLedger::open(db_path.clone(), "mod_muse_ai__").unwrap());
    let now = now_epoch();
    let four_days_ago = now - 4 * 86_400;
    let two_days_ago = now - 2 * 86_400;
    let expired_ten_days_ago = now - 10 * 86_400;

    ledger
        .record_clip("acc-1", "job-old", 1, 10, expired_ten_days_ago)
        .unwrap();
    ledger
        .record_clip("acc-1", "job-a", 1, 15, four_days_ago)
        .unwrap();
    let stats = ledger
        .record_clip("acc-1", "job-b", 1, 30, two_days_ago)
        .unwrap();
    assert_eq!(stats.clips_7d, 2);
    assert_eq!(stats.seconds_7d, 45);
    assert_eq!(stats.oldest_clip_at, Some(four_days_ago));
    assert_eq!(
        stats.next_video_slot_at,
        Some(four_days_ago + ROLLING_VIDEO_WINDOW_SECS)
    );

    let pool1 = MuseAccountPool::new(
        vec![sample_account("acc-1", 1), sample_account("acc-2", 2)],
        2,
        120,
        300,
    );
    pool1.attach_ledger(Arc::clone(&ledger));

    let cd = pool1.mark_video_7d_limit_reached(
        "acc-1",
        "Your video limit for the last 7 days has been reached. Please try again later.",
    );
    let expected_rem = 3 * 86_400;
    assert!(
        cd.abs_diff(expected_rem) < 30,
        "expected ~3d cooldown from oldest clip, got {cd}s"
    );
    pool1.mark_video_region_blocked(
        "acc-2",
        "video generation is not available for the country/region this account is in",
    );

    let ledger_reopened = Arc::new(MuseVideoLedger::open(db_path, "mod_muse_ai__").unwrap());
    let pool2 = MuseAccountPool::new(
        vec![sample_account("acc-1", 1), sample_account("acc-2", 2)],
        2,
        120,
        300,
    );
    pool2.attach_ledger(ledger_reopened);

    assert_eq!(pool2.healthy_account_count(), 2);
    assert_eq!(pool2.video_eligible_account_count(), 0);
    assert_eq!(pool2.video_cooldown_count(), 1);
    assert_eq!(pool2.video_region_blocked_count(), 1);

    let summaries = pool2.summaries();
    let s1 = summaries.iter().find(|s| s.id == "acc-1").unwrap();
    assert!(s1.on_video_cooldown);
    assert!(!s1.on_cooldown);
    assert_eq!(s1.clips_7d, 2);
    assert_eq!(s1.seconds_7d, 45);
    assert!(s1.next_video_slot_at.is_some());

    let s2 = summaries.iter().find(|s| s.id == "acc-2").unwrap();
    assert!(s2.video_region_blocked);
    assert!(!s2.video_eligible);

    pool2.clear_cooldown_scoped(Some("acc-2"), CooldownResetScope::Video);
    assert_eq!(pool2.video_region_blocked_count(), 1);
    pool2.clear_cooldown_scoped(Some("acc-2"), CooldownResetScope::Region);
    assert_eq!(pool2.video_region_blocked_count(), 0);
    assert_eq!(pool2.video_eligible_account_count(), 1);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn thirty_account_pool_prioritizes_lowest_7d_clips_and_reaches_past_16_account_cap() {
    let accounts: Vec<MuseAccount> = (1..=30)
        .map(|i| sample_account(&format!("acc-{i:02}"), i))
        .collect();
    let pool = MuseAccountPool::new(accounts, 2, 120, 300);

    for i in 1..=20 {
        pool.mark_video_cooldown_for(&format!("acc-{i:02}"), 7200, "7-day video limit");
    }
    for i in 21..=29 {
        let id = format!("acc-{i:02}");
        for c in 1..=5 {
            pool.record_video_clip_generated(&id, &format!("j-{c}"), 1, 10);
        }
    }
    pool.record_video_clip_generated("acc-30", "j-single", 1, 15);

    assert_eq!(pool.healthy_account_count(), 30);
    assert_eq!(pool.video_eligible_account_count(), 10);

    let picked = pool
        .acquire_with_wait_for_capability(&[], None, PoolCapability::Video, Duration::from_secs(1))
        .expect("must reach acc-30 with lowest clips_7d");
    assert_eq!(picked.account_id(), "acc-30");
}

#[test]
fn muse_video_2_single_clip_30s_planning_and_post_probe_i2v_continuation_fallback() {
    let _env_guard = GW_STATE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let p10 = build_video_prompt("muse-video", "bamboo stream", "9:16", 10);
    assert!(p10.starts_with("Create a video with vertical portrait aspect ratio 9:16"));
    let p30 = build_video_prompt("muse-video", "bamboo stream", "9:16", 30);
    assert!(p30.starts_with("Create a 30-second video with vertical portrait aspect ratio 9:16"));

    for secs in [15_u64, 30_u64] {
        let body = json!({ "prompt": "Serene bamboo forest stream", "duration": secs });
        let plan = parse_multi_scene_plan(&body, "Serene bamboo forest stream", secs, &[]).unwrap();
        assert!(
            plan.is_none(),
            "plain {secs}s prompt must execute as 1 native Muse Video 2 clip"
        );
    }

    let state_dir =
        std::env::temp_dir().join(format!("muse_v040_fallback_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&state_dir).unwrap();
    std::env::set_var("GW_STATE_DIR", &state_dir);

    let job_id = format!("vid-v2fb-{}", uuid::Uuid::new_v4());
    let req_body = serde_json::to_vec(&json!({
        "id": job_id,
        "model": "muse-video",
        "aspect_ratio": "9:16",
        "duration": 20,
        "prompt": "Golden retriever running along a sunny beach"
    }))
    .unwrap();

    let turns = Arc::new(AtomicUsize::new(0));
    let turns_cl = Arc::clone(&turns);
    let result =
        create_video_with_completion(&req_body, &Config::default(), move |bytes, _cfg, _wait| {
            let turn = turns_cl.fetch_add(1, Ordering::SeqCst);
            let parsed: Value = serde_json::from_slice(bytes).unwrap();
            let target_job = parsed["job_id"].as_str().unwrap();
            let clip_dest = video_media_path(target_job);
            if turn == 0 {
                write_synthetic_mp4(&clip_dest, "navy", "2");
            } else {
                assert!(
                    parsed.get("attachment_items").is_some(),
                    "continuation turn must carry extracted last-frame I2V attachment"
                );
                write_synthetic_mp4(&clip_dest, "teal", "2");
            }
            Ok(json!({
                "choices": [{
                    "message": {
                        "content": format!("sandbox:///workspace/{target_job}.mp4")
                    }
                }]
            })
            .to_string())
        })
        .expect("20s single-clip with short initial output must auto-extend and stitch");

    assert_eq!(result["status"], "completed");
    assert_eq!(turns.load(Ordering::SeqCst), 3);
    let final_path = video_media_path(&job_id);
    let stitched_dur = probe_video_duration_secs(&final_path).expect("probe stitched fallback mp4");
    assert!(
        stitched_dur >= 5.5,
        "stitched output must combine all 3 parts (2s+2s+2s=6s), got {stitched_dur}"
    );

    let _ = std::fs::remove_dir_all(state_dir);
}

#[test]
fn standalone_accounts_and_mcp_expose_video_quota_telemetry_and_scoped_reset() {
    let _env_guard = GW_STATE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("muse_v040_standalone_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("MUSE_AI_DISABLE_BG_CLEANUP", "1");
    std::env::remove_var("GW_MODULE_DB_PATH");
    let svc = MuseStandaloneService::new(dir.clone()).expect("new service");
    svc.upsert_accounts_and_persist(vec![sample_account("sa-1", 1), sample_account("sa-2", 2)])
        .unwrap();

    svc.pool()
        .record_video_clip_generated("sa-1", "job-1", 1, 30);
    svc.pool()
        .mark_video_7d_limit_reached("sa-1", "weekly video generation limit");
    svc.pool()
        .mark_video_region_blocked("sa-2", "not available for the country/region");

    let list_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/v1/accounts" }),
        &svc,
    );
    assert_eq!(list_resp["status"], 200);
    let body: Value = serde_json::from_str(list_resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["healthy_count"], 2);
    assert_eq!(body["video_eligible_count"], 0);
    assert_eq!(body["video_cooldown_count"], 1);
    assert_eq!(body["video_region_blocked_count"], 1);

    let bad_scope = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/v1/accounts/cooldown/reset",
            "body": json!({ "scope": "invalid_scope" }).to_string()
        }),
        &svc,
    );
    assert_eq!(bad_scope["status"], 400);

    let reset_region = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/v1/accounts/cooldown/reset",
            "body": json!({ "id": "sa-2", "scope": "region" }).to_string()
        }),
        &svc,
    );
    assert_eq!(reset_region["status"], 200);

    let mcp_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/mcp",
            "headers": { "content-type": "application/json" },
            "body": json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "list_accounts", "arguments": {} }
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(mcp_resp["status"], 200);
    let mcp_body: Value = serde_json::from_str(mcp_resp["body"].as_str().unwrap()).unwrap();
    let mcp_text = mcp_body["result"]["content"][0]["text"].as_str().unwrap();
    let mcp_data: Value = serde_json::from_str(mcp_text).unwrap();
    assert_eq!(mcp_data["video_eligible_count"], 1);
    assert_eq!(mcp_data["video_region_blocked_count"], 0);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn oversized_45mib_mp4_auto_transcodes_to_telegram_safe_h264_faststart() {
    let dir = std::env::temp_dir().join(format!("muse_v040_tg45m_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    let small_mp4 = dir.join("small.mp4");
    write_synthetic_mp4(&small_mp4, "darkgreen", "2");
    let small_before = std::fs::metadata(&small_mp4).unwrap().len();
    assert!(small_before < TELEGRAM_SAFE_VIDEO_MAX_BYTES);
    ensure_video_aspect_ratio(&small_mp4, "9:16").expect("small mp4 fast-path");
    assert_eq!(std::fs::metadata(&small_mp4).unwrap().len(), small_before);

    let large_mp4 = dir.join("large_video2_30s.mp4");
    write_synthetic_mp4(&large_mp4, "darkslateblue", "2");
    append_iso_bmff_free_box(&large_mp4, 46 * 1024 * 1024);
    let large_before = std::fs::metadata(&large_mp4).unwrap().len();
    assert!(
        large_before > TELEGRAM_SAFE_VIDEO_MAX_BYTES,
        "input must exceed 45 MiB ceiling, got {large_before}"
    );

    ensure_video_aspect_ratio(&large_mp4, "9:16").expect("normalize >45 MiB mp4");
    let large_after = std::fs::metadata(&large_mp4).unwrap().len();
    assert!(large_after <= TELEGRAM_SAFE_VIDEO_MAX_BYTES);
    assert!(
        large_after < 2 * 1024 * 1024,
        "normalized MP4 must shrink safely below Telegram 45 MiB ceiling, got {large_after}"
    );
    let dur = probe_video_duration_secs(&large_mp4).expect("probe normalized mp4");
    assert!(
        dur >= 1.8,
        "normalized MP4 duration must remain intact, got {dur}"
    );

    let atoms = top_level_mp4_atoms(&large_mp4);
    let moov_idx = atoms.iter().position(|a| a == "moov").expect("moov atom");
    let mdat_idx = atoms.iter().position(|a| a == "mdat").expect("mdat atom");
    assert!(
        moov_idx < mdat_idx,
        "+faststart must place moov before mdat for inline streaming, got {atoms:?}"
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn ledger_min_6h_floor_fallback_12h_and_http_412_global_cooldown_isolation() {
    let dir = std::env::temp_dir().join(format!("muse_v040_clamps_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ledger =
        Arc::new(MuseVideoLedger::open(dir.join("clamps.db"), "mod_muse_ai__").expect("ledger"));
    let now = now_epoch();

    ledger
        .record_clip(
            "acc-floor",
            "j-nearly-expired",
            1,
            30,
            now - (ROLLING_VIDEO_WINDOW_SECS - 3_600),
        )
        .unwrap();

    let pool = MuseAccountPool::new(
        vec![
            sample_account("acc-floor", 1),
            sample_account("acc-empty", 2),
            sample_account("acc-412", 3),
        ],
        2,
        120,
        300,
    );
    pool.attach_ledger(ledger);

    assert_eq!(
        pool.mark_video_7d_limit_reached("acc-floor", "weekly video generation limit"),
        MIN_7D_ROLLING_COOLDOWN_SECS
    );
    assert_eq!(
        pool.mark_video_7d_limit_reached("acc-empty", "weekly video generation limit"),
        DEFAULT_7D_FALLBACK_COOLDOWN_SECS
    );

    assert_eq!(
        classify_muse_limit_text("Muse chat returned HTTP 412", ArtifactWait::None),
        Some(MuseLimitKind::GlobalTokenOrRateLimit)
    );
    pool.mark_cooldown_for("acc-412", 10_800, "Muse chat returned HTTP 412");
    for cap in [
        PoolCapability::Chat,
        PoolCapability::Image,
        PoolCapability::Video,
    ] {
        assert!(
            pool.acquire_with_wait_for_capability(
                &["acc-floor", "acc-empty"],
                None,
                cap,
                Duration::from_millis(40)
            )
            .is_err(),
            "HTTP 412 global cooldown must block {cap:?} on acc-412"
        );
    }

    pool.clear_cooldown_scoped(None, CooldownResetScope::Global);
    assert_eq!(pool.cooldown_count(), 0);
    assert_eq!(pool.video_cooldown_count(), 2);
    assert_eq!(pool.video_eligible_account_count(), 1);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn muse_chat_reset_code_5_and_cvm_stream_resets_fail_over_across_pool_e2e() {
    let _env_guard = GW_STATE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("muse_reset_c5_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("GW_STATE_DIR", &dir);

    let raw_reset = encode_service_frame_reset(2, 5, "");
    let decoded = decode_service_frame(&raw_reset).expect("decode ServiceFrameKind::Reset");
    assert_eq!(decoded.stream_id, 2);
    let reset_err = match decoded.kind {
        ServiceFrameKind::Reset { code, reason } => classify_chat_stream_reset(code, &reason),
        other => panic!("expected Reset frame, got {other:?}"),
    };
    assert_eq!(reset_err.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(reset_err.to_string(), "Muse chat reset code=5");
    assert!(is_retryable_account_error(&reset_err));
    assert!(should_mark_account_cooldown(&reset_err));

    let ledger =
        Arc::new(MuseVideoLedger::open(dir.join("reset_e2e.db"), "mod_muse_ai__").expect("ledger"));
    let pool = Arc::new(MuseAccountPool::new(
        (1..=6)
            .map(|i| sample_account(&format!("acc-{i}"), i))
            .collect(),
        2,
        120,
        300,
    ));
    pool.attach_ledger(Arc::clone(&ledger));

    let job_id = format!("video-msj-reset5-{}", uuid::Uuid::new_v4());
    let req_body = serde_json::to_vec(&json!({
        "id": job_id,
        "submission_key": "msj_2e407532a8e8",
        "model": "muse-video",
        "aspect_ratio": "16:9",
        "duration": 10,
        "prompt": "Cinematic drone shot of a futuristic neon cyberpunk street in Tokyo at night"
    }))
    .unwrap();

    let visited = Arc::new(Mutex::new(Vec::<String>::new()));
    let visited_cl = Arc::clone(&visited);
    let pool_cl = Arc::clone(&pool);

    let result =
        create_video_with_completion(&req_body, &Config::default(), move |bytes, _cfg, wait| {
            let parsed: Value = serde_json::from_slice(bytes).unwrap();
            let jid = parsed["job_id"].as_str().unwrap().to_string();
            let visited_inner = Arc::clone(&visited_cl);
            dispatch_across_pool_with_runner(&pool_cl, bytes, Some(&jid), wait, |lease| {
                let id = lease.account_id().to_string();
                visited_inner.lock().unwrap().push(id.clone());
                match id.as_str() {
                    "acc-1" => Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Muse WebSocket authentication failed (HTTP 403): cookie or session token expired",
                    )),
                    "acc-2" => Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Muse video generation completed without a supported public HTTPS artifact",
                    )),
                    "acc-3" => Err(classify_chat_stream_reset(5, "")),
                    "acc-4" => Err(io::Error::other("Muse chat reset code=5")),
                    "acc-5" => Err(classify_chat_stream_reset(
                        5,
                        "You’ve reached your weekly video generation limit. Upgrade now to create more videos.",
                    )),
                    "acc-6" => {
                        write_synthetic_mp4(&video_media_path(&jid), "midnightblue", "2");
                        Ok(json!({
                            "choices": [{
                                "message": { "content": format!("sandbox:///workspace/{jid}.mp4") }
                            }]
                        })
                        .to_string())
                    }
                    other => panic!("unexpected account {other}"),
                }
            })
        })
        .expect("Muse chat reset code=5 must fail over across pooled accounts and complete");

    assert_eq!(result["status"], "completed");
    assert_eq!(visited.lock().unwrap().len(), 6);
    assert_eq!(pool.cooldown_count(), 3);
    assert_eq!(pool.video_cooldown_count(), 2);
    assert_eq!(pool.video_eligible_account_count(), 1);

    let summaries = pool.summaries();
    let winner = summaries.iter().find(|s| s.id == "acc-6").unwrap();
    assert_eq!(winner.clips_7d, 1);
    assert_eq!(winner.seconds_7d, 10);
    assert!(pool
        .acquire_specific_account_for_capability("acc-5", PoolCapability::Chat)
        .is_some());

    let _ = std::fs::remove_dir_all(dir);
}
