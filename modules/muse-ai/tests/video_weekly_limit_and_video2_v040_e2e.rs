//! E2E regression suite for `muse-ai v0.4.0`:
//! 1. Capability-scoped cooldowns (`Video` 7-day cap & region block vs. `Chat` / `Image`).
//! 2. Durable SQLite rolling 168h video clip ledger & smart `oldest_clip_at + 7d` unlock.
//! 3. HTTP `412` token quota failover & 30-account (>16) lowest-`clips_7d` selection.
//! 4. Muse Video 2 single-clip `15s`–`30s` planning & duration prompt injection.
//! 5. Post-probe automatic I2V continuation fallback when an account returns a 10s clip for 20s/30s.
//! 6. Standalone `/v1/accounts`, `/v1/accounts/cooldown/reset` (`scope`), and MCP `list_accounts` telemetry.

use muse_ai::config::Config;
use muse_ai::museai::accounts::{
    CooldownResetScope, MuseAccount, MuseAccountPool, MuseVideoLedger, PoolCapability,
    ROLLING_VIDEO_WINDOW_SECS,
};
use muse_ai::museai::chat::{
    classify_muse_limit_text, is_muse_video_region_unsupported_text, ArtifactWait, MuseLimitKind,
};
use muse_ai::museai::video::{
    build_video_prompt, create_video_with_completion, parse_multi_scene_plan,
    probe_video_duration_secs, video_media_path,
};
use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

    // Mark acc-a with 7-day video limit -> Video routes exclusively to acc-b, while Chat & Image still lease acc-a!
    let cd_secs = pool.mark_video_7d_limit_reached("acc-a", msg_weekly);
    assert!(cd_secs >= 21_600);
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

    // Expired clip (>7d ago) must not count toward 7-day rolling window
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

    // Smart 7-day cooldown unlocks when the oldest clip (4 days ago) ages past 7 days (~3 days remaining)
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

    // Simulate PM2 / daemon restart by creating a brand-new pool attached to the same SQLite DB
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

    // Resetting only Video cooldown leaves Region block intact until Region/All reset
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

    // Cool down first 20 accounts on video; give acc-21..29 5 clips and acc-30 only 1 clip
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
    // 1. <=10s keeps legacy prompt format; 15s and 30s inject target duration for Muse Video 2
    let p10 = build_video_prompt("muse-video", "bamboo stream", "9:16", 10);
    assert!(p10.starts_with("Create a video with vertical portrait aspect ratio 9:16"));
    let p30 = build_video_prompt("muse-video", "bamboo stream", "9:16", 30);
    assert!(p30.starts_with("Create a 30-second video with vertical portrait aspect ratio 9:16"));

    // 2. Plain 15s and 30s single prompts render as 1 native single clip (Ok(None)), saving 2-3x clip quota
    for secs in [15_u64, 30_u64] {
        let body = json!({ "prompt": "Serene bamboo forest stream", "duration": secs });
        let plan = parse_multi_scene_plan(&body, "Serene bamboo forest stream", secs, &[]).unwrap();
        assert!(
            plan.is_none(),
            "plain {secs}s prompt must execute as 1 native Muse Video 2 clip"
        );
    }

    // 3. Post-probe auto-continuation: if an account without Video 2 returns a 10s MP4 for a 20s request,
    // pipeline automatically extracts the final frame, generates a 10s I2V continuation clip, and stitches ~20s!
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
                // Simulate non-Video-2 account returning only 2.0s (well below requested 20s)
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
    // Initial 2s clip leaves 18s deficit -> split into 10s + 8s = 2 continuation turns (3 total calls)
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
