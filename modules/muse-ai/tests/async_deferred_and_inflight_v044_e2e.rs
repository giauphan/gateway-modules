//! Regression suite for `muse-ai v0.4.4`:
//! 1. Multi-turn deferred `/chat/subscribe` video wait survives Turn-1 trailing `task.complete`
//!    and intermediate `"Started it in vertical 9:16 — I'll send the video link here when it's ready"`
//!    status turns (`end_body = false`) until the follow-up artifact frame arrives, while still
//!    closing immediately on explicit refusals or `end_body = true`.
//! 2. Active in-flight single-clip video jobs executing inside `MuseJobQueue` transition to
//!    `"processing"`, hold an in-process `ActiveVideoJobGuard`, refresh `last_activity_at`, and
//!    are NEVER prematurely flipped to `"submission_unknown"` (`ERR_JOB_TIMEOUT`) or purged by
//!    retention sweeps when elapsed time exceeds `STALE_SUBMITTING_SECS` (300s), while genuinely
//!    orphaned records without an active worker still recover to `"submission_unknown"`.

use muse_ai::config::Config;
use muse_ai::museai::chat::{
    process_deferred_media_frame, signals_async_media_in_progress, DeferredFrameOutcome, MediaKind,
    MuseChatStream,
};
use muse_ai::museai::lifecycle::{
    cleanup_expired_video_jobs, is_video_job_active_in_process, load_video_job, now_secs,
    resolve_parent_video_job_id, save_video_job, VideoJobRecord, STALE_SUBMITTING_SECS,
};
use muse_ai::museai::protocol::{ServiceFrame, ServiceFrameKind};
use muse_ai::museai::queue::MuseJobQueue;
use muse_ai::museai::video::{submit_video_with_completion_and_queue, video_media_path};
use serde_json::{json, Value};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn body_chunk_frame(line_json: Value, end_body: bool) -> ServiceFrame {
    let mut data = serde_json::to_vec(&line_json).expect("serialize sse json line");
    data.push(b'\n');
    ServiceFrame {
        stream_id: 2,
        kind: ServiceFrameKind::BodyChunk { data, end_body },
    }
}

#[test]
fn deferred_media_wait_survives_trailing_task_complete_and_intermediate_progress_turns() {
    let ack_text = "Started it in vertical 9:16 — a product ad for a high-efficiency wood stove. I’ll send the video link here when it’s ready, and I haven’t changed any sharing permissions.";
    assert!(signals_async_media_in_progress(ack_text));

    let mut stream = MuseChatStream {
        session_id: Some("462a39f9-0cbd-40fd-9cb3-476208d5235c".to_string()),
        ..Default::default()
    };

    // 1. Trailing `task.complete` from Turn 1 acknowledgement (`end_body = false`) must NOT close!
    let out1 = process_deferred_media_frame(
        body_chunk_frame(json!({ "event": "task.complete" }), false),
        &mut stream,
        MediaKind::Video,
    )
    .expect("trailing task.complete frame");
    assert_eq!(out1, DeferredFrameOutcome::Continue);

    // 2. Intermediate follow-up progress turn (`delta.text_append` + `delta.message_done` + `task.complete`)
    //    without a video URL yet (`end_body = false`) must ALSO keep listening!
    for ev in [
        json!({
            "event": "delta.text_append",
            "delta": { "text": "Rendering your vertical 9:16 stove clip now; I'll send the link shortly." }
        }),
        json!({ "event": "delta.message_done" }),
        json!({ "event": "task.complete" }),
    ] {
        let out = process_deferred_media_frame(
            body_chunk_frame(ev, false),
            &mut stream,
            MediaKind::Video,
        )
        .expect("intermediate progress event");
        assert_eq!(out, DeferredFrameOutcome::Continue);
    }

    // 3. Final async completion turn delivers the VM MP4 artifact URL -> Found!
    let expected_url =
        "sandbox://workspace/video-projects/98624da7-389e-5bf8-9f91-12bc1517d8c4/stove-ad-9x16.mp4";
    let out_final = process_deferred_media_frame(
        body_chunk_frame(
            json!({
                "event": "message.assistant",
                "content": format!("Your vertical 9:16 ad is ready: {expected_url}")
            }),
            false,
        ),
        &mut stream,
        MediaKind::Video,
    )
    .expect("final artifact event");
    assert_eq!(
        out_final,
        DeferredFrameOutcome::Found(expected_url.to_string())
    );
}

#[test]
fn deferred_media_wait_closes_immediately_on_explicit_refusal_or_stream_end() {
    let mut refusal_stream = MuseChatStream {
        session_id: Some("11111111-2222-4333-8444-555555555555".to_string()),
        ..Default::default()
    };
    let _ = process_deferred_media_frame(
        body_chunk_frame(
            json!({
                "event": "delta.text_append",
                "delta": { "text": "Sorry, I cannot create a video because the video tool is not available on this account." }
            }),
            false,
        ),
        &mut refusal_stream,
        MediaKind::Video,
    )
    .expect("refusal text append");
    let closed = process_deferred_media_frame(
        body_chunk_frame(json!({ "event": "delta.message_done" }), false),
        &mut refusal_stream,
        MediaKind::Video,
    )
    .expect("refusal message_done must close immediately");
    assert_eq!(closed, DeferredFrameOutcome::Closed);

    let mut eof_stream = MuseChatStream::default();
    let eof_out = process_deferred_media_frame(
        body_chunk_frame(json!({ "event": "task.complete" }), true),
        &mut eof_stream,
        MediaKind::Video,
    )
    .expect("end_body=true must close");
    assert_eq!(eof_out, DeferredFrameOutcome::Closed);
}

#[test]
fn live_inflight_single_clip_job_past_300s_never_flips_to_submission_unknown_while_orphaned_does() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state_dir =
        std::env::temp_dir().join(format!("muse_inflight_v044_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&state_dir).unwrap();
    std::env::set_var("GW_STATE_DIR", &state_dir);

    assert_eq!(
        resolve_parent_video_job_id("video-abc-123-s2"),
        "video-abc-123"
    );
    assert_eq!(
        resolve_parent_video_job_id("video-abc-123-v2cont-2"),
        "video-abc-123"
    );

    let queue = MuseJobQueue::new(2, 16).expect("spawn test job queue");
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    let job_id = format!("video-live-318s-{}", uuid::Uuid::new_v4());
    let req_bytes = serde_json::to_vec(&json!({
        "id": job_id,
        "submission_key": "msj_48348c04b60d",
        "prompt": "Tạo video quảng cáo sản phẩm bếp củi hiệu suất cao.",
        "aspect_ratio": "9:16",
        "duration": 10
    }))
    .unwrap();

    let entered_cl = Arc::clone(&entered);
    let release_cl = Arc::clone(&release);
    let submit_resp = submit_video_with_completion_and_queue(
        &req_bytes,
        &Config::default(),
        Some(&queue),
        move |bytes, _cfg, _wait| {
            let parsed: Value = serde_json::from_slice(bytes).unwrap();
            let jid = parsed["job_id"].as_str().unwrap();
            entered_cl.wait();
            release_cl.wait();
            let dest = video_media_path(jid);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&dest, b"\x00\x00\x00\x18ftypmp42live318s").unwrap();
            Ok(json!({
                "choices": [{"message": {"content": format!("sandbox:///workspace/{jid}.mp4")}}]
            })
            .to_string())
        },
    )
    .expect("submit queued single-clip job");
    assert_eq!(submit_resp["id"], job_id);

    // Wait until worker dequeues and enters `request_completion`.
    entered.wait();
    assert!(is_video_job_active_in_process(&job_id));

    let running_rec = load_video_job(&job_id).expect("load running job");
    assert_eq!(
        running_rec.status, "processing",
        "dequeued single-clip job must transition from submitting -> processing"
    );

    // Simulate 360 seconds elapsed (> STALE_SUBMITTING_SECS = 300s) while worker is STILL active!
    let past_ts = now_secs().saturating_sub(STALE_SUBMITTING_SECS + 60);
    let mut backdated = running_rec.clone();
    backdated.created_at = past_ts;
    backdated.last_activity_at = past_ts;
    backdated.last_checked_at = Some(past_ts);
    save_video_job(&backdated).unwrap();

    // Polling `load_video_job` while active in-process MUST NOT flip status to `submission_unknown`,
    // and retention cleanup with `ttl_secs = 0` MUST NOT delete the active job!
    let polled = load_video_job(&job_id).expect("poll active backdated job");
    assert_eq!(polled.status, "processing");
    assert_eq!(cleanup_expired_video_jobs(0).unwrap(), 0);

    // Release the worker and verify clean completion.
    release.wait();
    assert!(queue.wait_until_idle(Duration::from_secs(5)));
    assert!(!is_video_job_active_in_process(&job_id));

    let completed = load_video_job(&job_id).expect("load completed job");
    assert_eq!(completed.status, "completed");

    // Verify that an ORPHANED job (not active in-process) in `"processing"` past 300s DOES recover to `submission_unknown`.
    let orphan_id = format!("video-orphan-{}", uuid::Uuid::new_v4());
    save_video_job(&VideoJobRecord {
        job_id: orphan_id.clone(),
        owner_id: "default-owner".into(),
        model: "muse-video".into(),
        requested_model: "muse-video".into(),
        prompt: "orphaned crash job".into(),
        aspect_ratio: "9:16".into(),
        duration: 10,
        created_at: past_ts,
        last_activity_at: past_ts,
        last_checked_at: Some(past_ts),
        status: "processing".into(),
        ..Default::default()
    })
    .unwrap();
    let recovered = load_video_job(&orphan_id).expect("load orphaned job");
    assert_eq!(recovered.status, "submission_unknown");

    std::env::remove_var("GW_STATE_DIR");
    let _ = std::fs::remove_dir_all(state_dir);
}
