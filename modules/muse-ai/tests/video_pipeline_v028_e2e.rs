//! Strict v0.2.8 end-to-end activation & multi-scene video pipeline suite:
//! 1. Loopback Noise XX CVM responder + 10s default WebSocket Ping keepalive + chunked MP4 streaming.
//! 2. Full 6-scene bilingual screenplay ("The Fox and the Stones") with real FFmpeg continuity + 0 voiceover bleed.
//! 3. Standalone `.env` activation, account quota failover, HTTP Range 206, singleflight JPEG thumbnails & HMAC webhooks.
//! 4. Compiled `muse-ai` subprocess `stdio-stream` activation & SSRF/schema security guards.

#![forbid(unsafe_code)]

use base64::Engine as _;
use muse_ai::config::Config;
use muse_ai::providers::museai::accounts::MuseAccount;
use muse_ai::providers::museai::noise::{MuseNoiseSession, NOISE_PATTERN_XX};
use muse_ai::providers::museai::protocol::{
    decode_transport_frame, encode_body_chunk, encode_service_frame_body_chunk,
    encode_transport_frames,
};
use muse_ai::providers::museai::transport::{MuseWebSocket, DEFAULT_MUSE_WS_HEARTBEAT_SECS};
use muse_ai::providers::museai::video::{
    create_video_with_completion, fetch_vm_media_to_file_over_noise, probe_local_video_metadata,
    save_video_media, video_media_path,
};
use muse_ai::providers::museai::webhook::{
    dispatch_webhook_async, wait_for_webhooks_idle, WebhookConfig,
};
use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use snow::params::NoiseParams;
use snow::Builder;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tungstenite::{accept, Message, WebSocket};

static E2E_ENV_LOCK: Mutex<()> = Mutex::new(());

const SCENE_MARKERS: [&str; 6] = [
    "FOX_VOICE_S1_HEAVY_BASKET",
    "FOX_VOICE_S2_GREY_PEBBLE",
    "FOX_VOICE_S3_STEEP_HILL",
    "FOX_VOICE_S4_WISE_TURTLE",
    "FOX_VOICE_S5_EMPTY_STONES",
    "FOX_VOICE_S6_GOLDEN_SPRINT",
];

struct WebhookCaptureServer {
    url: String,
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    events: Arc<Mutex<Vec<(String, String)>>>,
    handle: thread::JoinHandle<()>,
}

fn parse_rpc_body(resp: &Value) -> Value {
    let raw = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    serde_json::from_str(raw).unwrap_or_else(|_| json!({}))
}

fn generate_real_mp4_with_audio(
    dest: &Path,
    size: &str,
    color: &str,
    freq_hz: u32,
    duration_secs: &str,
) {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).expect("create clip parent dir");
    }
    let video_src = format!("color=c={color}:s={size}:d={duration_secs}:r=24");
    let audio_src = format!("sine=frequency={freq_hz}:duration={duration_secs}");
    let status = Command::new("ffmpeg")
        .args([
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            &video_src,
            "-f",
            "lavfi",
            "-i",
            &audio_src,
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "64k",
            "-shortest",
            "-movflags",
            "+faststart",
        ])
        .arg(dest)
        .status()
        .expect("ffmpeg must be installed for video E2E suite");
    assert!(status.success(), "ffmpeg failed to synthesize MP4+AAC clip");
}

fn ffprobe_streams_json(video_path: &Path) -> Value {
    let out = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-print_format",
            "json",
            "-show_streams",
            "-show_format",
        ])
        .arg(video_path)
        .output()
        .expect("ffprobe must be installed for video E2E suite");
    assert!(out.status.success(), "ffprobe failed on {video_path:?}");
    serde_json::from_slice(&out.stdout).expect("valid ffprobe JSON")
}

fn pb_write_varint(mut val: u64, out: &mut Vec<u8>) {
    while val >= 0x80 {
        out.push((val as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn pb_varint_field(field: u64, val: u64, out: &mut Vec<u8>) {
    pb_write_varint(field << 3, out);
    pb_write_varint(val, out);
}

fn pb_bytes_field(field: u64, data: &[u8], out: &mut Vec<u8>) {
    pb_write_varint((field << 3) | 2, out);
    pb_write_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn encode_encrypted_response_frames(
    transport: &mut snow::TransportState,
    chunk_id: i64,
    service_frame_bytes: &[u8],
) -> Vec<Vec<u8>> {
    let mut svc_resp = Vec::new();
    pb_bytes_field(1, service_frame_bytes, &mut svc_resp);
    encode_transport_frames(chunk_id, &svc_resp)
        .expect("encode transport frames")
        .into_iter()
        .map(|frame| {
            let mut cipher = vec![0u8; frame.len() + 64];
            let n = transport
                .write_message(&frame, &mut cipher)
                .expect("noise responder encrypt");
            cipher.truncate(n);
            cipher
        })
        .collect()
}

fn complete_noise_xx_responder_handshake(
    ws: &mut WebSocket<TcpStream>,
) -> (snow::TransportState, Vec<u8>) {
    let params: NoiseParams = NOISE_PATTERN_XX.parse().expect("valid Noise XX pattern");
    let kp = Builder::new(params)
        .generate_keypair()
        .expect("responder keypair");
    let mut responder = Builder::new(NOISE_PATTERN_XX.parse().unwrap())
        .local_private_key(&kp.private)
        .unwrap()
        .build_responder()
        .expect("build Noise XX responder");

    let mut buf = vec![0u8; 65535];
    let mut plain = vec![0u8; 65535];

    let Message::Binary(msg1) = ws.read().expect("read Noise msg 1") else {
        panic!("expected binary Noise msg 1");
    };
    let n1 = responder.read_message(&msg1, &mut plain).unwrap();
    assert!(n1 >= 34, "Noise msg 1 should carry 34-byte primary nonce");

    let n2 = responder
        .write_message(b"cvm-challenge-v028", &mut buf)
        .unwrap();
    ws.send(Message::Binary(buf[..n2].to_vec())).unwrap();

    let Message::Binary(msg3) = ws.read().expect("read Noise msg 3") else {
        panic!("expected binary Noise msg 3");
    };
    let n3 = responder.read_message(&msg3, &mut plain).unwrap();
    let cred = plain[..n3].to_vec();
    (responder.into_transport_mode().unwrap(), cred)
}

fn simulate_render_silence_and_count_pings(
    ws: &mut WebSocket<TcpStream>,
    silence: Duration,
) -> usize {
    ws.get_mut()
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let deadline = Instant::now() + silence;
    let mut pings = 0usize;
    while Instant::now() < deadline {
        if let Ok(Message::Ping(payload)) = ws.read() {
            if payload == b"muse-hb" {
                pings += 1;
            }
            let _ = ws.send(Message::Pong(payload));
        }
    }
    ws.get_mut()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    pings
}

fn spawn_mock_noise_cvm_server(mp4_bytes: Vec<u8>) -> (String, thread::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback Noise CVM");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept Noise WS client");
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut ws = accept(tcp).expect("WebSocket upgrade");
        let (mut transport, msg3_cred) = complete_noise_xx_responder_handshake(&mut ws);
        assert!(msg3_cred.windows(11).any(|w| w == b"notary-v028"));

        let Message::Binary(req_cipher) = ws.read().expect("read encrypted /fs/raw request") else {
            panic!("expected encrypted /fs/raw request");
        };
        let mut req_plain = vec![0u8; req_cipher.len() + 64];
        let req_len = transport.read_message(&req_cipher, &mut req_plain).unwrap();
        let tf = decode_transport_frame(&req_plain[..req_len]).unwrap();
        let target = b"/fs/raw/workspace/your_files/fox_clip.mp4";
        assert!(tf.payload.windows(target.len()).any(|w| w == target));

        let pings = simulate_render_silence_and_count_pings(&mut ws, Duration::from_millis(2250));

        let mid = mp4_bytes.len() / 2;
        let mut app_resp = Vec::new();
        pb_varint_field(1, 200, &mut app_resp);
        pb_bytes_field(3, &mp4_bytes[..mid], &mut app_resp);
        pb_varint_field(4, 0, &mut app_resp);
        let mut sf_head = Vec::new();
        pb_varint_field(1, 7, &mut sf_head);
        pb_bytes_field(3, &app_resp, &mut sf_head);
        for enc in encode_encrypted_response_frames(&mut transport, 101, &sf_head) {
            ws.send(Message::Binary(enc)).unwrap();
        }

        let sf_tail =
            encode_service_frame_body_chunk(7, &encode_body_chunk(&mp4_bytes[mid..], true));
        for enc in encode_encrypted_response_frames(&mut transport, 102, &sf_tail) {
            ws.send(Message::Binary(enc)).unwrap();
        }
        pings
    });
    (format!("ws://{addr}/v1/noise"), handle)
}

#[test]
fn noise_xx_ws_heartbeat_10s_default_and_encrypted_mp4_streaming_e2e() {
    let _g = E2E_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(DEFAULT_MUSE_WS_HEARTBEAT_SECS, 10);

    let dir = std::env::temp_dir().join(format!("muse_noise_v028_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let src_mp4 = dir.join("fixture.mp4");
    generate_real_mp4_with_audio(&src_mp4, "360x640", "darkslateblue", 440, "1.0");
    let expected_bytes = std::fs::read(&src_mp4).unwrap();

    std::env::set_var("GW_MUSEAI_WS_HEARTBEAT_SECS", "1");
    let (ws_url, server_handle) = spawn_mock_noise_cvm_server(expected_bytes.clone());

    let mut ws = MuseWebSocket::connect(&ws_url, "http://127.0.0.1", "hatch_sess=e2e_cookie")
        .expect("connect loopback MuseWebSocket");
    let mut noise = MuseNoiseSession::new_initiator(NOISE_PATTERN_XX, None).unwrap();
    noise
        .perform_client_handshake(&mut ws, "notary-v028")
        .expect("complete 3-step Noise XX CVM handshake");

    let streamed_mp4 = dir.join("streamed_out.mp4");
    let written = fetch_vm_media_to_file_over_noise(
        &mut ws,
        &mut noise,
        7,
        "workspace/your_files/fox_clip.mp4",
        &streamed_mp4,
    )
    .expect("stream encrypted MP4 over Noise XX");
    std::env::remove_var("GW_MUSEAI_WS_HEARTBEAT_SECS");

    let observed_pings = server_handle.join().expect("join Noise CVM responder");
    assert!(
        observed_pings >= 1,
        "Expected active Ping(b\"muse-hb\") keepalives during silence, got {observed_pings}"
    );
    assert_eq!(written, expected_bytes.len() as u64);
    assert_eq!(std::fs::read(&streamed_mp4).unwrap(), expected_bytes);

    let meta = probe_local_video_metadata(&streamed_mp4).expect("probe streamed MP4");
    assert_eq!((meta.width, meta.height), (360, 640));
    assert!(meta.has_audio);
    let _ = std::fs::remove_dir_all(dir);
}

fn build_bilingual_fox_screenplay() -> String {
    let mut s = String::from(
        "Title: Why You Always Feel Tired (The Fox and the Stones)\n\
         Global Style: Pixar-grade 3D woodland fable, warm golden light.\n\
         Voice style: Warm storytelling baritone, calm pacing.\n",
    );
    let visuals = [
        "Small red fox trudging up a misty forest trail carrying a woven basket.",
        "Fox picks up a grey pebble of regret and drops it into the basket.",
        "Sweat on the fox's brow as the heavy basket drags down on a steep hill.",
        "Wise old turtle resting beside a clear mountain stream looks at the basket.",
        "Fox tips the basket and watches the grey stones splash into the water.",
        "Fox sprints joyfully into the sunlit meadow with an empty basket.",
    ];
    for i in 0..6 {
        let start = i * 10;
        let end = start + 10;
        s.push_str(&format!(
            "\nCảnh {} ({start}s - {end}s): Phần {}\nVisual: {}\nVoiceover: \"{}\"\n",
            i + 1,
            i + 1,
            visuals[i],
            SCENE_MARKERS[i]
        ));
    }
    s
}

#[test]
fn bilingual_6_scene_fox_and_stones_ffmpeg_continuity_and_zero_voiceover_bleed_e2e() {
    let _g = E2E_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("muse_fox60s_v028_{}", uuid::Uuid::new_v4()));
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::env::set_var("GW_STATE_DIR", &state_dir);
    std::env::set_var("MUSE_AI_QUIET_LOGS", "1");

    let req_bytes = serde_json::to_vec(&json!({
        "model": "muse-video",
        "prompt": build_bilingual_fox_screenplay(),
        "aspect_ratio": "9:16",
        "duration": 60
    }))
    .unwrap();

    let clip_colors = [
        "crimson",
        "seagreen",
        "royalblue",
        "goldenrod",
        "teal",
        "coral",
    ];
    let seen_turns: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let turns_ref = Arc::clone(&seen_turns);
    let tmp_clips_dir = dir.join("synth_clips");

    let result = create_video_with_completion(&req_bytes, &Config::default(), move |raw, _cfg, _| {
        let val: Value = serde_json::from_slice(raw).unwrap();
        let clip_job_id = val["job_id"].as_str().unwrap().to_string();
        let prompt_text = val["messages"][0]["content"].as_str().unwrap().to_string();
        let attachments = val.get("attachment_items").cloned().unwrap_or(Value::Null);

        let turn_idx = {
            let mut guard = turns_ref.lock().unwrap();
            let idx = guard.len();
            guard.push((prompt_text, attachments));
            idx
        };

        let clip_file = tmp_clips_dir.join(format!("turn_{turn_idx}.mp4"));
        generate_real_mp4_with_audio(
            &clip_file,
            "720x1280",
            clip_colors[turn_idx % clip_colors.len()],
            320 + (turn_idx as u32) * 55,
            "1.0",
        );
        save_video_media(&clip_job_id, &std::fs::read(&clip_file).unwrap()).unwrap();

        Ok(json!({
            "id": format!("chatcmpl-fox-{turn_idx}"),
            "thread_id": format!("thread-fox-scene-{turn_idx}"),
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": format!(
                        "https://57004190-bb16-4e36-8c1f-695a4de1d5e1.metaaivm.com/fs/raw/workspace/your_files/{clip_job_id}.mp4"
                    )
                }
            }]
        })
        .to_string())
    })
    .expect("6-scene Fox and the Stones pipeline must succeed");

    let turns = seen_turns.lock().unwrap();
    assert_eq!(turns.len(), 6);
    for (idx, (prompt_text, att)) in turns.iter().enumerate() {
        assert!(prompt_text.contains(SCENE_MARKERS[idx]));
        assert!(prompt_text.contains("Warm storytelling baritone"));
        for (other_idx, other_marker) in SCENE_MARKERS.iter().enumerate() {
            if other_idx != idx {
                assert!(
                    !prompt_text.contains(other_marker),
                    "Turn {} leaked scene {} marker {}",
                    idx + 1,
                    other_idx + 1,
                    other_marker
                );
            }
        }
        if idx == 0 {
            assert!(att.is_null());
        } else {
            let items = att
                .as_array()
                .expect("Scene 2..6 continuity attachment_items");
            assert!(items[0]["internal_job_id"]
                .as_str()
                .unwrap_or_default()
                .starts_with("img-cont-"));
            assert!(prompt_text.contains("Continue seamlessly from the attached final frame"));
        }
    }

    assert_eq!(result["status"], "completed");
    assert_eq!(result["stitched"], true);
    assert_eq!(result["auto_expanded"], false);
    assert_eq!(result["total_scenes"], 6);
    assert_eq!(result["completed_scenes"], 6);
    assert_eq!(result["media_validated"], true);

    let stitched_path = video_media_path(result["id"].as_str().unwrap());
    let probe = ffprobe_streams_json(&stitched_path);
    let streams = probe["streams"].as_array().unwrap();
    let v_stream = streams.iter().find(|s| s["codec_type"] == "video").unwrap();
    let a_stream = streams.iter().find(|s| s["codec_type"] == "audio").unwrap();
    assert_eq!(v_stream["codec_name"], "h264");
    assert_eq!(
        (v_stream["width"].as_i64(), v_stream["height"].as_i64()),
        (Some(720), Some(1280))
    );
    assert_eq!(v_stream["r_frame_rate"], "24/1");
    assert_eq!(a_stream["codec_name"], "aac");

    let dur: f64 = probe["format"]["duration"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((5.2..=7.2).contains(&dur), "expected ~6.0s, got {dur}s");
    let _ = std::fs::remove_dir_all(dir);
}

fn spawn_hmac_webhook_verifier() -> WebhookCaptureServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let events = Arc::new(Mutex::new(Vec::new()));
    let stop_c = Arc::clone(&stop);
    let events_c = Arc::clone(&events);

    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if let Ok(req) = muse_ai::http::read_request(&mut stream) {
                let find_hdr = |name: &str| {
                    req.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                events_c
                    .lock()
                    .unwrap()
                    .push((find_hdr("x-muse-event"), find_hdr("x-muse-signature-256")));
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        }
    });
    WebhookCaptureServer {
        url: format!("http://{addr}/hook"),
        addr,
        stop,
        events,
        handle,
    }
}

#[test]
fn standalone_env_activation_account_failover_range_thumbnail_and_hmac_webhook_e2e() {
    let _g = E2E_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir: PathBuf =
        std::env::temp_dir().join(format!("muse_sa_activate_{}", uuid::Uuid::new_v4()));
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    std::env::remove_var("GW_MUSEAI_WS_HEARTBEAT_SECS");
    std::env::remove_var("GW_MUSEAI_STATIC_PROXY_URL");
    std::env::set_var("GW_STATE_DIR", &state_dir);
    std::env::set_var("GW_MODULE_DB_PATH", dir.join("gateway.db"));
    std::env::set_var("GW_MODULE_DB_PREFIX", "mod_muse_ai__");
    std::env::set_var("MUSE_AI_DISABLE_BG_CLEANUP", "1");
    std::env::set_var("MUSE_AI_QUIET_LOGS", "1");

    std::fs::write(
        dir.join(".env"),
        "GW_MUSEAI_WS_HEARTBEAT_SECS=7\nGW_MUSEAI_STATIC_PROXY_URL=http://static_ip~~unmetered:pw@127.0.0.1:3128\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("config.json"),
        serde_json::to_string_pretty(&json!({
            "max_concurrent_per_account": 2,
            "account_cooldown_secs": 90,
            "round_robin_enabled": true,
            "rotation_strategy": "least_loaded_round_robin"
        }))
        .unwrap(),
    )
    .unwrap();

    let svc = Arc::new(MuseStandaloneService::new(dir.clone()).expect("activate service"));
    assert_eq!(
        std::env::var("GW_MUSEAI_WS_HEARTBEAT_SECS").as_deref(),
        Ok("7")
    );

    let make_acc = |id: &str, label: &str| MuseAccount {
        id: id.into(),
        label: label.into(),
        base_url: "https://muse.ai".into(),
        cookie: format!("hatch_sess=cookie_{id}"),
        ws_url: String::new(),
        vm_id: String::new(),
        access_token: String::new(),
        notary_token: String::new(),
        proxy_url: None,
        enabled: true,
    };
    svc.upsert_accounts_and_persist(vec![
        make_acc("acc-quota-1", "Quota Exhausted"),
        make_acc("acc-healthy-2", "Healthy Backup"),
    ])
    .unwrap();
    svc.pool()
        .mark_cooldown("acc-quota-1", "Muse account quota reached");
    let lease = svc
        .pool()
        .acquire_with_wait(&[], None, Duration::from_secs(2))
        .expect("pool must fail over to acc-healthy-2");
    assert_eq!(lease.account_id(), "acc-healthy-2");
    drop(lease);

    let clip_path = dir.join("sa_video.mp4");
    generate_real_mp4_with_audio(&clip_path, "360x640", "forestgreen", 520, "1.2");
    let mp4_bytes = std::fs::read(&clip_path).unwrap();
    save_video_media("vid-sa-v028", &mp4_bytes).unwrap();
    let _ = muse_ai::providers::museai::video::build_video_result_with_job_id(
        "vid-sa-v028".into(),
        "seedance-2.0",
        "muse-video",
        "forest fox",
        "9:16",
        10,
        "https://57004190-bb16-4e36-8c1f-695a4de1d5e1.metaaivm.com/fs/raw/workspace/your_files/v.mp4",
        "tg-user-88",
        None,
        None,
    )
    .unwrap();

    let meta = parse_rpc_body(&handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/v1/videos/vid-sa-v028" }),
        &svc,
    ));
    assert_eq!(meta["status"], "completed");
    assert_eq!(
        meta["video_url"],
        "/custom/muse-ai/v1/videos/vid-sa-v028/content"
    );
    assert_eq!(
        meta["thumbnail_url"],
        "/custom/muse-ai/v1/videos/vid-sa-v028/thumbnail"
    );
    assert_eq!(meta["file_size_bytes"], mp4_bytes.len());

    let head = handle_request(
        &json!({ "method": "HEAD", "path": "/custom/muse-ai/v1/videos/vid-sa-v028/content" }),
        &svc,
    );
    assert_eq!(head["status"], 200);

    let range_ok = handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/videos/vid-sa-v028/content",
            "headers": [["Range", "bytes=0-31"]]
        }),
        &svc,
    );
    assert_eq!(range_ok["status"], 206);
    let slice = base64::engine::general_purpose::STANDARD
        .decode(range_ok["body_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(slice, &mp4_bytes[..32]);

    let oob_hdr = format!("bytes={}-{}", mp4_bytes.len() + 100, mp4_bytes.len() + 200);
    let range_oob = handle_request(
        &json!({
            "method": "GET",
            "path": "/custom/muse-ai/v1/videos/vid-sa-v028/content",
            "headers": [["Range", oob_hdr]]
        }),
        &svc,
    );
    assert_eq!(range_oob["status"], 416);

    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let b = Arc::clone(&barrier);
            let s = Arc::clone(&svc);
            thread::spawn(move || {
                b.wait();
                let resp = handle_request(
                    &json!({ "method": "GET", "path": "/custom/muse-ai/v1/videos/vid-sa-v028/thumbnail" }),
                    &s,
                );
                assert_eq!(resp["status"], 200);
                let jpg = base64::engine::general_purpose::STANDARD
                    .decode(resp["body_b64"].as_str().unwrap())
                    .unwrap();
                assert!(jpg.starts_with(b"\xFF\xD8\xFF"));
                jpg.len()
            })
        })
        .collect();
    let sizes: Vec<usize> = workers.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(sizes.iter().all(|&sz| sz == sizes[0] && sz > 64));

    let hook = spawn_hmac_webhook_verifier();
    let wh_cfg = WebhookConfig {
        callback_url: hook.url,
        callback_secret: Some("whsec_v028".into()),
        callback_metadata: Some(json!({"chat_id": 12345})),
    };
    dispatch_webhook_async(
        Some(&wh_cfg),
        "video.completed",
        "vid-sa-v028",
        json!({"id": "vid-sa-v028", "status": "completed"}),
    );
    assert!(wait_for_webhooks_idle(Duration::from_secs(8)));
    hook.stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(hook.addr);
    let _ = hook.handle.join();
    let delivered = hook.events.lock().unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].0, "video.completed");
    assert!(delivered[0].1.starts_with("sha256="));

    std::env::remove_var("GW_MUSEAI_WS_HEARTBEAT_SECS");
    std::env::remove_var("GW_MUSEAI_STATIC_PROXY_URL");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn compiled_binary_stdio_stream_activation_and_video_security_guards_e2e() {
    let _g = E2E_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("muse_bin_v028_{}", uuid::Uuid::new_v4()));
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::env::set_var("GW_STATE_DIR", &state_dir);

    let mut child = Command::new(env!("CARGO_BIN_EXE_muse-ai"))
        .env("MUSE_AI_BASE_DIR", &dir)
        .env("GW_STATE_DIR", &state_dir)
        .env("GW_MODULE_DB_PATH", dir.join("gateway.db"))
        .env("GW_MODULE_DB_PREFIX", "mod_muse_ai__")
        .env("MUSE_AI_DISABLE_BG_CLEANUP", "1")
        .env("MUSE_AI_QUIET_LOGS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn compiled muse-ai binary");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |req: Value| -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).expect("valid JSON-RPC line")
    };

    let health = rpc(json!({"method": "GET", "path": "/custom/muse-ai/health"}));
    assert_eq!(health["status"], 200);
    let health_body = parse_rpc_body(&health);
    assert_eq!(health_body["module_id"], "muse-ai");
    assert_eq!(health_body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        rpc(json!({"method": "GET", "path": "/custom/muse-ai/video/models"}))["status"],
        200
    );

    let seven_scenes: Vec<Value> = (1..=7)
        .map(|i| json!({"prompt": format!("s{i}"), "duration": 5}))
        .collect();
    let invalid_requests = [
        json!({"prompt": "ssrf", "duration": 5, "callback_url": "https://10.0.0.8/internal"}),
        json!({"prompt": "bad ratio", "duration": 5, "aspect_ratio": "99:1"}),
        json!({"prompt": "zero dur", "duration": 0}),
        json!({"prompt": "over 60s", "duration": 61}),
        json!({"scenes": seven_scenes}),
    ];
    for bad_body in invalid_requests {
        let resp = rpc(json!({
            "method": "POST",
            "path": "/custom/muse-ai/v1/create-video",
            "body": bad_body.to_string()
        }));
        assert_eq!(resp["status"], 400);
    }
    assert_eq!(
        rpc(json!({"method": "GET", "path": "/custom/muse-ai/v1/videos/..%2Fsecret/content"}))
            ["status"],
        400
    );

    drop(stdin);
    let _ = child.wait();
    assert!(muse_ai::standalone::daemon::shutdown_daemon_if_running(
        &dir
    ));
    let _ = std::fs::remove_dir_all(dir);
}
