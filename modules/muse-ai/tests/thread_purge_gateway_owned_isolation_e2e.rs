//! Unit & loopback Noise XX CVM WebSocket E2E tests for `muse-ai v0.4.2`:
//! Guarantees `purge_remote_cvm_threads_older_than`, `purge_remote_cvm_threads_over_session`,
//! and `cleanup_cycle_with_config` NEVER delete untracked customer/web CVM sessions
//! (Order AI1085 incident prevention), skip CVM dials completely when the gateway owns
//! 0 threads or on idle pooled accounts, and purge ONLY expired sessions explicitly
//! registered by the gateway or persisted in video/image job records.

use muse_ai::config::Config;
use muse_ai::museai::accounts::{MuseAccount, MuseAccountPool};
use muse_ai::museai::noise::{MuseNoiseSession, NOISE_PATTERN_XX};
use muse_ai::museai::protocol::{decode_transport_frame, encode_transport_frames};
use muse_ai::museai::threads::{
    cleanup_cycle_with_config, clear_in_memory_tracked_threads, gateway_owned_account_ids,
    gateway_owned_thread_ids, purge_remote_cvm_threads_older_than,
    purge_remote_cvm_threads_over_session, register_cleanup_account_pool,
    register_thread_with_account, save_thread_to_disk, should_purge_remote_cvm_session,
    TrackedThread,
};
use muse_ai::museai::transport::MuseWebSocket;
use muse_ai::museai::{save_image_job, save_video_job, ImageJobRecord, VideoJobRecord};
use serde_json::{json, Value};
use snow::params::NoiseParams;
use snow::Builder;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tungstenite::Message;

static GW_STATE_ENV_LOCK: Mutex<()> = Mutex::new(());

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn write_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        if value < 0x80 {
            out.push(value as u8);
            break;
        }
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
}

fn write_varint_field(field: u64, value: u64, out: &mut Vec<u8>) {
    write_varint(field << 3, out);
    write_varint(value, out);
}

fn write_bytes_field(field: u64, bytes: &[u8], out: &mut Vec<u8>) {
    write_varint((field << 3) | 2, out);
    write_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    for shift in (0..=63).step_by(7) {
        let b = *buf.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
    }
    None
}

fn parse_len_delimited_fields(input: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(tag) = read_varint(input, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 7;
        match wire {
            0 => {
                if read_varint(input, &mut pos).is_none() {
                    break;
                }
            }
            2 => {
                let Some(len) = read_varint(input, &mut pos) else {
                    break;
                };
                let end = pos.saturating_add(len as usize);
                if end > input.len() {
                    break;
                }
                out.push((field, input[pos..end].to_vec()));
                pos = end;
            }
            _ => break,
        }
    }
    out
}

fn decode_incoming_cvm_request(plain: &[u8]) -> Option<(u64, String, String, Vec<u8>)> {
    let tf = decode_transport_frame(plain).ok()?;
    let svc_fields = parse_len_delimited_fields(&tf.payload);
    let svc_frame_bytes = svc_fields.into_iter().find(|(f, _)| *f == 2)?.1;

    let mut pos = 0usize;
    let mut stream_id = 0u64;
    let mut app_req_bytes = Vec::new();
    while pos < svc_frame_bytes.len() {
        let tag = read_varint(&svc_frame_bytes, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 0) => stream_id = read_varint(&svc_frame_bytes, &mut pos)?,
            (2, 2) => {
                let len = read_varint(&svc_frame_bytes, &mut pos)? as usize;
                app_req_bytes = svc_frame_bytes.get(pos..pos + len)?.to_vec();
                pos += len;
            }
            (_, 0) => {
                read_varint(&svc_frame_bytes, &mut pos)?;
            }
            (_, 2) => {
                let len = read_varint(&svc_frame_bytes, &mut pos)? as usize;
                pos = pos.saturating_add(len);
            }
            _ => break,
        }
    }

    let mut verb = String::new();
    let mut path = String::new();
    let mut body = Vec::new();
    for (f, b) in parse_len_delimited_fields(&app_req_bytes) {
        match f {
            1 => verb = String::from_utf8_lossy(&b).to_string(),
            2 => path = String::from_utf8_lossy(&b).to_string(),
            4 => body = b,
            _ => {}
        }
    }
    Some((stream_id, verb, path, body))
}

fn encode_cvm_json_response(stream_id: u64, status: u32, json_body: &Value) -> Vec<u8> {
    let body_bytes = serde_json::to_vec(json_body).expect("serialize mock cvm json");
    let mut app_resp = Vec::new();
    write_varint_field(1, u64::from(status), &mut app_resp);
    write_bytes_field(3, &body_bytes, &mut app_resp);
    write_varint_field(4, 1, &mut app_resp);

    let mut svc_frame = Vec::new();
    write_varint_field(1, stream_id, &mut svc_frame);
    write_bytes_field(3, &app_resp, &mut svc_frame);

    let mut svc_resp = Vec::new();
    write_bytes_field(1, &svc_frame, &mut svc_resp);
    svc_resp
}

#[derive(Debug, Clone)]
struct RecordedCvmCall {
    verb: String,
    path: String,
    session_id: Option<String>,
}

fn spawn_single_noise_cvm_responder(
    sessions_payload: Value,
) -> (String, thread::JoinHandle<Vec<RecordedCvmCall>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock CVM");
    let addr = listener.local_addr().expect("local addr");
    let ws_url = format!("ws://{addr}/v1/noise");

    let handle = thread::spawn(move || {
        let mut recorded = Vec::new();
        let (stream, _) = listener.accept().expect("accept loopback CVM socket");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let mut ws = tungstenite::accept(stream).expect("accept ws");
        let params: NoiseParams = "Noise_XX_25519_AESGCM_SHA256".parse().unwrap();
        let kp = Builder::new(params).generate_keypair().unwrap();
        let mut hs = Builder::new("Noise_XX_25519_AESGCM_SHA256".parse().unwrap())
            .local_private_key(&kp.private)
            .unwrap()
            .build_responder()
            .unwrap();

        let mut buf = vec![0u8; 65535];
        let Message::Binary(m1) = ws.read().expect("read m1") else {
            panic!("expected binary m1");
        };
        let _ = hs.read_message(&m1, &mut buf).unwrap();
        let n2 = hs.write_message(&[], &mut buf).unwrap();
        ws.send(Message::Binary(buf[..n2].to_vec())).unwrap();
        let Message::Binary(m3) = ws.read().expect("read m3") else {
            panic!("expected binary m3");
        };
        let _ = hs.read_message(&m3, &mut buf).unwrap();
        let mut transport = hs.into_transport_mode().unwrap();

        while let Ok(msg) = ws.read() {
            let Message::Binary(cipher) = msg else {
                if msg.is_close() {
                    break;
                }
                continue;
            };
            let Ok(n_plain) = transport.read_message(&cipher, &mut buf) else {
                break;
            };
            let Some((stream_id, verb, path, body)) = decode_incoming_cvm_request(&buf[..n_plain])
            else {
                break;
            };
            let parsed_sid = serde_json::from_slice::<Value>(&body).ok().and_then(|v| {
                v.get("session_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
            recorded.push(RecordedCvmCall {
                verb,
                path: path.clone(),
                session_id: parsed_sid,
            });

            let resp_json = if path == "/api/session/list" {
                sessions_payload.clone()
            } else {
                json!({"ok": true})
            };
            let raw_resp = encode_cvm_json_response(stream_id, 200, &resp_json);
            for tf in encode_transport_frames(1, &raw_resp).unwrap() {
                let mut enc = vec![0u8; tf.len() + 64];
                let n_enc = transport.write_message(&tf, &mut enc).unwrap();
                if ws.send(Message::Binary(enc[..n_enc].to_vec())).is_err() {
                    break;
                }
            }
        }
        recorded
    });

    (ws_url, handle)
}

fn spawn_http_hit_counter() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind http counter");
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_cl = Arc::clone(&hits);

    thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(6);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut s, _)) => {
                    hits_cl.fetch_add(1, Ordering::SeqCst);
                    let mut req = [0u8; 1024];
                    let _ = s.read(&mut req);
                    let _ = s.write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    );
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (format!("http://{addr}"), hits)
}

#[test]
fn pure_predicate_rejects_untracked_primary_fresh_and_zero_ts_sessions() {
    let mut owned = HashSet::new();
    owned.insert("gw-owned-expired".to_string());
    owned.insert("gw-owned-fresh".to_string());

    let now = 1_800_000_000_u64;
    let ttl = 3_600_u64;

    assert!(!should_purge_remote_cvm_session(
        "customer-chat-b57d51f1-f751-4954-ba61-2ecf6876a99a",
        false,
        now - 10_000,
        now,
        ttl,
        &owned
    ));
    assert!(!should_purge_remote_cvm_session(
        "gw-owned-expired",
        true,
        now - 10_000,
        now,
        ttl,
        &owned
    ));
    assert!(!should_purge_remote_cvm_session(
        "gw-owned-fresh",
        false,
        now - 600,
        now,
        ttl,
        &owned
    ));
    assert!(!should_purge_remote_cvm_session(
        "gw-owned-expired",
        false,
        0,
        now,
        ttl,
        &owned
    ));
    assert!(should_purge_remote_cvm_session(
        "gw-owned-expired",
        false,
        now - 3_601,
        now,
        ttl,
        &owned
    ));
}

#[test]
fn loopback_noise_cvm_purge_deletes_only_gateway_owned_threads_and_skips_idle_accounts_e2e() {
    let _env_guard = GW_STATE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("muse_thread_iso_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("GW_STATE_DIR", &dir);
    clear_in_memory_tracked_threads();

    // 1. Zero gateway-owned threads -> purge_remote_cvm_threads_older_than & cleanup_cycle_with_config
    // MUST short-circuit with 0 HTTP bootstrap/WebSocket calls across all pooled accounts!
    let (owner_http_url, owner_http_hits) = spawn_http_hit_counter();
    let (idle_http_url, idle_http_hits) = spawn_http_hit_counter();

    let pool = Arc::new(MuseAccountPool::new(
        vec![
            MuseAccount {
                id: "acc-owner".to_string(),
                label: "Studio Owner Account".to_string(),
                base_url: owner_http_url.clone(),
                cookie: "hatch_sess=owner_cookie".to_string(),
                ws_url: "wss://hatch.metaaivm.com/v1/noise".to_string(),
                vm_id: String::new(),
                access_token: String::new(),
                notary_token: String::new(),
                proxy_url: None,
                enabled: true,
            },
            MuseAccount {
                id: "acc-idle-buyer".to_string(),
                label: "Idle Account With Customer Chats".to_string(),
                base_url: idle_http_url.clone(),
                cookie: "hatch_sess=idle_buyer_cookie".to_string(),
                ws_url: "wss://hatch.metaaivm.com/v1/noise".to_string(),
                vm_id: String::new(),
                access_token: String::new(),
                notary_token: String::new(),
                proxy_url: None,
                enabled: true,
            },
        ],
        2,
        120,
        300,
    ));
    register_cleanup_account_pool(&pool);

    assert!(gateway_owned_thread_ids().is_empty());
    assert_eq!(
        purge_remote_cvm_threads_older_than(
            3_600,
            &Config {
                museai_base_url: owner_http_url.clone(),
                museai_cookie: "hatch_sess=owner_cookie".to_string(),
                ..Config::default()
            }
        )
        .unwrap(),
        0
    );
    assert_eq!(cleanup_cycle_with_config(3_600, &Config::default()), (0, 0));
    assert_eq!(
        owner_http_hits.load(Ordering::SeqCst),
        0,
        "must not dial bootstrap/CVM when gateway owns 0 threads"
    );
    assert_eq!(idle_http_hits.load(Ordering::SeqCst), 0);

    // 2. Register gateway-owned threads scoped ONLY to `acc-owner` + persisted video/image jobs.
    let now = now_epoch();
    register_thread_with_account(
        "gw-tracked-fresh".to_string(),
        owner_http_url.clone(),
        Config {
            museai_thread_retention_secs: 86_400,
            ..Config::default()
        },
        Some("acc-owner".to_string()),
    );
    save_thread_to_disk(&TrackedThread {
        id: "gw-tracked-expired".to_string(),
        created_at: now - 7_200,
        base_url: owner_http_url.clone(),
        config: Config {
            museai_thread_retention_secs: 86_400,
            ..Config::default()
        },
        account_id: Some("acc-owner".to_string()),
    });
    save_video_job(&VideoJobRecord {
        job_id: "vid_iso_01".to_string(),
        thread_id: Some("gw-video-job-expired".to_string()),
        created_at: now,
        last_activity_at: now,
        status: "running".to_string(),
        ..VideoJobRecord::default()
    })
    .unwrap();
    save_thread_to_disk(&TrackedThread {
        id: "gw-video-job-expired".to_string(),
        created_at: now - 5_400,
        base_url: owner_http_url.clone(),
        config: Config {
            museai_thread_retention_secs: 86_400,
            ..Config::default()
        },
        account_id: Some("acc-owner".to_string()),
    });
    save_image_job(&ImageJobRecord {
        job_id: "img_iso_01".to_string(),
        thread_id: Some("gw-image-job-expired".to_string()),
        created_at: now,
        last_activity_at: now,
        status: "running".to_string(),
        ..ImageJobRecord::default()
    })
    .unwrap();
    save_thread_to_disk(&TrackedThread {
        id: "gw-image-job-expired".to_string(),
        created_at: now - 5_000,
        base_url: owner_http_url,
        config: Config {
            museai_thread_retention_secs: 86_400,
            ..Config::default()
        },
        account_id: Some("acc-owner".to_string()),
    });

    // Simulate process restart and verify disk hydration + account scoping.
    clear_in_memory_tracked_threads();
    let owned_ids = gateway_owned_thread_ids();
    assert!(owned_ids.contains("gw-tracked-fresh"));
    assert!(owned_ids.contains("gw-tracked-expired"));
    assert!(owned_ids.contains("gw-video-job-expired"));
    assert!(owned_ids.contains("gw-image-job-expired"));
    assert!(!owned_ids.contains("customer-web-chat-ai1085"));

    let (owned_accs, has_unscoped) = gateway_owned_account_ids();
    assert_eq!(owned_accs, HashSet::from(["acc-owner".to_string()]));
    assert!(!has_unscoped);

    // Verify cleanup_cycle_with_config ONLY contacts `acc-owner` and NEVER contacts `acc-idle-buyer`!
    let _ = cleanup_cycle_with_config(3_600, &Config::default());
    assert!(
        owner_http_hits.load(Ordering::SeqCst) >= 1,
        "owning account must be contacted during remote purge"
    );
    assert_eq!(
        idle_http_hits.load(Ordering::SeqCst),
        0,
        "idle pooled account with 0 gateway-owned threads must NEVER be contacted"
    );

    // 3. Full encrypted Noise XX CVM WebSocket E2E over `purge_remote_cvm_threads_over_session`:
    let sessions_payload = json!({
        "result": {
            "sessions": [
                {
                    "session_id": "primary-root-session",
                    "is_primary": true,
                    "updated_at": now - 12_000
                },
                {
                    "session_id": "customer-web-chat-ai1085",
                    "is_primary": false,
                    "updated_at": now - 9_000
                },
                {
                    "session_id": "another-buyer-private-thread",
                    "is_primary": false,
                    "updated_at": now - 86_400
                },
                {
                    "session_id": "gw-tracked-fresh",
                    "is_primary": false,
                    "updated_at": now - 120
                },
                {
                    "session_id": "gw-tracked-expired",
                    "is_primary": false,
                    "updated_at": now - 7_200
                },
                {
                    "session_id": "gw-video-job-expired",
                    "is_primary": false,
                    "updated_at": now - 5_400
                },
                {
                    "session_id": "gw-image-job-expired",
                    "is_primary": false,
                    "updated_at": now - 5_000
                }
            ]
        }
    });

    let (ws_url, server_handle) = spawn_single_noise_cvm_responder(sessions_payload);
    let mut ws = MuseWebSocket::connect(&ws_url, "http://127.0.0.1", "hatch_sess=e2e_cookie")
        .expect("connect loopback MuseWebSocket");
    let mut noise = MuseNoiseSession::new_initiator(NOISE_PATTERN_XX, None).unwrap();
    noise
        .perform_client_handshake(&mut ws, "notary-v042")
        .expect("complete 3-step Noise XX handshake");

    let purged_n =
        purge_remote_cvm_threads_over_session(&mut ws, &mut noise, 3_600, &owned_ids).unwrap();
    drop(ws);
    assert_eq!(purged_n, 3);

    let calls = server_handle.join().expect("join mock CVM responder");
    assert_eq!(calls[0].verb, "GET");
    assert_eq!(calls[0].path, "/api/session/list");

    let deleted_sids: Vec<String> = calls
        .iter()
        .filter(|c| c.path == "/api/session/delete")
        .filter_map(|c| c.session_id.clone())
        .collect();
    assert_eq!(
        deleted_sids,
        vec![
            "gw-tracked-expired".to_string(),
            "gw-video-job-expired".to_string(),
            "gw-image-job-expired".to_string(),
        ]
    );
    assert!(!deleted_sids.contains(&"customer-web-chat-ai1085".to_string()));
    assert!(!deleted_sids.contains(&"another-buyer-private-thread".to_string()));
    assert!(!deleted_sids.contains(&"primary-root-session".to_string()));
    assert!(!deleted_sids.contains(&"gw-tracked-fresh".to_string()));

    clear_in_memory_tracked_threads();
    let _ = std::fs::remove_dir_all(dir);
}
