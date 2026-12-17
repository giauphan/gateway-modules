//! E2E regression tests for zero-copy `x-gateway-sendfile` delegation and bounded 16 MiB
//! `stdio-stream` streaming on large (>80 MiB) stitched MP4 videos (`muse-ai v0.2.10`).

use base64::Engine as _;
use muse_ai::standalone::http_server::handle_tcp_connection;
use muse_ai::standalone::media_routes::MAX_STDIO_INLINE_MEDIA_BYTES;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("media")).expect("create media dir");
        fs::create_dir_all(dir.join("modules/muse-ai/video_jobs")).expect("create video_jobs dir");
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Creates an 80 MiB synthetic MP4 (`83,886,080` bytes; base64 would be `111.85 MB > 96 MiB` IPC limit)
/// with deterministic `ftypisom` header and tail marker bytes.
fn write_large_80mib_mp4(state_dir: &std::path::Path, job_id: &str) -> PathBuf {
    let total_size: u64 = 80 * 1024 * 1024;
    let mp4_path = state_dir.join("media").join(format!("{job_id}.mp4"));
    let mut f = File::create(&mp4_path).expect("create large mp4");
    let header = b"\x00\x00\x00\x20ftypisom\x00\x00\x02\x00isomiso2avc1mp41";
    f.write_all(header).expect("write mp4 header");
    let tail = b"MUSE_LARGE_VIDEO_TAIL_OK";
    f.seek(SeekFrom::Start(total_size - tail.len() as u64))
        .expect("seek mp4 tail");
    f.write_all(tail).expect("write mp4 tail");
    f.flush().expect("flush mp4");

    let job_json = state_dir
        .join("modules/muse-ai/video_jobs")
        .join(format!("{job_id}.json"));
    fs::write(
        &job_json,
        serde_json::to_vec(&json!({
            "job_id": job_id,
            "prompt": "60s large stitched film",
            "status": "completed",
            "video_url": format!("/muse-ai/v1/videos/{job_id}/content"),
            "created_at": 1765900000_u64,
            "updated_at": 1765900060_u64,
            "file_size_bytes": total_size,
            "width": 720,
            "height": 1280,
            "actual_duration_secs": 60.02
        }))
        .unwrap(),
    )
    .expect("write video job metadata");

    mp4_path
}

#[test]
fn large_80mib_video_supports_zero_copy_sendfile_and_bounded_fallback_over_stdio_and_http() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempTestDir::new("muse-large-video-v0210");
    let job_id = "video-large-80mib-e2e";
    let mp4_path = write_large_80mib_mp4(&tmp.0, job_id);
    let canon_mp4 = fs::canonicalize(&mp4_path).expect("canonicalize mp4");
    let total_size: u64 = 80 * 1024 * 1024;

    let bin = env!("CARGO_BIN_EXE_muse-ai");
    let mut child = Command::new(bin)
        .env("GW_STATE_DIR", &tmp.0)
        .env("MODULE_DATA_DIR", tmp.0.join("modules/muse-ai"))
        .env("MODULE_NAMESPACE", "/custom/muse-ai")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn muse-ai binary");

    let mut stdin = child.stdin.take().expect("child stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("child stdout"));

    // 1. Plain GET with X-Gateway-Sendfile-Capable: 1 -> zero-copy 200 OK (0 inline body_b64 bytes!)
    let req_sendfile = json!({
        "method": "GET",
        "path": format!("/custom/muse-ai/v1/videos/{job_id}/content"),
        "headers": [["X-Gateway-Sendfile-Capable", "1"]],
        "body": ""
    });
    writeln!(stdin, "{req_sendfile}").expect("write sendfile req");
    stdin.flush().expect("flush stdin");

    let mut line1 = String::new();
    reader.read_line(&mut line1).expect("read sendfile resp");
    assert!(
        line1.len() < 4096,
        "sendfile IPC frame must be tiny (<4 KiB), got {} bytes",
        line1.len()
    );
    let resp1: Value = serde_json::from_str(&line1).expect("parse resp1");
    assert_eq!(resp1["status"], 200);
    assert_eq!(
        resp1["headers"]["content-length"].as_str(),
        Some("83886080")
    );
    assert_eq!(
        resp1["headers"]["x-gateway-sendfile"].as_str(),
        canon_mp4.to_str()
    );
    assert_eq!(resp1["body_b64"].as_str().unwrap_or(""), "");

    // 2. Tail Range GET with X-Gateway-Sendfile-Capable: 1 -> zero-copy 206 Partial Content
    let tail_start = total_size - 24;
    let tail_end = total_size - 1;
    let req_range = json!({
        "method": "GET",
        "path": format!("/custom/muse-ai/v1/videos/{job_id}/content"),
        "headers": [
            ["X-Gateway-Sendfile-Capable", "1"],
            ["Range", format!("bytes={tail_start}-{tail_end}")]
        ],
        "body": ""
    });
    writeln!(stdin, "{req_range}").expect("write range req");
    stdin.flush().expect("flush stdin");

    let mut line2 = String::new();
    reader.read_line(&mut line2).expect("read range resp");
    let resp2: Value = serde_json::from_str(&line2).expect("parse resp2");
    assert_eq!(resp2["status"], 206);
    assert_eq!(resp2["headers"]["content-length"].as_str(), Some("24"));
    assert_eq!(
        resp2["headers"]["content-range"].as_str(),
        Some(format!("bytes {tail_start}-{tail_end}/{total_size}").as_str())
    );
    assert_eq!(
        resp2["headers"]["x-gateway-sendfile-range"].as_str(),
        Some(format!("{tail_start}-{tail_end}").as_str())
    );
    assert_eq!(resp2["body_b64"].as_str().unwrap_or(""), "");

    // 3. Legacy caller WITHOUT X-Gateway-Sendfile-Capable -> bounded 16 MiB 206 window (never >96 MiB!)
    let req_legacy = json!({
        "method": "GET",
        "path": format!("/custom/muse-ai/v1/videos/{job_id}/content"),
        "headers": [],
        "body": ""
    });
    writeln!(stdin, "{req_legacy}").expect("write legacy req");
    stdin.flush().expect("flush stdin");

    let mut line3 = String::new();
    reader.read_line(&mut line3).expect("read legacy resp");
    assert!(
        line3.len() < 32 * 1024 * 1024,
        "legacy fallback stdout frame must stay well under 96 MiB limit"
    );
    let resp3: Value = serde_json::from_str(&line3).expect("parse resp3");
    assert_eq!(resp3["status"], 206);
    assert_eq!(
        resp3["headers"]["content-length"].as_str(),
        Some(MAX_STDIO_INLINE_MEDIA_BYTES.to_string().as_str())
    );
    let raw_window = base64::engine::general_purpose::STANDARD
        .decode(resp3["body_b64"].as_str().expect("body_b64"))
        .expect("decode window");
    assert_eq!(raw_window.len() as u64, MAX_STDIO_INLINE_MEDIA_BYTES);
    assert_eq!(&raw_window[4..12], b"ftypisom");

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();

    // 4. Direct local-http TCP streaming of the full 80 MiB MP4 (zero x-gateway-sendfile header leak!)
    std::env::set_var("GW_STATE_DIR", &tmp.0);
    std::env::set_var("MODULE_DATA_DIR", tmp.0.join("modules/muse-ai"));
    let svc = Arc::new(MuseStandaloneService::new(tmp.0.join("modules/muse-ai")).expect("service"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let addr = listener.local_addr().expect("local_addr");
    let svc_bg = Arc::clone(&svc);
    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        handle_tcp_connection(&mut stream, &svc_bg).expect("handle tcp");
    });

    let mut client = TcpStream::connect(addr).expect("connect");
    write!(
        client,
        "GET /custom/muse-ai/v1/videos/{job_id}/content HTTP/1.1\r\nHost: localhost\r\nX-Gateway-Sendfile: /etc/passwd\r\nConnection: close\r\n\r\n"
    )
    .expect("send http get");
    client.flush().expect("flush http");

    let mut buf_reader = BufReader::new(client);
    let mut head_lines = String::new();
    loop {
        let mut l = String::new();
        buf_reader.read_line(&mut l).expect("read header line");
        if l == "\r\n" || l.is_empty() {
            break;
        }
        head_lines.push_str(&l);
    }
    assert!(head_lines.starts_with("HTTP/1.1 200 OK"));
    assert!(
        !head_lines
            .to_ascii_lowercase()
            .contains("x-gateway-sendfile"),
        "internal x-gateway-sendfile header must never leak to HTTP clients"
    );

    let mut head_sample = [0u8; 32];
    buf_reader
        .read_exact(&mut head_sample)
        .expect("read head sample");
    assert_eq!(&head_sample[4..12], b"ftypisom");

    // Drain remainder and verify exact 80 MiB payload length & tail marker
    let mut total_read = 32_u64;
    let mut rolling_tail = Vec::new();
    let mut chunk = vec![0u8; 256 * 1024];
    loop {
        let n = buf_reader.read(&mut chunk).expect("drain mp4 stream");
        if n == 0 {
            break;
        }
        total_read += n as u64;
        rolling_tail.extend_from_slice(&chunk[..n]);
        if rolling_tail.len() > 64 {
            let drain_count = rolling_tail.len() - 64;
            rolling_tail.drain(..drain_count);
        }
    }
    srv.join().expect("join server");
    assert_eq!(total_read, total_size);
    assert!(rolling_tail.ends_with(b"MUSE_LARGE_VIDEO_TAIL_OK"));
}
