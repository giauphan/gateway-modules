use colab_cron::domain::{AccountId, ColabAccount, ColabAuthMode, GpuType};
use colab_cron::transport::colab_cli_exec::execute_script_via_colab_cli_with_bin;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn make_test_account(id: &str) -> Result<ColabAccount, Box<dyn Error>> {
    Ok(ColabAccount {
        id: AccountId::parse(id)?,
        email: Some(format!("{id}@example.com")),
        colab_profile: id.to_string(),
        auth_mode: ColabAuthMode::OAuthToken,
        access_token: Some("ya29.test-access-token".to_string()),
        refresh_token: Some("1//test-refresh-token".to_string()),
        preferred_gpu: GpuType::Cpu,
        subscription_tier: "free".to_string(),
        compute_units: None,
        high_ram: false,
        background_execution: false,
        enabled: true,
        active_runtime_names: Vec::new(),
        active_gpu_runtime_names: Vec::new(),
        active_gpu_sessions: 0,
        cooldown_until: None,
        last_verified_at: None,
        created_at: 1_760_000_000,
        updated_at: 1_760_000_000,
    })
}

fn make_temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_cli_exec_{label}_{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[cfg(unix)]
#[test]
fn colab_cli_creates_fresh_session_reuses_live_session_and_cleans_boot_script(
) -> Result<(), Box<dyn Error>> {
    let root = make_temp_dir("fresh_and_reuse")?;
    let log_file = root.join("invocations.log");
    let fake_bin = root.join("fake-colab");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "{log}"
cfg=""
sub=""
sess=""
while [ $# -gt 0 ]; do
  case "$1" in
    --config) cfg="$2"; shift 2 ;;
    new|exec) sub="$1"; shift ;;
    -s) sess="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$sub" = "new" ]; then
  printf '{{"sessions":{{"%s":{{"endpoint":"m-s-mock"}}}}}}' "$sess" > "$cfg"
  echo "Created $sess"
  exit 0
fi
if [ "$sub" = "exec" ]; then
  echo "STARTED pid=1234 alive=True"
  exit 0
fi
exit 1
"#,
        log = log_file.display()
    );
    write_executable(&fake_bin, &script)?;

    let account = make_test_account("acct-reuse")?;
    let base_dir = root.join("cli-homes");

    // 1. First launch: no sessions.json yet -> calls `new` (CPU: no --gpu) then `exec`
    let first = execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &account,
        "colab-cpu-worker-1",
        &GpuType::Cpu,
        "print('boot1')",
        Some(("test-client-id", "test-client-secret")),
    )?;
    assert_eq!(first, "STARTED pid=1234 alive=True");

    // Verify token.json written and temp boot_*.py cleaned up
    let acct_home = base_dir.join("acct-reuse");
    assert!(acct_home.join(".config/colab-cli/token.json").is_file());
    let leftover_boots: Vec<_> = fs::read_dir(&acct_home)?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("boot_"))
        .collect();
    assert!(
        leftover_boots.is_empty(),
        "temp boot script must be deleted"
    );

    // 2. Second launch: sessions.json now has colab-cpu-worker-1 -> skips `new`, reuses via `exec`
    let second = execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &account,
        "colab-cpu-worker-1",
        &GpuType::Cpu,
        "print('boot2')",
        Some(("test-client-id", "test-client-secret")),
    )?;
    assert_eq!(second, "reused:STARTED pid=1234 alive=True");

    let invocations = fs::read_to_string(&log_file)?;
    let lines: Vec<&str> = invocations.lines().collect();
    assert_eq!(lines.len(), 3, "expected [new, exec, exec], got: {lines:?}");
    assert!(lines[0].contains(" new -s colab-cpu-worker-1"));
    assert!(!lines[0].contains("--gpu"), "CPU must omit --gpu flag");
    assert!(lines[1].contains(" exec -s colab-cpu-worker-1"));
    assert!(lines[2].contains(" exec -s colab-cpu-worker-1"));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn colab_cli_falls_back_to_new_when_cached_session_is_pruned() -> Result<(), Box<dyn Error>> {
    let root = make_temp_dir("stale_fallback")?;
    let log_file = root.join("invocations.log");
    let marker_file = root.join("exec_failed_once");
    let fake_bin = root.join("fake-colab");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "{log}"
sub=""
while [ $# -gt 0 ]; do
  case "$1" in
    new|exec) sub="$1"; shift ;;
    *) shift ;;
  esac
done
if [ "$sub" = "exec" ] && [ ! -f "{marker}" ]; then
  touch "{marker}"
  echo "Session not found (404)" >&2
  exit 1
fi
echo "RECREATED pid=5678 alive=True"
exit 0
"#,
        log = log_file.display(),
        marker = marker_file.display()
    );
    write_executable(&fake_bin, &script)?;

    let account = make_test_account("acct-stale")?;
    let base_dir = root.join("cli-homes");
    let acct_home = base_dir.join("acct-stale");
    fs::create_dir_all(&acct_home)?;
    // Pre-seed stale session in sessions.json
    fs::write(
        acct_home.join("sessions.json"),
        r#"{"sessions":{"colab-gpu-1":{"endpoint":"m-s-pruned"}}}"#,
    )?;

    let out = execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &account,
        "colab-gpu-1",
        &GpuType::T4,
        "print('boot-gpu')",
        None,
    )?;
    assert_eq!(out, "RECREATED pid=5678 alive=True");

    let invocations = fs::read_to_string(&log_file)?;
    let lines: Vec<&str> = invocations.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected [exec(404), new(--gpu T4), exec(ok)], got: {lines:?}"
    );
    assert!(lines[0].contains(" exec -s colab-gpu-1"));
    assert!(lines[1].contains(" new -s colab-gpu-1 --gpu T4"));
    assert!(lines[2].contains(" exec -s colab-gpu-1"));

    // Temp boot script must still be cleaned up
    let leftover_boots: Vec<_> = fs::read_dir(&acct_home)?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("boot_"))
        .collect();
    assert!(leftover_boots.is_empty());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn orphan_parser_only_extracts_untracked_sessions_and_unassigns_via_xsrf(
) -> Result<(), Box<dyn Error>> {
    use colab_cron::transport::colab_orphan_reclaim::{
        parse_orphan_endpoints_from_sessions_output, unassign_colab_endpoint_at,
    };
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    let sample = "
[colab-cpu-worker-1] m-s-use1c1-2ru209uz6pqtk | Hardware: CPU | Shape: Standard | Variant: DEFAULT
[?] m-s-use4a12-19ae0v31a8z1p | Hardware: CPU | Shape: Standard | Variant: DEFAULT
[?] m-s-usw1c1-xz1uzohb7lrj | Hardware: CPU | Shape: Standard | Variant: DEFAULT
[colab-cpu-worker-2] m-s-usc1a12-h1frby22b7sv | Hardware: CPU | Shape: Standard | Variant: DEFAULT
";
    let orphans = parse_orphan_endpoints_from_sessions_output(sample);
    assert_eq!(
        orphans,
        vec![
            "m-s-use4a12-19ae0v31a8z1p".to_string(),
            "m-s-usw1c1-xz1uzohb7lrj".to_string()
        ]
    );

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let handle = std::thread::spawn(move || -> Result<Vec<String>, String> {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).map_err(|e| e.to_string())?;
            let mut has_xsrf = false;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).map_err(|e| e.to_string())?;
                if h.trim().is_empty() {
                    break;
                }
                if h.to_ascii_lowercase().starts_with("x-goog-colab-token:")
                    && h.contains("xsrf-tok-999")
                {
                    has_xsrf = true;
                }
            }
            if req_line.starts_with("GET ") {
                seen.push(req_line.trim().to_string());
                let body = ")]}'\n{\"token\":\"xsrf-tok-999\"}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream
                    .write_all(resp.as_bytes())
                    .map_err(|e| e.to_string())?;
            } else if req_line.starts_with("POST ") {
                if !has_xsrf {
                    return Err("missing X-Goog-Colab-Token on POST".to_string());
                }
                seen.push(req_line.trim().to_string());
                let body = "{}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream
                    .write_all(resp.as_bytes())
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(seen)
    });

    unassign_colab_endpoint_at(
        &format!("http://127.0.0.1:{port}"),
        "ya29.mock-bearer",
        "m-s-use4a12-19ae0v31a8z1p",
    )?;
    let seen = handle
        .join()
        .map_err(|_| "mock server panicked")?
        .map_err(|e| format!("mock server error: {e}"))?;
    assert_eq!(seen.len(), 2);
    assert!(seen[0].contains("GET /tun/m/unassign/m-s-use4a12-19ae0v31a8z1p?authuser=0"));
    assert!(seen[1].contains("POST /tun/m/unassign/m-s-use4a12-19ae0v31a8z1p?authuser=0"));
    Ok(())
}

#[test]
fn orphan_reclaimer_refreshes_expired_oauth_token() -> Result<(), Box<dyn Error>> {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    let tok_listener = TcpListener::bind("127.0.0.1:0")?;
    let tok_port = tok_listener.local_addr()?.port();
    let tok_handle = std::thread::spawn(move || -> Result<(), String> {
        let (mut stream, _) = tok_listener.accept().map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).map_err(|e| e.to_string())?;
            if h.trim().is_empty() {
                break;
            }
        }
        let body = r#"{"access_token":"ya29.fresh-refreshed-token","expires_in":3600}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(resp.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(())
    });
    let fresh = colab_cron::transport::colab_orphan_reclaim::refresh_oauth_token_at(
        &format!("http://127.0.0.1:{tok_port}/token"),
        "cid-1",
        "csec-1",
        "1//refresh-1",
    )?;
    assert_eq!(fresh, "ya29.fresh-refreshed-token");
    tok_handle
        .join()
        .map_err(|_| "token mock panicked")?
        .map_err(|e| format!("token mock error: {e}"))?;
    Ok(())
}
