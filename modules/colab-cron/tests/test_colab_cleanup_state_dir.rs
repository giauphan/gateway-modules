use colab_cron::domain::{AccountId, ColabAccount, ColabAuthMode, GpuType};
use colab_cron::transport::colab_cli_exec::execute_script_via_colab_cli_with_bin;
use colab_cron::transport::colab_orphan_reclaim::cleanup_account_colab_sessions_in;
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

fn test_account(id: &str) -> Result<ColabAccount, Box<dyn Error>> {
    Ok(ColabAccount {
        id: AccountId::parse(id)?,
        email: Some(format!("{id}@example.com")),
        colab_profile: id.to_string(),
        auth_mode: ColabAuthMode::OAuthToken,
        access_token: Some("ya29.test-access-token".to_string()),
        refresh_token: Some("1//test-refresh".to_string()),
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

type MockUnassignServer = (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>);

fn spawn_mock_colab_unassign_server(
    expected_requests: usize,
) -> Result<MockUnassignServer, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let unassigned = Arc::new(Mutex::new(Vec::<String>::new()));
    let unassigned_bg = Arc::clone(&unassigned);

    let handle = thread::spawn(move || {
        // Each unassign performs 1 GET (XSRF) + 1 POST (unassign)
        let total_conns = expected_requests * 2;
        for _ in 0..total_conns {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");
            if method == "GET" {
                let body = ")]}'\n{\"token\":\"xsrf-ok\"}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if method == "POST" {
                if let Some(rest) = path.strip_prefix("/tun/m/unassign/") {
                    let ep = rest.split('?').next().unwrap_or("").to_string();
                    if let Ok(mut guard) = unassigned_bg.lock() {
                        guard.push(ep);
                    }
                }
                let body = "{}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        }
    });

    Ok((format!("http://{addr}"), unassigned, handle))
}

fn write_fake_colab_cli(dir: &Path, sessions_output: &str) -> Result<PathBuf, Box<dyn Error>> {
    let script_path = dir.join("fake-colab");
    let script = format!(
        r#"#!/bin/sh
CONFIG=""
CMD=""
SESS=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --config) CONFIG="$2"; shift 2 ;;
    -s) SESS="$2"; shift 2 ;;
    new|exec|sessions) CMD="$1"; shift ;;
    *) shift ;;
  esac
done
if [ "$CMD" = "new" ]; then
  printf '{{"sessions":{{"%s":{{"endpoint":"m-s-%s"}}}}}}\n' "$SESS" "$SESS" > "$CONFIG"
  exit 0
fi
if [ "$CMD" = "exec" ]; then
  echo "STARTED pid=12345 alive=True"
  exit 0
fi
if [ "$CMD" = "sessions" ]; then
  cat <<'EOF'
{sessions_output}
EOF
  exit 0
fi
exit 0
"#
    );
    fs::write(&script_path, script)?;
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))?;
    Ok(script_path)
}

#[test]
fn cleanup_protects_online_and_recently_booted_sessions_while_reclaiming_orphans_and_stale(
) -> Result<(), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_cleanup_state_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    let base_dir = dir.join("state");
    let acct = test_account("acct-live")?;

    let sessions_stdout = "\
[colab-cpu-worker-1] m-s-online-1 (CPU)
[colab-cpu-worker-2] m-s-booting-2 (CPU)
[colab-cpu-worker-3] m-s-stale-3 (CPU)
[?] m-s-orphan-99 (CPU)
";
    let fake_bin = write_fake_colab_cli(&dir, sessions_stdout)?;

    // Boot worker-2 in `base_dir` so `.booted_colab-cpu-worker-2` exists, and ensure `sessions.json`
    // tracks both worker-1 (online) and worker-2 (booting) so genuine `[?]` orphans can be reclaimed.
    let boot_out = execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &acct,
        "colab-cpu-worker-2",
        &GpuType::Cpu,
        "print('ok')",
        None,
    )?;
    assert!(boot_out.contains("STARTED"));
    fs::write(
        base_dir.join("acct-live").join("sessions.json"),
        r#"{"colab-cpu-worker-1":{"endpoint":"m-s-online-1"},"colab-cpu-worker-2":{"endpoint":"m-s-booting-2"}}"#,
    )?;

    // Expect ONLY 2 unassign calls: m-s-stale-3 (offline named) + m-s-orphan-99 ([?] orphan).
    // m-s-online-1 is online on GitHub, and m-s-booting-2 is within the 120s boot grace window.
    let (domain, unassigned, server_handle) = spawn_mock_colab_unassign_server(2)?;

    let (orphans, offline, errors) = cleanup_account_colab_sessions_in(
        &fake_bin,
        &base_dir,
        &domain,
        &acct,
        &["colab-cpu-worker-1".to_string()],
        true,
        None,
    )?;
    server_handle.join().map_err(|_| "mock server panicked")?;

    assert!(errors.is_empty(), "unexpected cleanup errors: {errors:?}");
    assert_eq!(orphans, 1);
    assert_eq!(offline, 1);

    let killed: HashSet<String> = unassigned
        .lock()
        .map_err(|_| "lock poisoned")?
        .iter()
        .cloned()
        .collect();
    assert!(killed.contains("m-s-orphan-99"));
    assert!(killed.contains("m-s-stale-3"));
    assert!(!killed.contains("m-s-online-1"));
    assert!(!killed.contains("m-s-booting-2"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cleanup_skips_blind_orphan_prune_when_sessions_json_missing_and_runners_online(
) -> Result<(), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_cleanup_upgrade_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    let base_dir = dir.join("fresh-state");
    let acct = test_account("acct-upgrade")?;

    // Without `sessions.json`, `colab sessions` lists every live runner as `[?]`.
    let sessions_stdout = "[?] m-s-legacy-live-1 (CPU)\n[?] m-s-legacy-live-2 (CPU)\n";
    let fake_bin = write_fake_colab_cli(&dir, sessions_stdout)?;

    // Expect 0 unassign calls when protected_online_names is non-empty and sessions.json is absent.
    let (orphans, offline, errors) = cleanup_account_colab_sessions_in(
        &fake_bin,
        &base_dir,
        "http://127.0.0.1:9",
        &acct,
        &["colab-cpu-worker-1".to_string()],
        true,
        None,
    )?;
    assert!(errors.is_empty(), "unexpected cleanup errors: {errors:?}");
    assert_eq!(orphans, 0);
    assert_eq!(offline, 0);

    // When NO runners are online on GitHub, `[?]` orphans ARE safely reclaimed even without sessions.json.
    let (domain, unassigned, server_handle) = spawn_mock_colab_unassign_server(2)?;
    let (orphans2, offline2, errors2) =
        cleanup_account_colab_sessions_in(&fake_bin, &base_dir, &domain, &acct, &[], true, None)?;
    server_handle.join().map_err(|_| "mock server panicked")?;
    assert!(errors2.is_empty(), "unexpected cleanup errors: {errors2:?}");
    assert_eq!(orphans2, 2);
    assert_eq!(offline2, 0);
    assert_eq!(unassigned.lock().map_err(|_| "lock poisoned")?.len(), 2);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cleanup_skips_orphan_prune_when_sessions_json_is_partial_or_stale() -> Result<(), Box<dyn Error>>
{
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_cleanup_partial_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    let base_dir = dir.join("partial-state");
    let acct = test_account("acct-partial")?;
    let acct_dir = base_dir.join("acct-partial");
    fs::create_dir_all(&acct_dir)?;

    // Case 1: `sessions.json` only knows `colab-cpu-worker-2`, while GitHub reports both
    // `colab-cpu-worker-1` and `colab-cpu-worker-2` online (`colab-cpu-worker-1` appears as `[?]`).
    fs::write(
        acct_dir.join("sessions.json"),
        r#"{"colab-cpu-worker-2":{"endpoint":"m-s-live-2"}}"#,
    )?;
    let sessions_stdout = "[colab-cpu-worker-2] m-s-live-2 (CPU)\n[?] m-s-live-1-untracked (CPU)\n";
    let fake_bin = write_fake_colab_cli(&dir, sessions_stdout)?;

    let (orphans, offline, errors) = cleanup_account_colab_sessions_in(
        &fake_bin,
        &base_dir,
        "http://127.0.0.1:9",
        &acct,
        &[
            "colab-cpu-worker-1".to_string(),
            "colab-cpu-worker-2".to_string(),
        ],
        true,
        None,
    )?;
    assert!(errors.is_empty(), "unexpected cleanup errors: {errors:?}");
    assert_eq!(orphans, 0);
    assert_eq!(offline, 0);

    // Case 2: `sessions.json` tracks `colab-cpu-worker-1`, but with a stale endpoint so
    // `colab sessions` does not list `[colab-cpu-worker-1]` and only shows `[?] m-s-reassigned`.
    fs::write(
        acct_dir.join("sessions.json"),
        r#"{"colab-cpu-worker-1":{"endpoint":"m-s-old-dead"}}"#,
    )?;
    let stale_bin = write_fake_colab_cli(&dir, "[?] m-s-reassigned-live (CPU)\n")?;
    let (orphans2, offline2, errors2) = cleanup_account_colab_sessions_in(
        &stale_bin,
        &base_dir,
        "http://127.0.0.1:9",
        &acct,
        &["colab-cpu-worker-1".to_string()],
        true,
        None,
    )?;
    assert!(errors2.is_empty(), "unexpected cleanup errors: {errors2:?}");
    assert_eq!(orphans2, 0);
    assert_eq!(offline2, 0);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
