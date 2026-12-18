use colab_cron::domain::{AccountId, ColabAccount, ColabAuthMode, DomainError, GpuType};
use colab_cron::ports::{
    ClockPort, ColabApiPort, ColabRuntimeInfo, ColabSessionPulseOutcome, GitHubActionsPort,
    GitHubActionsRunnerInfo, GitHubRegistrationToken, NoopDispatcher,
};
use colab_cron::service::gh_runner_ops::GitHubRunnerSpec;
use colab_cron::service::gh_runner_targets::SaveRunnerTargetInput;
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::colab_cli_exec::{
    execute_script_via_colab_cli_with_bin, read_tracked_account_sessions_in,
};
use colab_cron::transport::colab_hosted_runners::{
    execute_shared_runner_via_colab_cli_with_bin, MAX_CPU_RUNNERS_PER_COLAB_VM,
};
use colab_cron::transport::colab_orphan_reclaim::cleanup_account_colab_sessions_in;
use colab_cron::transport::colab_session_keepalive::pulse_account_colab_sessions_in;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct MutableClock(Arc<AtomicU64>);

impl ClockPort for MutableClock {
    fn now_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn make_temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_v1183_{label}_{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn make_account(id: &str) -> Result<ColabAccount, Box<dyn Error>> {
    Ok(ColabAccount {
        id: AccountId::parse(id)?,
        email: Some(format!("{id}@gmail.com")),
        colab_profile: id.to_string(),
        auth_mode: ColabAuthMode::OAuthToken,
        access_token: Some(format!("ya29.{id}")),
        refresh_token: Some(format!("1//refresh-{id}")),
        subscription_tier: "free".to_string(),
        preferred_gpu: GpuType::Cpu,
        high_ram: false,
        background_execution: false,
        compute_units: None,
        active_gpu_sessions: 0,
        active_gpu_runtime_names: Vec::new(),
        enabled: true,
        cooldown_until: None,
        active_runtime_names: Vec::new(),
        last_verified_at: Some(1_760_000_000),
        created_at: 1_760_000_000,
        updated_at: 1_760_000_000,
    })
}

fn make_gh_runner(id: u64, name: &str, status: &str, busy: bool) -> GitHubActionsRunnerInfo {
    GitHubActionsRunnerInfo {
        id,
        name: name.to_string(),
        os: "Linux".to_string(),
        status: status.to_string(),
        busy,
        labels: vec!["colab".to_string()],
    }
}

fn spawn_mock_keepalive_server(
    listener: TcpListener,
    proxy_base: String,
) -> std::thread::JoinHandle<Vec<(String, String)>> {
    std::thread::spawn(move || -> Vec<(String, String)> {
        let mut received = Vec::new();
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("").to_string();
            received.push((first.clone(), req.to_ascii_lowercase()));

            let body = if first.contains("/tun/m/assignments") {
                format!(
                    ")]}}'\n{}",
                    json!({
                        "assignments": [{
                            "endpoint": "m-s-live-1",
                            "variant": 0,
                            "runtimeProxyInfo": {
                                "url": proxy_base,
                                "token": "fresh-proxy-jwt-123",
                                "tokenExpiresInSeconds": 3600
                            }
                        }]
                    })
                )
            } else if first.contains("/api/kernels") {
                "[]".to_string()
            } else {
                "{}".to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        received
    })
}

#[test]
fn v1183_native_tunnel_and_proxy_keepalive_pulses_live_sessions_and_prunes_vanished_endpoints(
) -> Result<(), Box<dyn Error>> {
    let root = make_temp_dir("native_pulse")?;
    let base_dir = root.join("cli-state");
    let acct_home = base_dir.join("acct-1");
    fs::create_dir_all(&acct_home)?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let initial_sessions = json!({
        "colab-video-ci-1": {
            "name": "colab-video-ci-1",
            "endpoint": "m-s-live-1",
            "url": format!("{base_url}/stale-proxy"),
            "token": "stale-proxy-tok"
        },
        "colab-video-ci-2": {
            "name": "colab-video-ci-2",
            "endpoint": "m-s-pruned-2",
            "url": format!("{base_url}/dead-proxy"),
            "token": "dead-proxy-tok"
        }
    });
    fs::write(
        acct_home.join("sessions.json"),
        serde_json::to_vec_pretty(&initial_sessions)?,
    )?;
    fs::write(
        acct_home.join(".hosted_runners.json"),
        serde_json::to_vec_pretty(&json!({
            "colab-video-ci-1": ["colab-video-ci-1", "colab-cpu-worker-12"],
            "colab-video-ci-2": ["colab-video-ci-2", "colab-cpu-worker-13"]
        }))?,
    )?;
    fs::write(acct_home.join(".booted_colab-video-ci-2"), "1760000000")?;

    let server = spawn_mock_keepalive_server(listener, base_url.clone());
    let acct = make_account("acct-1")?;
    let outcome =
        pulse_account_colab_sessions_in(&base_dir, &base_url, &acct, Some(("cid", "csec")))?;
    let calls = server.join().map_err(|_| "mock server panicked")?;

    assert_eq!(outcome.sessions_pulsed, 1);
    assert_eq!(outcome.vanished_pruned, 1);
    assert_eq!(calls.len(), 4);
    assert!(calls[0].0.contains("GET /tun/m/assignments?authuser=0"));
    assert!(calls[1]
        .0
        .contains("GET /tun/m/m-s-live-1/keep-alive/?authuser=0"));
    assert!(calls[1].1.contains("x-colab-tunnel: google"));
    assert!(calls[2].0.contains("GET /api/kernels"));
    assert!(calls[2]
        .1
        .contains("x-colab-runtime-proxy-token: fresh-proxy-jwt-123"));
    assert!(calls[3].0.contains("GET /api/status"));

    let updated_sessions: Value =
        serde_json::from_str(&fs::read_to_string(acct_home.join("sessions.json"))?)?;
    assert!(updated_sessions.get("colab-video-ci-1").is_some());
    assert!(updated_sessions.get("colab-video-ci-2").is_none());
    assert!(!acct_home.join(".booted_colab-video-ci-2").exists());
    assert_eq!(
        read_tracked_account_sessions_in(&base_dir, &acct),
        Some(vec![
            "colab-video-ci-1".to_string(),
            "colab-cpu-worker-12".to_string()
        ])
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

struct PulseVanishColabApi {
    live: Mutex<HashMap<String, Vec<String>>>,
    vanish_on_pulse: AtomicBool,
    cap: usize,
}

impl ColabApiPort for PulseVanishColabApi {
    fn list_runtimes(&self, _account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        Ok(Vec::new())
    }

    fn create_runtime(
        &self,
        _account: &ColabAccount,
        _gpu: &GpuType,
        _request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        Err(DomainError::Dispatch("unused".to_string()))
    }

    fn delete_runtime(
        &self,
        _account: &ColabAccount,
        _runtime_name: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    fn check_auth_status(&self, _account: &ColabAccount) -> Result<String, DomainError> {
        Ok("ok".to_string())
    }

    fn execute_script_on_session(
        &self,
        account: &ColabAccount,
        session_name: &str,
        _gpu: &GpuType,
        _python_script: &str,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<String, DomainError> {
        let mut guard = self
            .live
            .lock()
            .map_err(|_| DomainError::Storage("poisoned".to_string()))?;
        let vec = guard.entry(account.id.as_str().to_string()).or_default();
        if !vec.iter().any(|s| s == session_name) && vec.len() >= self.cap {
            return Err(DomainError::Dispatch(
                "[colab] Allocation refused (precondition failed). HTTP 412".to_string(),
            ));
        }
        if !vec.iter().any(|s| s == session_name) {
            vec.push(session_name.to_string());
        }
        Ok(format!("booted:{session_name}"))
    }

    fn read_tracked_sessions(&self, account: &ColabAccount) -> Option<Vec<String>> {
        self.live
            .lock()
            .ok()
            .and_then(|g| g.get(account.id.as_str()).cloned())
    }

    fn pulse_tracked_sessions(
        &self,
        account: &ColabAccount,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<ColabSessionPulseOutcome, DomainError> {
        let mut guard = self
            .live
            .lock()
            .map_err(|_| DomainError::Storage("poisoned".to_string()))?;
        let vec = guard.entry(account.id.as_str().to_string()).or_default();
        if self.vanish_on_pulse.load(Ordering::SeqCst) && !vec.is_empty() {
            vec.clear();
            return Ok(ColabSessionPulseOutcome {
                sessions_pulsed: 0,
                vanished_pruned: 1,
            });
        }
        Ok(ColabSessionPulseOutcome {
            sessions_pulsed: vec.len(),
            vanished_pruned: 0,
        })
    }
}

struct ConfigurableGitHubApi {
    runners: Mutex<Vec<GitHubActionsRunnerInfo>>,
}

impl GitHubActionsPort for ConfigurableGitHubApi {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Ok(GitHubRegistrationToken {
            token: "AREG_V1183_TOK".to_string(),
            expires_at: "2026-12-31T23:59:59Z".to_string(),
        })
    }

    fn list_repo_runners(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        Ok(self
            .runners
            .lock()
            .map_err(|_| DomainError::Storage("poisoned".to_string()))?
            .clone())
    }
}

#[test]
fn v1183_tick_session_pulse_clears_412_cooldown_when_session_vanishes_and_formats_post_heal_counts(
) -> Result<(), Box<dyn Error>> {
    let dir = make_temp_dir("tick_pulse_cooldown")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let now = Arc::new(AtomicU64::new(1_760_000_000));
    let colab_api = Arc::new(PulseVanishColabApi {
        live: Mutex::new(HashMap::new()),
        vanish_on_pulse: AtomicBool::new(false),
        cap: 1,
    });
    let gh_api = Arc::new(ConfigurableGitHubApi {
        runners: Mutex::new(vec![
            make_gh_runner(1, "colab-cpu-worker-1", "online", false),
            make_gh_runner(2, "colab-cpu-worker-2", "offline", true),
        ]),
    });

    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(MutableClock(Arc::clone(&now))),
    )?
    .with_colab_api(Arc::clone(&colab_api) as Arc<dyn ColabApiPort>)
    .with_github_actions(Arc::clone(&gh_api) as Arc<dyn GitHubActionsPort>);

    svc.set_secret("GITHUB_TOKEN", "ghp_v1183_pat")?;
    svc.upsert_colab_account(make_account("acct-1")?)?;
    svc.upsert_saved_runner_target(&SaveRunnerTargetInput {
        id: None,
        repo_full_name: "giauphan-kingking".to_string(),
        runner_name: "colab-cpu-worker".to_string(),
        labels: vec!["self-hosted".to_string(), "colab".to_string()],
        gpu: GpuType::Cpu,
        count: 4,
        account_id: Some("acct-1".to_string()),
        ephemeral: false,
        github_secret_name: "GITHUB_TOKEN".to_string(),
        registration_token: None,
        keep_alive: Some(true),
        check_interval_secs: Some(60),
    })?;

    let rep1 = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(rep1.healed_runners, 1);
    assert_eq!(
        colab_api.read_tracked_sessions(&make_account("acct-1")?),
        Some(vec!["colab-cpu-worker-3".to_string()])
    );

    let msg = svc.list_saved_runner_targets()?[0]
        .last_heal_message
        .clone()
        .unwrap_or_default();
    assert!(msg.contains("Healed 1 runner(s) (1 -> 2/4 online/booting)"));
    assert!(msg.contains("HTTP 412"));

    assert!(svc.list_colab_accounts()?[0].cooldown_until.is_some());
    colab_api.vanish_on_pulse.store(true, Ordering::SeqCst);
    now.fetch_add(65, Ordering::SeqCst);
    svc.tick()?;
    assert_eq!(
        colab_api.read_tracked_sessions(&make_account("acct-1")?),
        Some(vec!["colab-cpu-worker-3".to_string()])
    );

    if let Ok(mut r) = gh_api.runners.lock() {
        r.push(make_gh_runner(
            3,
            "colab-cpu-worker-2-r84920",
            "online",
            false,
        ));
        r.push(make_gh_runner(4, "colab-cpu-worker-3", "online", false));
        r.push(make_gh_runner(5, "colab-cpu-worker-4", "online", false));
    }
    let rep_healthy = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(rep_healthy.healed_runners, 0);
    assert_eq!(
        svc.list_saved_runner_targets()?[0]
            .last_heal_message
            .as_deref(),
        Some("Healthy (4/4 online)")
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
fn write_fake_multiplex_colab_cli(path: &Path) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
cfg=""
sub=""
sess=""
while [ $# -gt 0 ]; do
  case "$1" in
    --config) cfg="$2"; shift 2 ;;
    new|exec|sessions) sub="$1"; shift ;;
    -s) sess="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$sub" = "new" ]; then
  if [ -f "$cfg" ] && grep -q '"endpoint"' "$cfg"; then
    echo "[colab] Allocation refused (precondition failed). HTTP 412" >&2
    exit 1
  fi
  printf '{"%s":{"name":"%s","endpoint":"m-s-vm1","accelerator":"NONE","variant":"DEFAULT"}}' "$sess" "$sess" > "$cfg"
  echo "Created $sess"
  exit 0
fi
if [ "$sub" = "exec" ]; then
  if [ -f "$cfg" ] && grep -q "\"$sess\"" "$cfg"; then
    echo "STARTED runner on $sess"
    exit 0
  fi
  echo "[colab] Session '$sess' not found." >&2
  exit 1
fi
if [ "$sub" = "sessions" ]; then
  echo "[colab-cpu-worker-1] m-s-vm1 | Hardware: CPU | Shape: Standard | Variant: DEFAULT"
  exit 0
fi
exit 1
"#;
    fs::write(path, script)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn v1183_shared_vm_multiplexes_up_to_4_cpu_runners_per_vm_and_protects_host_during_cleanup(
) -> Result<(), Box<dyn Error>> {
    let root = make_temp_dir("shared_vm_4x")?;
    let base_dir = root.join("cli-state");
    let fake_bin = root.join("fake-colab");
    write_fake_multiplex_colab_cli(&fake_bin)?;

    let acct = make_account("acct-free-1")?;
    let r1 = execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &acct,
        "colab-cpu-worker-1",
        &GpuType::Cpu,
        "print(1)",
        Some(("cid", "csec")),
    )?;
    assert!(r1.contains("STARTED"));
    assert!(execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &acct,
        "colab-cpu-worker-2",
        &GpuType::Cpu,
        "print(2)",
        Some(("cid", "csec")),
    )
    .is_err());

    assert_eq!(MAX_CPU_RUNNERS_PER_COLAB_VM, 4);
    for slot in [
        "colab-cpu-worker-2",
        "colab-cpu-worker-3",
        "colab-cpu-worker-4",
    ] {
        let shared = execute_shared_runner_via_colab_cli_with_bin(
            &fake_bin,
            &base_dir,
            &acct,
            slot,
            &GpuType::Cpu,
            "print('guest')",
            Some(("cid", "csec")),
        )?;
        assert!(shared
            .as_deref()
            .is_some_and(|s| s.starts_with("shared:colab-cpu-worker-1:")));
    }
    assert_eq!(
        execute_shared_runner_via_colab_cli_with_bin(
            &fake_bin,
            &base_dir,
            &acct,
            "colab-cpu-worker-5",
            &GpuType::Cpu,
            "print('fifth')",
            Some(("cid", "csec")),
        )?,
        None
    );

    assert_eq!(
        read_tracked_account_sessions_in(&base_dir, &acct),
        Some(vec![
            "colab-cpu-worker-1".to_string(),
            "colab-cpu-worker-2".to_string(),
            "colab-cpu-worker-3".to_string(),
            "colab-cpu-worker-4".to_string(),
        ])
    );

    let acct_home = base_dir.join("acct-free-1");
    for idx in 1..=4 {
        fs::write(
            acct_home.join(format!(".booted_colab-cpu-worker-{idx}")),
            "1700000000",
        )?;
    }
    let (orphans, offline, errors) = cleanup_account_colab_sessions_in(
        &fake_bin,
        &base_dir,
        "http://127.0.0.1:9",
        &acct,
        &["colab-cpu-worker-3".to_string()],
        true,
        Some(("cid", "csec")),
    )?;
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(orphans, 0);
    assert_eq!(offline, 0);
    assert_eq!(
        read_tracked_account_sessions_in(&base_dir, &acct),
        Some(vec!["colab-cpu-worker-3".to_string()])
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn v1183_runner_bundle_isolates_runner_dir_caches_tarball_and_includes_busy_fallback(
) -> Result<(), Box<dyn Error>> {
    let dir = make_temp_dir("templates_v1183")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(MutableClock(Arc::new(AtomicU64::new(1_760_000_000)))),
    )?;
    let bundle = svc.generate_github_runner_bundle(&GitHubRunnerSpec {
        repo_full_name: "giauphan/my-video-agent".to_string(),
        runner_name: "colab-video-ci-2".to_string(),
        labels: vec!["self-hosted".to_string(), "colab".to_string()],
        ephemeral: false,
        gpu: GpuType::Cpu,
        account_id: None,
        github_secret_name: "GITHUB_TOKEN".to_string(),
        registration_token: Some("ATOK_123".to_string()),
    })?;
    assert!(bundle
        .runner_script
        .contains("RUNNER_DIR=\"${RUNNER_DIR:-${RUNNER_ROOT}/colab-video-ci-2}\""));
    assert!(bundle
        .runner_script
        .contains("CACHE_DIR=\"${RUNNER_ROOT}/.cache\""));
    assert!(bundle
        .runner_script
        .contains("rm -f .runner .credentials .credentials_rsaparams"));
    assert!(bundle
        .runner_script
        .contains("FALLBACK_NAME=\"colab-video-ci-2-r$(date +%s | tail -c 6)\""));
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
