use colab_cron::domain::{
    AccountId, ColabAccount, ColabAuthMode, DomainError, GpuType, REGISTRATION_TOKEN_FRESH_TTL_SECS,
};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{
    ClockPort, ColabApiPort, ColabRuntimeInfo, GitHubActionsPort, GitHubActionsRunnerInfo,
    GitHubRegistrationToken, NoopDispatcher,
};
use colab_cron::service::gh_runner_targets::SaveRunnerTargetInput;
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::colab_cli_auth::clean_colab_cli_error_detail;
use colab_cron::transport::colab_cli_exec::{
    execute_script_via_colab_cli_with_bin, read_tracked_account_sessions_in,
};
use colab_cron::transport::colab_orphan_reclaim::cleanup_account_colab_sessions_in;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct MutableClock(Arc<AtomicU64>);

impl ClockPort for MutableClock {
    fn now_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct RecordingColabApi {
    boots: Arc<Mutex<Vec<(String, String)>>>,
}

impl ColabApiPort for RecordingColabApi {
    fn list_runtimes(&self, _account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        Ok(Vec::new())
    }

    fn create_runtime(
        &self,
        _account: &ColabAccount,
        _gpu: &GpuType,
        _request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        Err(DomainError::Dispatch("unused in test".to_string()))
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
        if let Ok(mut guard) = self.boots.lock() {
            guard.push((account.id.as_str().to_string(), session_name.to_string()));
        }
        Ok(format!("booted:{session_name}"))
    }
}

struct ExhaustedColabApi;

impl ColabApiPort for ExhaustedColabApi {
    fn list_runtimes(&self, _account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        Ok(Vec::new())
    }

    fn create_runtime(
        &self,
        _account: &ColabAccount,
        _gpu: &GpuType,
        _request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        Err(DomainError::Dispatch("skip v1beta".to_string()))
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
        _account: &ColabAccount,
        session_name: &str,
        _gpu: &GpuType,
        _python_script: &str,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<String, DomainError> {
        Err(DomainError::Dispatch(format!(
            "colab new -s {session_name} failed: Warning: Could not read the OAuth token from the OS keyring (No recommended backend). [colab] Allocation refused (precondition failed)."
        )))
    }
}

struct MockGitHubApi {
    fresh_token: String,
    online_runners: Vec<String>,
}

impl GitHubActionsPort for MockGitHubApi {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Ok(GitHubRegistrationToken {
            token: self.fresh_token.clone(),
            expires_at: "2026-12-31T00:00:00Z".to_string(),
        })
    }

    fn list_repo_runners(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        Ok(self
            .online_runners
            .iter()
            .enumerate()
            .map(|(idx, name)| GitHubActionsRunnerInfo {
                id: u64::try_from(idx).unwrap_or(0) + 1,
                name: name.clone(),
                os: "Linux".to_string(),
                status: "online".to_string(),
                busy: false,
                labels: vec!["self-hosted".to_string(), "colab".to_string()],
            })
            .collect())
    }
}

fn make_temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_v1176_{label}_{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

type BootLog = Arc<Mutex<Vec<(String, String)>>>;
type TestHarness = (ColabCronService, Arc<AtomicU64>, BootLog, PathBuf);

fn build_test_service(
    label: &str,
    now_secs: u64,
    fresh_token: &str,
) -> Result<TestHarness, Box<dyn Error>> {
    let dir = make_temp_dir(label)?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let dispatcher = Arc::new(NoopDispatcher);
    let clock_val = Arc::new(AtomicU64::new(now_secs));
    let boots = Arc::new(Mutex::new(Vec::new()));
    let svc = ColabCronService::new(
        storage,
        dispatcher.clone(),
        dispatcher,
        Arc::new(MutableClock(Arc::clone(&clock_val))),
    )?
    .with_colab_api(Arc::new(RecordingColabApi {
        boots: Arc::clone(&boots),
    }))
    .with_github_actions(Arc::new(MockGitHubApi {
        fresh_token: fresh_token.to_string(),
        online_runners: Vec::new(),
    }));
    Ok((svc, clock_val, boots, dir))
}

fn make_account(id: &str) -> Result<ColabAccount, Box<dyn Error>> {
    Ok(ColabAccount {
        id: AccountId::parse(id)?,
        email: Some(format!("{id}@example.com")),
        colab_profile: id.to_string(),
        auth_mode: ColabAuthMode::OAuthToken,
        access_token: Some(format!("ya29.{id}")),
        refresh_token: Some(format!("1//ref-{id}")),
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

fn save_target_input(repo: &str, runner: &str, reg_tok: Option<&str>) -> SaveRunnerTargetInput {
    SaveRunnerTargetInput {
        id: None,
        repo_full_name: repo.to_string(),
        runner_name: runner.to_string(),
        labels: vec!["self-hosted".to_string(), "colab".to_string()],
        gpu: GpuType::Cpu,
        count: 1,
        account_id: None,
        ephemeral: false,
        github_secret_name: "GITHUB_TOKEN".to_string(),
        registration_token: reg_tok.map(str::to_string),
        keep_alive: Some(true),
        check_interval_secs: Some(120),
    }
}

#[test]
fn unchecked_target_heals_before_checked_and_updates_sessions_and_slots(
) -> Result<(), Box<dyn Error>> {
    let (svc, clock, boots, dir) =
        build_test_service("keepalive_priority", 1_760_000_000, "A_FRESH_TOK_1")?;
    svc.set_secret("GITHUB_TOKEN", "ghp_test_pat_12345")?;
    svc.upsert_colab_account(make_account("acct-a")?)?;
    svc.upsert_colab_account(make_account("acct-b")?)?;

    svc.upsert_saved_runner_target(&save_target_input("acme/checked", "checked-worker", None))?;
    let first_report = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(first_report.healed_runners, 1);

    if let Ok(mut guard) = boots.lock() {
        guard.clear();
    }
    svc.upsert_saved_runner_target(&save_target_input(
        "acme/unchecked",
        "unchecked-worker",
        None,
    ))?;
    clock.fetch_add(300, Ordering::SeqCst);

    let report = svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(report.checked_targets, 2);
    assert_eq!(report.healed_runners, 2);

    let recorded: Vec<String> = boots
        .lock()
        .map_err(|_| "lock poisoned")?
        .iter()
        .map(|(_, s)| s.clone())
        .collect();
    assert_eq!(recorded, vec!["unchecked-worker-1", "checked-worker-1"]);

    let accounts = svc.list_colab_accounts()?;
    let total_active: u32 = accounts
        .iter()
        .map(|a| a.session_policy.active_sessions)
        .sum();
    assert_eq!(total_active, 2);

    let targets = svc.list_saved_runner_targets()?;
    let unchecked = targets
        .iter()
        .find(|t| t.repo_full_name == "acme/unchecked")
        .ok_or("missing unchecked target")?;
    assert!(unchecked.slot_accounts.contains_key("unchecked-worker-1"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn launch_saved_target_mints_fresh_pat_over_expired_static_token() -> Result<(), Box<dyn Error>> {
    let (svc, clock, _boots, dir) =
        build_test_service("fresh_pat_launch", 1_760_000_000, "A_FRESH_PAT_TOKEN_999")?;
    svc.set_secret("GITHUB_TOKEN", "ghp_test_pat_99999")?;
    svc.upsert_colab_account(make_account("acct-launch")?)?;

    let saved = svc.upsert_saved_runner_target(&save_target_input(
        "acme/stale-tok",
        "stale-worker",
        Some("A_EXPIRED_STATIC_TOKEN_111"),
    ))?;
    assert!(saved.has_registration_token);

    clock.fetch_add(REGISTRATION_TOKEN_FRESH_TTL_SECS + 10, Ordering::SeqCst);

    let req = json!({
        "method": "POST",
        "path": "/github-runners/targets/launch",
        "body": json!({ "id": saved.id, "auto_provision": true }).to_string(),
    });
    let resp = handle_request(&req, &svc);
    assert_eq!(resp.get("status").and_then(Value::as_u64), Some(200));
    let body_raw = resp
        .get("body")
        .and_then(Value::as_str)
        .ok_or("missing body")?;
    let body: Value = serde_json::from_str(body_raw)?;
    let cell = body["launched"][0]["bundle"]["colab_cell_snippet"]
        .as_str()
        .ok_or("missing colab_cell_snippet")?;
    assert!(cell.contains("A_FRESH_PAT_TOKEN_999"));
    assert!(!cell.contains("A_EXPIRED_STATIC_TOKEN_111"));

    let refreshed = svc
        .list_saved_runner_targets()?
        .into_iter()
        .find(|t| t.id == saved.id)
        .ok_or("missing target after launch")?;
    assert!(!refreshed.has_registration_token);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn concurrent_colab_cli_exec_same_account_preserves_all_four_sessions() -> Result<(), Box<dyn Error>>
{
    let root = make_temp_dir("concurrent_same_acct")?;
    let fake_bin = root.join("fake-colab");
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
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
  existing=""
  if [ -f "$cfg" ]; then
    existing="$(cat "$cfg")"
  fi
  sleep 0.04
  keys="$(printf '%s' "$existing" | grep -oE '"slot-[0-9]+"' | tr -d '"' || true)"
  out='{"sessions":{'
  first=1
  for k in $keys "$sess"; do
    [ -z "$k" ] && continue
    if [ "$first" -eq 0 ]; then out="$out,"; fi
    out="$out\"$k\":{\"endpoint\":\"ep-$k\"}"
    first=0
  done
  out="$out}}"
  printf '%s' "$out" > "$cfg"
  echo "Created $sess"
  exit 0
fi
if [ "$sub" = "exec" ]; then
  echo "OK:$sess"
  exit 0
fi
exit 1
"#;
    write_executable(&fake_bin, script)?;

    let account = make_account("shared-acct")?;
    let base_dir = root.join("cli-homes");
    let slots = ["slot-1", "slot-2", "slot-3", "slot-4"];

    let results: Vec<Result<String, DomainError>> = std::thread::scope(|s| {
        let handles: Vec<_> = slots
            .iter()
            .map(|slot| {
                let bin_ref = &fake_bin;
                let base_ref = &base_dir;
                let acct_ref = &account;
                s.spawn(move || {
                    execute_script_via_colab_cli_with_bin(
                        bin_ref,
                        base_ref,
                        acct_ref,
                        slot,
                        &GpuType::Cpu,
                        "print('hi')",
                        Some(("cid", "csec")),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(DomainError::Dispatch("thread panicked".into())))
            })
            .collect()
    });
    for res in results {
        assert!(res.is_ok(), "expected Ok, got {res:?}");
    }

    let sessions_raw = fs::read_to_string(base_dir.join("shared-acct").join("sessions.json"))?;
    let sessions_val: Value = serde_json::from_str(&sessions_raw)?;
    let sessions_obj = sessions_val
        .get("sessions")
        .and_then(Value::as_object)
        .ok_or("missing sessions object")?;
    assert_eq!(sessions_obj.len(), 4);
    for slot in slots {
        assert!(
            sessions_obj.contains_key(slot),
            "missing {slot} in sessions.json"
        );
    }

    let tracked =
        read_tracked_account_sessions_in(&base_dir, &account).ok_or("missing tracked sessions")?;
    assert_eq!(tracked.len(), 4);
    for slot in slots {
        assert!(
            tracked.iter().any(|s| s == slot),
            "missing {slot} in tracked sessions"
        );
    }

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn colab_cli_uses_headless_adc_when_refresh_credentials_present_and_oauth2_fallback_otherwise(
) -> Result<(), Box<dyn Error>> {
    let root = make_temp_dir("adc_vs_oauth2")?;
    let env_log = root.join("env.log");
    let fake_bin = root.join("fake-colab");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
printf 'ARGS=%s|ADC=%s|KR=%s\n' "$*" "${{GOOGLE_APPLICATION_CREDENTIALS:-}}" "${{PYTHON_KEYRING_BACKEND:-}}" >> "{log}"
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
  printf '{{"sessions":{{"%s":{{"endpoint":"ep-%s"}}}}}}' "$sess" "$sess" > "$cfg"
fi
echo "OK"
"#,
        log = env_log.display()
    );
    write_executable(&fake_bin, &script)?;

    let base_dir = root.join("homes");
    let full_acct = make_account("adc-acct")?;
    let _ = execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &full_acct,
        "adc-slot-1",
        &GpuType::Cpu,
        "print('adc')",
        Some(("cid-adc", "csec-adc")),
    )?;

    let token_json_path = base_dir
        .join("adc-acct")
        .join(".config/colab-cli/token.json");
    let token_val: Value = serde_json::from_str(&fs::read_to_string(&token_json_path)?)?;
    assert_eq!(
        token_val.get("type").and_then(Value::as_str),
        Some("authorized_user")
    );

    let mut no_refresh_acct = make_account("oauth2-acct")?;
    no_refresh_acct.refresh_token = None;
    let _ = execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &no_refresh_acct,
        "oauth2-slot-1",
        &GpuType::Cpu,
        "print('oauth2')",
        Some(("cid-adc", "csec-adc")),
    )?;

    let log_text = fs::read_to_string(&env_log)?;
    let lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].contains("--auth=adc"));
    assert!(lines[0].contains(&format!("ADC={}|", token_json_path.display())));
    assert!(lines[0].contains("KR=keyring.backends.null.Keyring"));
    assert!(lines[2].contains("--auth=oauth2"));
    assert!(lines[2].contains("ADC=|"));

    let noisy = "Warning: Could not read the OAuth token from the OS keyring (No recommended backend).\nWarning: Could not save the OAuth token to the OS keyring (No recommended backend).\nYou will be asked to sign in again on the next command.\nUnlock or configure your keyring, or use --auth=adc.\n[colab] Allocation refused (precondition failed).";
    assert_eq!(
        clean_colab_cli_error_detail(noisy),
        "[colab] Allocation refused (precondition failed)."
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[cfg(unix)]
#[test]
fn multi_account_orphan_cleanup_reclaims_untracked_second_account_when_first_tracks_online_runners(
) -> Result<(), Box<dyn Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let root = make_temp_dir("multi_acct_orphan")?;
    let base_dir = root.join("state");
    fs::create_dir_all(base_dir.join("acct-1"))?;
    fs::write(
        base_dir.join("acct-1").join("sessions.json"),
        r#"{"sessions":{"colab-rust-ci-1":{"endpoint":"m-s-live-1"}}}"#,
    )?;

    let fake_bin = root.join("fake-colab");
    write_executable(
        &fake_bin,
        "#!/bin/sh\necho '[?] m-s-orphan-acct2 (CPU)'\nexit 0\n",
    )?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let handle = std::thread::spawn(move || -> Vec<String> {
        let mut unassigned = Vec::new();
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let body = if first.starts_with("GET ") {
                ")]}'\n{\"token\":\"xsrf-ok\"}"
            } else {
                unassigned.push(first.to_string());
                "{}"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        unassigned
    });

    let acct2 = make_account("acct-2")?;
    let (orphans, offline, errors) = cleanup_account_colab_sessions_in(
        &fake_bin,
        &base_dir,
        &format!("http://{addr}"),
        &acct2,
        &["colab-rust-ci-1".to_string()],
        true,
        Some(("cid", "csec")),
    )?;
    let unassigned = handle.join().map_err(|_| "server panicked")?;
    assert!(errors.is_empty(), "unexpected cleanup errors: {errors:?}");
    assert_eq!(orphans, 1);
    assert_eq!(offline, 0);
    assert_eq!(unassigned.len(), 1);
    assert!(unassigned[0].contains("/tun/m/unassign/m-s-orphan-acct2"));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn keepalive_reconcile_clears_stale_token_badge_and_summarizes_412_capacity_cleanly(
) -> Result<(), Box<dyn Error>> {
    let dir = make_temp_dir("clean_412_and_badge")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let dispatcher = Arc::new(NoopDispatcher);
    let clock_val = Arc::new(AtomicU64::new(1_760_000_000));
    let svc = ColabCronService::new(
        storage,
        dispatcher.clone(),
        dispatcher,
        Arc::new(MutableClock(Arc::clone(&clock_val))),
    )?
    .with_colab_api(Arc::new(ExhaustedColabApi))
    .with_github_actions(Arc::new(MockGitHubApi {
        fresh_token: "A_FRESH_TOK_412".to_string(),
        online_runners: vec![
            "colab-rust-ci-1".to_string(),
            "colab-rust-ci-2".to_string(),
            "colab-rust-ci-3".to_string(),
        ],
    }));

    svc.set_secret("GITHUB_TOKEN", "ghp_test_pat_412")?;
    svc.upsert_colab_account(make_account("acct-full")?)?;

    let mut input = save_target_input(
        "giauphan/my-video-agent",
        "colab-rust-ci",
        Some("A_OLD_EXPIRED_REG_TOKEN"),
    );
    input.count = 4;
    let saved = svc.upsert_saved_runner_target(&input)?;
    assert!(saved.has_registration_token);

    clock_val.fetch_add(REGISTRATION_TOKEN_FRESH_TTL_SECS + 30, Ordering::SeqCst);
    let report = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(report.checked_targets, 1);
    assert_eq!(report.healed_runners, 0);

    let updated = svc
        .list_saved_runner_targets()?
        .into_iter()
        .find(|t| t.id == saved.id)
        .ok_or("missing target")?;
    assert!(
        !updated.has_registration_token,
        "expired static registration_token must clear once PAT keepalive succeeds"
    );
    let msg = updated
        .last_heal_message
        .as_deref()
        .ok_or("missing last_heal_message")?;
    assert!(msg.contains("3/4 online"), "unexpected message: {msg}");
    assert!(msg.contains("HTTP 412"), "unexpected message: {msg}");
    assert!(!msg.contains("OS keyring"), "keyring leak in: {msg}");
    assert!(
        !msg.contains("Download the .ipynb"),
        "interactive boilerplate leak in: {msg}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

type CleanupCallLog = Arc<Mutex<Vec<(String, Vec<String>, bool)>>>;

struct SelectiveColabApi {
    full_account: String,
    disk_sessions: std::collections::HashMap<String, Vec<String>>,
    cleanup_calls: CleanupCallLog,
}

impl ColabApiPort for SelectiveColabApi {
    fn list_runtimes(&self, _account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        Ok(Vec::new())
    }

    fn create_runtime(
        &self,
        _account: &ColabAccount,
        _gpu: &GpuType,
        _request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        Err(DomainError::Dispatch("skip v1beta".to_string()))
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
        if account.id.as_str() == self.full_account {
            return Err(DomainError::Dispatch(
                "[colab] Allocation refused (precondition failed).".to_string(),
            ));
        }
        Ok(format!("booted:{session_name}@{}", account.id))
    }

    fn read_tracked_sessions(&self, account: &ColabAccount) -> Option<Vec<String>> {
        self.disk_sessions.get(account.id.as_str()).cloned()
    }

    fn cleanup_trash_sessions(
        &self,
        account: &ColabAccount,
        protected_online_names: &[String],
        prune_offline_named: bool,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<(usize, usize, Vec<String>), DomainError> {
        if let Ok(mut guard) = self.cleanup_calls.lock() {
            guard.push((
                account.id.as_str().to_string(),
                protected_online_names.to_vec(),
                prune_offline_named,
            ));
        }
        Ok((0, usize::from(prune_offline_named), Vec::new()))
    }
}

struct PerRepoGitHubApi;

impl GitHubActionsPort for PerRepoGitHubApi {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Ok(GitHubRegistrationToken {
            token: "A_BATCH_REG_TOKEN_777".to_string(),
            expires_at: "2026-12-31T00:00:00Z".to_string(),
        })
    }

    fn list_repo_runners(
        &self,
        repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        if repo_full_name.eq_ignore_ascii_case("acme/broken-no-pat") {
            return Err(DomainError::Unauthorized("401 Bad credentials".to_string()));
        }
        Ok(vec![GitHubActionsRunnerInfo {
            id: 11,
            name: "healthy-worker-1".to_string(),
            os: "Linux".to_string(),
            status: "online".to_string(),
            busy: false,
            labels: vec!["colab".to_string()],
        }])
    }
}

#[test]
fn batch_launch_fails_over_from_412_account_and_overlays_disk_sessions_and_isolates_cleanup(
) -> Result<(), Box<dyn Error>> {
    let dir = make_temp_dir("v1177_suite")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let dispatcher = Arc::new(NoopDispatcher);
    let clock_val = Arc::new(AtomicU64::new(1_760_000_000));
    let mut disk_sessions = std::collections::HashMap::new();
    disk_sessions.insert(
        "acct-spare".to_string(),
        vec!["healthy-worker-1".to_string()],
    );
    let cleanup_calls = Arc::new(Mutex::new(Vec::new()));
    let svc = ColabCronService::new(
        storage,
        dispatcher.clone(),
        dispatcher,
        Arc::new(MutableClock(clock_val)),
    )?
    .with_colab_api(Arc::new(SelectiveColabApi {
        full_account: "acct-412".to_string(),
        disk_sessions,
        cleanup_calls: Arc::clone(&cleanup_calls),
    }))
    .with_github_actions(Arc::new(PerRepoGitHubApi));

    svc.set_secret("GITHUB_TOKEN", "ghp_v1177")?;
    svc.upsert_colab_account(make_account("acct-412")?)?;
    svc.upsert_colab_account(make_account("acct-spare")?)?;

    // 1. Disk-tracked sessions overlay immediately on list_colab_accounts & list_saved_runner_targets_live
    let mut healthy_in = save_target_input("acme/healthy", "healthy-worker", None);
    healthy_in.count = 2;
    let healthy_saved = svc.upsert_saved_runner_target(&healthy_in)?;
    let mut broken_in =
        save_target_input("acme/broken-no-pat", "broken-worker", Some("STATIC_TOK"));
    broken_in.keep_alive = Some(false);
    broken_in.count = 2;
    svc.upsert_saved_runner_target(&broken_in)?;

    let acct_summaries = svc.list_colab_accounts()?;
    let spare_summary = acct_summaries
        .iter()
        .find(|a| a.id.as_str() == "acct-spare")
        .ok_or("missing acct-spare")?;
    assert_eq!(spare_summary.session_policy.active_sessions, 1);

    let live_targets = svc.list_saved_runner_targets_live()?;
    let healthy_live = live_targets
        .iter()
        .find(|t| t.id == healthy_saved.id)
        .ok_or("missing healthy target")?;
    assert_eq!(
        healthy_live
            .slot_accounts
            .get("healthy-worker-1")
            .map(String::as_str),
        Some("acct-spare")
    );

    // 2. Cleanup isolates broken target (protects broken-worker-1..2) while still pruning named sessions
    let clean_rep = svc.cleanup_all_colab_sessions(true)?;
    assert_eq!(clean_rep.offline_named_reclaimed, 2);
    let calls = cleanup_calls.lock().map_err(|_| "poisoned")?;
    assert!(calls.iter().all(|(_, prot, can_prune)| {
        *can_prune
            && prot.iter().any(|p| p == "broken-worker-1")
            && prot.iter().any(|p| p == "broken-worker-2")
    }));
    drop(calls);

    // 3. Batch launch fails over slot #1 from acct-412 (HTTP 412) onto acct-spare!
    let req = json!({
        "method": "POST",
        "path": "/github-runners/targets/launch",
        "body": json!({ "id": healthy_saved.id, "auto_provision": true }).to_string(),
    });
    let resp = handle_request(&req, &svc);
    assert_eq!(resp.get("status").and_then(Value::as_u64), Some(200));
    let body: Value = serde_json::from_str(
        resp.get("body")
            .and_then(Value::as_str)
            .ok_or("missing body")?,
    )?;
    assert!(body["launched"][0]["dispatched_task_id"].is_string());
    assert!(body["launched"][1]["dispatched_task_id"].is_string());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
