use colab_cron::domain::{AccountId, ColabAccount, ColabAuthMode, DomainError, GpuType};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{
    ClockPort, ColabApiPort, ColabRuntimeInfo, GitHubActionsPort, GitHubActionsRunnerInfo,
    GitHubRegistrationToken, NoopDispatcher,
};
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::colab_cli_exec::execute_script_via_colab_cli_with_bin;
use colab_cron::transport::colab_orphan_reclaim::cleanup_account_colab_sessions_in;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct MutableClock(Arc<AtomicU64>);

impl ClockPort for MutableClock {
    fn now_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Simulates real Google Colab per-account VM limits (`HTTP 412 Allocation refused` once an
/// account reaches `cap_by_account[acct_id]`), plus optional session reclamation during cleanup.
struct CapEnforcingColabApi {
    caps: HashMap<String, usize>,
    live_by_account: Mutex<HashMap<String, Vec<String>>>,
    attempts: Mutex<Vec<(String, String)>>,
    reclaim_on_cleanup: AtomicBool,
}

impl CapEnforcingColabApi {
    fn new(caps: &[(&str, usize)]) -> Self {
        let mut cap_map = HashMap::new();
        for (id, cap) in caps {
            cap_map.insert((*id).to_string(), *cap);
        }
        Self {
            caps: cap_map,
            live_by_account: Mutex::new(HashMap::new()),
            attempts: Mutex::new(Vec::new()),
            reclaim_on_cleanup: AtomicBool::new(false),
        }
    }
}

impl ColabApiPort for CapEnforcingColabApi {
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
        let acct_id = account.id.as_str().to_string();
        if let Ok(mut att) = self.attempts.lock() {
            att.push((acct_id.clone(), session_name.to_string()));
        }
        let cap = self.caps.get(&acct_id).copied().unwrap_or(1);
        let mut live = self
            .live_by_account
            .lock()
            .map_err(|_| DomainError::Storage("lock poisoned".to_string()))?;
        let sessions = live.entry(acct_id).or_default();
        if !sessions.iter().any(|s| s == session_name) && sessions.len() >= cap {
            return Err(DomainError::Dispatch(format!(
                "colab new -s {session_name} failed: [colab] Allocation refused (precondition failed). Too many active sessions (HTTP 412)."
            )));
        }
        if !sessions.iter().any(|s| s == session_name) {
            sessions.push(session_name.to_string());
        }
        Ok(format!("booted:{session_name}"))
    }

    fn read_tracked_sessions(&self, account: &ColabAccount) -> Option<Vec<String>> {
        self.live_by_account
            .lock()
            .ok()
            .and_then(|g| g.get(account.id.as_str()).cloned())
    }

    fn cleanup_trash_sessions(
        &self,
        account: &ColabAccount,
        _protected_online_names: &[String],
        _prune_offline_named: bool,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<(usize, usize, Vec<String>), DomainError> {
        if self.reclaim_on_cleanup.load(Ordering::SeqCst) && account.id.as_str() == "acct-1" {
            if let Ok(mut guard) = self.live_by_account.lock() {
                if let Some(vec) = guard.get_mut("acct-1") {
                    if !vec.is_empty() {
                        vec.pop();
                        return Ok((0, 1, Vec::new()));
                    }
                }
            }
        }
        Ok((0, 0, Vec::new()))
    }
}

struct EmptyOnlineGitHubApi;

impl GitHubActionsPort for EmptyOnlineGitHubApi {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Ok(GitHubRegistrationToken {
            token: "AREG_V1182_FRESH_TOK".to_string(),
            expires_at: "2026-12-31T23:59:59Z".to_string(),
        })
    }

    fn list_repo_runners(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        Ok(Vec::new())
    }
}

fn make_temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_v1182_{label}_{}",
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

fn parse_body(resp: &Value) -> Result<Value, Box<dyn Error>> {
    let raw = resp
        .get("body")
        .and_then(Value::as_str)
        .ok_or("missing response body")?;
    Ok(serde_json::from_str(raw)?)
}

#[test]
fn v1182_pinned_account_spills_over_to_next_accounts_in_keepalive_and_clears_412_cooldown_on_reclaim(
) -> Result<(), Box<dyn Error>> {
    let dir = make_temp_dir("pinned_spillover")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let now = Arc::new(AtomicU64::new(1_760_000_000));
    // Simulate 3 Free Colab accounts where Google Colab enforces 1 VM per account (HTTP 412 on 2nd)
    let colab_api = Arc::new(CapEnforcingColabApi::new(&[
        ("acct-1", 1),
        ("acct-2", 1),
        ("acct-3", 1),
    ]));
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(MutableClock(Arc::clone(&now))),
    )?
    .with_colab_api(Arc::clone(&colab_api) as Arc<dyn ColabApiPort>)
    .with_github_actions(Arc::new(EmptyOnlineGitHubApi));

    svc.set_secret("GITHUB_TOKEN", "ghp_v1182_pat")?;
    for id in ["acct-1", "acct-2", "acct-3"] {
        svc.upsert_colab_account(make_account(id)?)?;
    }

    // Target is saved WITH explicit `account_id: "acct-1"` and `count: 4` (> 1 account's capacity!)
    let save_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-cpu-worker",
                "account_id": "acct-1",
                "gpu": "CPU",
                "count": 4,
                "keep_alive": true,
                "check_interval_secs": 60
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(save_resp.get("status").and_then(Value::as_u64), Some(200));

    // Reconcile #1: must try acct-1 first AND automatically advance to acct-2 & acct-3 (healing 3 runners total!)
    let rep1 = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(
        rep1.healed_runners, 3,
        "pinned target must spill over across acct-1, acct-2, and acct-3 instead of stopping at 1"
    );

    // All 3 accounts hit HTTP 412 when trying slot #4 -> all 3 have 180s capacity cooldown
    let summaries = svc.list_colab_accounts()?;
    for s in &summaries {
        assert_eq!(
            s.cooldown_until,
            Some(1_760_000_000 + 180),
            "saturated HTTP 412 account {} must receive 180s capacity cooldown",
            s.id
        );
    }

    // Background tick 65s later (still inside 180s cooldown, no VM reclaimed yet):
    // must skip spawning doomed `colab new` calls completely (0 boot attempts!).
    if let Ok(mut att) = colab_api.attempts.lock() {
        att.clear();
    }
    now.fetch_add(65, Ordering::SeqCst);
    let rep_cooled = svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep_cooled.healed_runners, 0);
    assert!(
        colab_api
            .attempts
            .lock()
            .map_err(|_| "poisoned")?
            .is_empty(),
        "background reconcile must not re-hammer accounts still inside 412 cooldown"
    );

    // Now an offline runner VM on acct-1 dies and is reclaimed during pre-reconcile cleanup!
    // Cooldown on acct-1 must clear IMMEDIATELY so acct-1 boots replacement runner in the same tick!
    colab_api.reclaim_on_cleanup.store(true, Ordering::SeqCst);
    now.fetch_add(65, Ordering::SeqCst);
    let rep_reclaimed = svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep_reclaimed.offline_named_reclaimed, 1);
    assert_eq!(
        rep_reclaimed.healed_runners, 1,
        "reclaiming an offline Colab VM must immediately clear 412 cooldown and heal a runner"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn v1182_single_batch_multi_and_launch_all_fail_over_to_next_account_on_412(
) -> Result<(), Box<dyn Error>> {
    let dir = make_temp_dir("manual_launches_failover")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let now = Arc::new(AtomicU64::new(1_760_000_000));
    // acct-full has 0 free capacity (returns HTTP 412 immediately); acct-2 & acct-3 have capacity 2 each
    let colab_api = Arc::new(CapEnforcingColabApi::new(&[
        ("acct-full", 0),
        ("acct-2", 2),
        ("acct-3", 2),
    ]));
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(MutableClock(now)),
    )?
    .with_colab_api(colab_api)
    .with_github_actions(Arc::new(EmptyOnlineGitHubApi));

    svc.set_secret("GITHUB_TOKEN", "ghp_v1182_manual")?;
    for id in ["acct-full", "acct-2", "acct-3"] {
        svc.upsert_colab_account(make_account(id)?)?;
    }

    // 1. Single 1-click launch (`/github-runners/launch`) with explicit `account_id: "acct-full"`
    //    must fail over past `acct-full` (HTTP 412) onto `acct-2`!
    let single = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "single-worker",
                "account_id": "acct-full",
                "gpu": "CPU",
                "auto_provision": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(single.get("status").and_then(Value::as_u64), Some(200));
    let single_body = parse_body(&single)?;
    assert_eq!(
        single_body["launch"]["dispatched_task_id"].as_str(),
        Some("colab-session:single-worker"),
        "1-click launch must fail over to next account when preferred account hits HTTP 412: {single_body}"
    );
    assert!(single_body["launch"]["status_message"]
        .as_str()
        .is_some_and(|m| m.contains("on 'acct-2'")));

    // 2. Batch launch (`/github-runners/launch-batch`) with explicit `account_id: "acct-full"` & count=2
    let batch = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch-batch",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "batch-worker",
                "account_id": "acct-full",
                "count": 2,
                "gpu": "CPU",
                "auto_provision": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(batch.get("status").and_then(Value::as_u64), Some(200));
    let batch_body = parse_body(&batch)?;
    assert!(batch_body["batch"]["launched"][0]["dispatched_task_id"].is_string());
    assert!(batch_body["batch"]["launched"][1]["dispatched_task_id"].is_string());

    // 3. Multi-repo launch (`/github-runners/launch-multi`) fails over onto remaining capacity on acct-3
    let multi = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch-multi",
            "body": json!({
                "bulk_text": "giauphan/my-video-agent = AREG_MULTI_TOK_1 x1",
                "account_id": "acct-full",
                "gpu": "CPU",
                "auto_provision": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(multi.get("status").and_then(Value::as_u64), Some(200));
    let multi_body = parse_body(&multi)?;
    assert!(
        multi_body["batch"]["launched"][0]["dispatched_task_id"].is_string(),
        "launch-multi must fail over to acct-3 when acct-full and acct-2 are full: {multi_body}"
    );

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
fn v1182_failed_412_boot_never_poisons_boot_grace_marker_so_offline_colab_vm_is_reclaimed(
) -> Result<(), Box<dyn Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let root = make_temp_dir("boot_marker_412")?;
    let base_dir = root.join("cli-state");
    let acct_home = base_dir.join("acct-1");
    fs::create_dir_all(&acct_home)?;

    // Simulate a leftover `.booted_colab-cpu-worker-2` from 2 hours ago whose local session entry
    // was pruned, while a zombie `[colab-cpu-worker-2]` VM still lingers on Colab.
    let stale_marker = acct_home.join(".booted_colab-cpu-worker-2");
    fs::write(&stale_marker, "1700000000")?;
    let stale_boot_script = acct_home.join("boot_old_leaked.py");
    fs::write(&stale_boot_script, "print('old')")?;

    let env_log = root.join("env.log");
    let fake_bin = root.join("fake-colab");
    let script = format!(
        r#"#!/bin/sh
echo "RETRIES=$COLAB_CLI_ASSIGN_RETRIES|BACKOFF=$COLAB_CLI_RETRY_BACKOFF|TIMEOUT=$COLAB_CLI_REQUEST_TIMEOUT" >> "{}"
for arg in "$@"; do
  if [ "$arg" = "sessions" ]; then
    echo "[colab-cpu-worker-2] m-s-zombie-ep2 | Hardware: CPU | Shape: Standard | Variant: DEFAULT"
    exit 0
  fi
done
echo "[colab] Allocation refused (precondition failed)." >&2
exit 1
"#,
        env_log.display()
    );
    write_executable(&fake_bin, &script)?;

    let acct = make_account("acct-1")?;
    // Attempt `colab new -s colab-cpu-worker-2` -> fails with HTTP 412!
    let boot_res = execute_script_via_colab_cli_with_bin(
        &fake_bin,
        &base_dir,
        &acct,
        "colab-cpu-worker-2",
        &GpuType::Cpu,
        "print('boot')",
        Some(("cid", "csec")),
    );
    assert!(boot_res.is_err());

    // `.booted_colab-cpu-worker-2` MUST be removed on failed `colab new` (NOT refreshed to `now`!),
    // `settings.json` must disable PyPI update checks, and fast-failover env vars must be passed.
    assert!(
        !stale_marker.exists(),
        "failed HTTP 412 colab new must never leave a fresh .booted_<session> timestamp"
    );
    let settings_raw = fs::read_to_string(
        acct_home
            .join(".config")
            .join("colab-cli")
            .join("settings.json"),
    )?;
    assert!(settings_raw.contains("\"enable_update_check\": false"));
    let logged_env = fs::read_to_string(&env_log)?;
    assert!(logged_env.contains("RETRIES=1|BACKOFF=2|TIMEOUT=20"));

    // Now run cleanup with `colab-cpu-worker-2` NOT in `protected_online_names` (offline on GitHub):
    // must immediately unassign `m-s-zombie-ep2` (`offline_reclaimed == 1`, NOT 0!).
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = std::thread::spawn(move || -> usize {
        let mut posts = 0usize;
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.starts_with("GET ") {
                ")]}'\n{\"token\":\"xsrf-1182\"}"
            } else {
                posts += 1;
                "{}"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        posts
    });

    let (orphans, offline, errors) = cleanup_account_colab_sessions_in(
        &fake_bin,
        &base_dir,
        &format!("http://{addr}"),
        &acct,
        &["colab-cpu-worker-1".to_string()],
        true,
        Some(("cid", "csec")),
    )?;
    let post_count = server.join().map_err(|_| "server thread panicked")?;
    assert!(errors.is_empty(), "unexpected cleanup errors: {errors:?}");
    assert_eq!(orphans, 0);
    assert_eq!(
        offline, 1,
        "offline zombie Colab VM must be reclaimed instead of skipped by a poisoned boot marker"
    );
    assert_eq!(post_count, 1);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
