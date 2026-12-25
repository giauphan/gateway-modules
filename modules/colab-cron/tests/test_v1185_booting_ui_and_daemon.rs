//! `v1.18.5` Regression Suite:
//! 1. Live Runner Target `booting` Telemetry (`LiveRunnerCounts.booting` & `enrich_target_summary_live`):
//!    - Accurately reports `booting` slots while `./config.sh` is registering on GitHub (via
//!      `.booted_<slug>` markers, recent `online/booting` heal grace windows, and active
//!      cross-process `KeepAliveLease` files) instead of flashing `0/18 live` or `Live: 0/4 online`.
//!    - Promotes `last_heal_message` automatically to `Healthy (N/N online)` once all desired
//!      runners come online on GitHub, and falls back to `Live: K/N online` if boot grace expires.
//! 2. Dashboard UI `formatSavedTargetLiveBadge` renders `⏳ N/M booting` and `K/M live · +N booting`.
//! 3. Standalone 24/7 `--daemon` (`COLAB_CRON_DAEMON=1`) runs scheduler ticks continuously against
//!    SQLite (`gateway.db`) even when `stdin` is closed (`/dev/null` under PM2/systemd) and cleans
//!    up `colab-cron-daemon.heartbeat`.

use colab_cron::domain::{AccountId, ColabAccount, ColabAuthMode, DomainError, GpuType};
use colab_cron::handlers::handle_request;
use colab_cron::handlers::pipelines::{upsert_cron_from_json, upsert_pipeline_from_json};
use colab_cron::ports::{
    ClockPort, ClusterStoragePort, ColabApiPort, ColabRuntimeInfo, GitHubActionsPort,
    GitHubActionsRunnerInfo, GitHubRegistrationToken, NoopDispatcher,
};
use colab_cron::service::gh_runner_targets::SaveRunnerTargetInput;
use colab_cron::service::ColabCronService;
use colab_cron::storage::{FileStorageAdapter, SqliteClusterStorage};
use colab_cron::transport::colab_cli_exec::read_recently_booted_account_sessions_in;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn Error>>;

fn make_temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_v1185_{label}_{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn make_account(id: &str) -> Result<ColabAccount, Box<dyn Error>> {
    Ok(ColabAccount {
        id: AccountId::parse(id)?,
        email: Some(format!("{id}@example.com")),
        colab_profile: id.to_string(),
        auth_mode: ColabAuthMode::OAuthToken,
        access_token: Some(format!("ya29.{id}")),
        refresh_token: Some(format!("1//refresh-{id}")),
        subscription_tier: "pro_plus".to_string(),
        preferred_gpu: GpuType::Cpu,
        high_ram: false,
        background_execution: true,
        compute_units: None,
        active_gpu_sessions: 0,
        active_gpu_runtime_names: Vec::new(),
        enabled: true,
        cooldown_until: None,
        active_runtime_names: Vec::new(),
        last_verified_at: Some(1_770_000_000),
        created_at: 1_770_000_000,
        updated_at: 1_770_000_000,
    })
}

struct MutableClock(Arc<AtomicU64>);

impl ClockPort for MutableClock {
    fn now_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct MockBootColabApi {
    booted_by_account: Mutex<HashMap<String, Vec<String>>>,
}

impl ColabApiPort for MockBootColabApi {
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
        Ok("pro_plus".to_string())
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
            .booted_by_account
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entry(account.id.as_str().to_string())
            .or_default()
            .push(session_name.to_string());
        Ok(format!("session:{session_name}"))
    }

    fn read_tracked_sessions(&self, account: &ColabAccount) -> Option<Vec<String>> {
        let guard = self
            .booted_by_account
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(account.id.as_str()).cloned()
    }

    fn read_recently_booted_sessions(
        &self,
        account: &ColabAccount,
        grace_secs: u64,
    ) -> Vec<String> {
        if grace_secs == 0 {
            return Vec::new();
        }
        let guard = self
            .booted_by_account
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(account.id.as_str()).cloned().unwrap_or_default()
    }
}

#[derive(Default)]
struct MockGitHubRunners {
    runners_by_repo: Mutex<HashMap<String, Vec<GitHubActionsRunnerInfo>>>,
}

impl MockGitHubRunners {
    fn set_repo_runners(&self, repo: &str, runners: Vec<GitHubActionsRunnerInfo>) {
        let mut guard = self
            .runners_by_repo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(repo.to_ascii_lowercase(), runners);
    }
}

impl GitHubActionsPort for MockGitHubRunners {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Ok(GitHubRegistrationToken {
            token: "A1B2C3D4E5F6G7H8I9J0TOKEN".to_string(),
            expires_at: "2026-12-21T05:00:00Z".to_string(),
        })
    }

    fn list_repo_runners(
        &self,
        repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        let guard = self
            .runners_by_repo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard
            .get(&repo_full_name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default())
    }
}

fn make_gh_runner(id: u64, name: &str, status: &str, busy: bool) -> GitHubActionsRunnerInfo {
    GitHubActionsRunnerInfo {
        id,
        name: name.to_string(),
        os: "Linux".to_string(),
        status: status.to_string(),
        busy,
        labels: vec!["self-hosted".to_string(), "colab".to_string()],
    }
}

struct BootFixture {
    svc: ColabCronService,
    lock_dir: PathBuf,
    now_ref: Arc<AtomicU64>,
    colab_api: Arc<MockBootColabApi>,
    gh_api: Arc<MockGitHubRunners>,
}

fn setup_two_target_fixture(dir: &Path) -> Result<BootFixture, Box<dyn Error>> {
    let now_ref = Arc::new(AtomicU64::new(1_770_000_000));
    let storage = Arc::new(FileStorageAdapter::try_new(dir)?);
    let lock_dir = storage.lock_dir().ok_or("missing lock_dir")?;
    let colab_api = Arc::new(MockBootColabApi::default());
    let gh_api = Arc::new(MockGitHubRunners::default());
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(MutableClock(Arc::clone(&now_ref))),
    )?
    .with_colab_api(Arc::clone(&colab_api) as _)
    .with_github_actions(Arc::clone(&gh_api) as _);

    svc.set_secret("GITHUB_TOKEN", "ghp_test_token_1234567890")?;
    for idx in 1..=3 {
        svc.upsert_colab_account(make_account(&format!("acct-{idx}"))?)?;
    }
    let initial_org: Vec<_> = (1..=14_u64)
        .map(|i| make_gh_runner(i, &format!("colab-cpu-worker-{i}"), "online", true))
        .collect();
    gh_api.set_repo_runners("giauphan-kingking", initial_org);
    gh_api.set_repo_runners("giauphan/my-video-agent", Vec::new());

    for (repo, name, count) in [
        ("giauphan-kingking", "colab-cpu-worker", 18),
        ("giauphan/my-video-agent", "colab-video-ci", 4),
    ] {
        svc.upsert_saved_runner_target(&SaveRunnerTargetInput {
            id: None,
            repo_full_name: repo.to_string(),
            runner_name: name.to_string(),
            labels: vec!["self-hosted".to_string(), "colab".to_string()],
            gpu: GpuType::Cpu,
            count,
            account_id: None,
            ephemeral: false,
            github_secret_name: "GITHUB_TOKEN".to_string(),
            registration_token: None,
            keep_alive: Some(true),
            check_interval_secs: Some(60),
        })?;
    }
    Ok(BootFixture {
        svc,
        lock_dir,
        now_ref,
        colab_api,
        gh_api,
    })
}

#[test]
fn test_live_targets_track_booting_slots_and_promote_healthy_when_online() -> TestResult {
    let dir = make_temp_dir("booting_live")?;
    let BootFixture {
        svc,
        lock_dir,
        now_ref,
        colab_api,
        gh_api,
    } = setup_two_target_fixture(&dir)?;

    // Simulate active cross-process KeepAliveLease before Target #2 starts booting.
    let lock_path = lock_dir.join("colab-cron-keepalive.lock");
    fs::write(
        &lock_path,
        format!("{}:{}\n", std::process::id(), 1_770_000_000_u64),
    )?;
    let during_lease = svc.list_saved_runner_targets_live()?;
    let video_queued = during_lease
        .iter()
        .find(|t| t.repo_full_name == "giauphan/my-video-agent")
        .ok_or("missing my-video-agent target")?;
    assert_eq!(
        video_queued.live_counts.as_ref().map(|c| c.booting),
        Some(4)
    );
    assert!(video_queued
        .last_heal_message
        .as_deref()
        .is_some_and(|m| m.contains("Booting 4 runner(s)")));
    fs::remove_file(&lock_path)?;

    // Run reconcile: boots 4 missing slots on giauphan-kingking + 4 missing slots on my-video-agent.
    let report = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(report.healed_runners, 8);

    // Immediately after reconcile (before ./config.sh finishes on GitHub):
    let live_booting = svc.list_saved_runner_targets_live()?;
    let org_t = live_booting
        .iter()
        .find(|t| t.repo_full_name == "giauphan-kingking")
        .ok_or("missing org target")?;
    assert_eq!(org_t.last_online_count, Some(14));
    assert_eq!(org_t.live_counts.as_ref().map(|c| c.booting), Some(4));

    let vid_t = live_booting
        .iter()
        .find(|t| t.repo_full_name == "giauphan/my-video-agent")
        .ok_or("missing video target")?;
    assert_eq!(vid_t.last_online_count, Some(0));
    assert_eq!(vid_t.live_counts.as_ref().map(|c| c.booting), Some(4));

    // Once all 18 + 4 runners finish registering on GitHub, booting drops to 0 and message promotes to Healthy.
    let full_org: Vec<_> = (1..=18_u64)
        .map(|i| make_gh_runner(i, &format!("colab-cpu-worker-{i}"), "online", false))
        .collect();
    let full_vid: Vec<_> = (1..=4_u64)
        .map(|i| make_gh_runner(100 + i, &format!("colab-video-ci-{i}"), "online", true))
        .collect();
    gh_api.set_repo_runners("giauphan-kingking", full_org);
    gh_api.set_repo_runners("giauphan/my-video-agent", full_vid);

    for t in svc.list_saved_runner_targets_live()? {
        assert_eq!(t.live_counts.as_ref().map(|c| c.booting), Some(0));
        assert_eq!(
            t.last_heal_message.as_deref(),
            Some(format!("Healthy ({}/{} online)", t.count, t.count).as_str())
        );
    }

    // If boot grace expires and runners vanish with no active boot markers, report genuine Live: 0/4 online.
    colab_api
        .booted_by_account
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    now_ref.store(1_770_000_200, Ordering::SeqCst);
    gh_api.set_repo_runners("giauphan/my-video-agent", Vec::new());
    let after_drop = svc.list_saved_runner_targets_live()?;
    let dropped_vid = after_drop
        .iter()
        .find(|t| t.repo_full_name == "giauphan/my-video-agent")
        .ok_or("missing dropped video target")?;
    assert_eq!(dropped_vid.live_counts.as_ref().map(|c| c.booting), Some(0));
    assert_eq!(
        dropped_vid.last_heal_message.as_deref(),
        Some("Live: 0/4 online (0 active, 0 idle, 0 offline)")
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn test_read_recently_booted_account_sessions_in_discovers_midflight_markers() -> TestResult {
    let dir = make_temp_dir("boot_markers")?;
    let acct = make_account("acct-1")?;
    let home = dir.join("acct-1");
    fs::create_dir_all(&home)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    fs::write(
        home.join(".booted_colab-cpu-worker-15"),
        now_secs.to_string(),
    )?;
    fs::write(
        home.join(".booted_colab-cpu-worker-16"),
        now_secs.saturating_sub(300).to_string(),
    )?;

    let booted = read_recently_booted_account_sessions_in(&dir, &acct, 90);
    assert_eq!(booted, vec!["colab-cpu-worker-15".to_string()]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn test_dashboard_ui_renders_booting_badges_without_flashing_zero_live() -> TestResult {
    let dir = make_temp_dir("ui_booting")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(colab_cron::ports::SystemClock),
    )?;
    let resp = handle_request(
        &json!({
            "id": "ui-check",
            "method": "GET",
            "path": "/custom/colab-cron/ui"
        }),
        &svc,
    );
    assert_eq!(resp["status"], 200);
    let html = resp["body"].as_str().ok_or("expected string HTML body")?;
    assert!(html.contains("function formatSavedTargetLiveBadge(t)"));
    assert!(html.contains("⏳ ${esc(booting)}/${esc(t.count)} booting"));
    assert!(html.contains("${esc(online)}/${esc(t.count)} live · +${esc(booting)} booting"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn test_standalone_daemon_mode_survives_closed_stdin_and_runs_ticks() -> TestResult {
    let dir = make_temp_dir("daemon_cli")?;
    let db_path = dir.join("gateway.db");
    let storage = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let lock_dir = storage.lock_dir().ok_or("missing sqlite lock_dir")?;
    let svc = ColabCronService::new(
        Arc::clone(&storage) as _,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(colab_cron::ports::SystemClock),
    )?;

    upsert_pipeline_from_json(
        &json!({
            "id": "daemon-pipe",
            "name": "Daemon Smoke Pipeline",
            "jobs": [
                {
                    "id": "build",
                    "name": "Build",
                    "steps": [
                        { "name": "echo", "command": "echo ok" }
                    ]
                }
            ]
        }),
        &svc,
    )?;
    upsert_cron_from_json(
        &json!({
            "id": "every-5s",
            "name": "Every 5 Seconds",
            "pipeline_id": "daemon-pipe",
            "schedule": "@every 5s",
            "enabled": true,
            "overlap_policy": "allow"
        }),
        &svc,
    )?;

    // Mark the cron job immediately due so Tick #1 triggers it without waiting 5s.
    let mut snap = storage.load_snapshot()?;
    if let Some(first) = snap.cron_jobs.first_mut() {
        first.next_run_at = 1;
    }
    storage.save_snapshot(&snap)?;

    let bin = env!("CARGO_BIN_EXE_colab-cron");
    let out = Command::new(bin)
        .args([
            "--daemon",
            "--http-port",
            "0",
            "--tick-interval",
            "1",
            "--max-ticks",
            "2",
        ])
        .env("COLAB_CRON_BASE_DIR", &dir)
        .env("GW_STATE_DIR", &dir)
        .stdin(Stdio::null())
        .output()?;

    assert!(
        out.status.success(),
        "daemon exited non-zero: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Standalone 24/7 daemon mode active"));
    assert!(!lock_dir.join("colab-cron-daemon.heartbeat").exists());

    // Reload SQLite snapshot and verify daemon executed cron trigger(s) despite closed stdin.
    let reloaded = ColabCronService::new(
        Arc::new(SqliteClusterStorage::open(&db_path, &dir)?),
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(colab_cron::ports::SystemClock),
    )?;
    let metrics_resp = handle_request(
        &json!({
            "id": "m1",
            "method": "GET",
            "path": "/custom/colab-cron/metrics"
        }),
        &reloaded,
    );
    let body: Value = serde_json::from_str(metrics_resp["body"].as_str().unwrap_or("{}"))?;
    assert!(
        body["metrics"]["total_cron_triggers"].as_u64().unwrap_or(0) >= 1,
        "expected daemon to trigger due cron job with closed stdin, got: {body}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
