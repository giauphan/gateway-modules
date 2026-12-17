use colab_cron::domain::{AccountId, ColabAccount, ColabAuthMode, DomainError, GpuType};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{
    ClockPort, ClusterStoragePort, ColabApiPort, ColabRuntimeInfo, GitHubActionsPort,
    GitHubActionsRunnerInfo, GitHubRegistrationToken, NoopDispatcher,
};
use colab_cron::service::ColabCronService;
use colab_cron::storage::{FileStorageAdapter, SqliteClusterStorage};
use serde_json::{json, Value};
use std::error::Error;
use std::sync::{Arc, Mutex};

struct StaticClock(u64);

impl ClockPort for StaticClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

struct Mock503FailoverColabApi {
    attempts: Mutex<Vec<(String, String)>>,
}

impl ColabApiPort for Mock503FailoverColabApi {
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
        if let Ok(mut guard) = self.attempts.lock() {
            guard.push((account.id.as_str().to_string(), session_name.to_string()));
        }
        if account.id.as_str() == "acct-503-tos" {
            return Err(DomainError::Dispatch(format!(
                "colab new -s {session_name} failed: [colab] Backend returned HTTP 503 while allocating CPU. If this is a newly entitled or first-time Colab account, open https://colab.research.google.com/ once in a browser to accept the Colab Terms of Service. Otherwise, capacity for this runtime may be temporarily unavailable; wait and retry, try another accelerator, or check `colab sessions`."
            )));
        }
        Ok(format!("booted:{session_name}"))
    }
}

struct MockMultiTargetGitHubApi;

impl GitHubActionsPort for MockMultiTargetGitHubApi {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Ok(GitHubRegistrationToken {
            token: "AREG_V1180_TOK".to_string(),
            expires_at: "2026-12-17T23:59:59Z".to_string(),
        })
    }

    fn list_repo_runners(
        &self,
        repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        if repo_full_name.eq_ignore_ascii_case("giauphan-kingking") {
            return Ok((1..=10)
                .map(|i| GitHubActionsRunnerInfo {
                    id: 100 + i,
                    name: format!("colab-rust-ci-{i}"),
                    os: "Linux".to_string(),
                    status: "online".to_string(),
                    busy: i <= 2,
                    labels: vec![
                        "self-hosted".to_string(),
                        "linux".to_string(),
                        "colab".to_string(),
                        "rust".to_string(),
                    ],
                })
                .collect());
        }
        Ok(vec![GitHubActionsRunnerInfo {
            id: 301,
            name: "colab-rust-ci-my-video-agent-1".to_string(),
            os: "Linux".to_string(),
            status: "online".to_string(),
            busy: false,
            labels: vec!["self-hosted".to_string(), "colab".to_string()],
        }])
    }
}

fn make_account(id: &str, active_runtimes: Vec<String>) -> Result<ColabAccount, DomainError> {
    Ok(ColabAccount {
        id: AccountId::parse(id)?,
        email: Some(format!("{id}@gmail.com")),
        colab_profile: id.to_string(),
        auth_mode: ColabAuthMode::OAuthToken,
        access_token: Some(format!("ya29.{id}")),
        refresh_token: Some(format!("1//{id}")),
        subscription_tier: "free".to_string(),
        preferred_gpu: GpuType::Cpu,
        high_ram: false,
        background_execution: false,
        compute_units: None,
        active_gpu_sessions: 0,
        active_gpu_runtime_names: Vec::new(),
        enabled: true,
        cooldown_until: None,
        active_runtime_names: active_runtimes,
        last_verified_at: Some(1_760_000_000),
        created_at: 1_760_000_000,
        updated_at: 1_760_000_000,
    })
}

fn parse_resp(resp: &Value) -> Result<Value, Box<dyn Error>> {
    let raw = resp
        .get("body")
        .and_then(Value::as_str)
        .ok_or("missing body string")?;
    Ok(serde_json::from_str(raw)?)
}

#[test]
fn v1180_save_target_preserves_live_runner_name_allows_32_and_deduplicates_repos(
) -> Result<(), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("cc_v1180_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir)?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let colab_api = Arc::new(Mock503FailoverColabApi {
        attempts: Mutex::new(Vec::new()),
    });
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_760_000_000)),
    )?
    .with_colab_api(colab_api)
    .with_github_actions(Arc::new(MockMultiTargetGitHubApi));

    svc.set_secret("GITHUB_TOKEN", "ghp_v1180_pat")?;

    // 1. Initial save for giauphan-kingking with runner_name = colab-rust-ci (10 online on GitHub)
    let first = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-rust-ci",
                "gpu": "CPU",
                "count": 12,
                "keep_alive": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(first.get("status").and_then(Value::as_u64), Some(200));
    let first_body = parse_resp(&first)?;
    assert_eq!(first_body["target"]["runner_name"], "colab-rust-ci");
    assert_eq!(first_body["target"]["last_online_count"], 10);

    // 2. User updates count to 18 (>16, <=32) while UI template sends runner_name = colab-cpu-worker
    //    WITHOUT allow_runner_rename -> MUST preserve active runner_name "colab-rust-ci" and 10/18 live!
    let update = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-cpu-worker",
                "gpu": "CPU",
                "count": 18,
                "keep_alive": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(update.get("status").and_then(Value::as_u64), Some(200));
    let upd_body = parse_resp(&update)?;
    assert_eq!(upd_body["target"]["count"], 18);
    assert_eq!(
        upd_body["target"]["runner_name"], "colab-rust-ci",
        "Save Target update must preserve active runner_name instead of resetting live runners to 0"
    );
    assert_eq!(upd_body["target"]["last_online_count"], 10);
    assert_eq!(upd_body["target"]["live_counts"]["active"], 2);
    assert_eq!(upd_body["target"]["live_counts"]["idle"], 8);

    // 3. Saving a second distinct repo with the SAME runner_name "colab-rust-ci" auto-deduplicates
    //    to "colab-rust-ci-my-video-agent" so Colab CLI sessions never collide across repos!
    let second = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan/my-video-agent",
                "runner_name": "colab-rust-ci",
                "gpu": "CPU",
                "count": 4,
                "keep_alive": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(second.get("status").and_then(Value::as_u64), Some(200));
    let sec_body = parse_resp(&second)?;
    assert_eq!(
        sec_body["target"]["runner_name"],
        "colab-rust-ci-my-video-agent"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn v1180_http_503_and_tos_places_account_on_cooldown_and_fails_over_immediately(
) -> Result<(), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("cc_503_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir)?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let colab_api = Arc::new(Mock503FailoverColabApi {
        attempts: Mutex::new(Vec::new()),
    });
    let now = 1_760_000_000_u64;
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(now)),
    )?
    .with_colab_api(Arc::clone(&colab_api) as Arc<dyn ColabApiPort>)
    .with_github_actions(Arc::new(MockMultiTargetGitHubApi));

    svc.set_secret("GITHUB_TOKEN", "ghp_v1180_pat")?;
    // acct-503-tos has 0 active sessions so it sorts FIRST before acct-healthy (1 session)
    svc.upsert_colab_account(make_account("acct-503-tos", vec![])?)?;
    svc.upsert_colab_account(make_account(
        "acct-healthy",
        vec!["colab-rust-ci-my-video-agent-1".to_string()],
    )?)?;

    let save = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan/my-video-agent",
                "runner_name": "colab-rust-ci-my-video-agent",
                "gpu": "CPU",
                "count": 4,
                "keep_alive": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(save.get("status").and_then(Value::as_u64), Some(200));

    // Reconcile missing slots 2, 3, 4: acct-503-tos fails with HTTP 503/ToS -> must cooldown & fail over to acct-healthy!
    let report = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(
        report.healed_runners, 3,
        "all 3 missing runners must fail over past HTTP 503 account onto acct-healthy"
    );

    let accts = svc.list_colab_accounts()?;
    let bad = accts
        .iter()
        .find(|a| a.id.as_str() == "acct-503-tos")
        .ok_or("missing acct-503-tos")?;
    assert_eq!(
        bad.cooldown_until,
        Some(now + 300),
        "HTTP 503 / ToS account must be placed on 5-minute cooldown"
    );
    let good = accts
        .iter()
        .find(|a| a.id.as_str() == "acct-healthy")
        .ok_or("missing acct-healthy")?;
    assert!(good.cooldown_until.is_none());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn v1181_multi_worker_background_heal_never_clobbers_concurrent_save_target(
) -> Result<(), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("cc_mw_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir)?;
    let db_path = dir.join("gateway.db");
    let now = 1_760_000_000_u64;

    let storage_a: Arc<dyn ClusterStoragePort> =
        Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let worker_a = ColabCronService::new(
        storage_a,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(now)),
    )?
    .with_colab_api(Arc::new(Mock503FailoverColabApi {
        attempts: Mutex::new(Vec::new()),
    }))
    .with_github_actions(Arc::new(MockMultiTargetGitHubApi));

    worker_a.set_secret("GITHUB_TOKEN", "ghp_v1181_pat")?;
    worker_a.upsert_colab_account(make_account("acct-503-tos", vec![])?)?;
    worker_a.upsert_colab_account(make_account("acct-healthy", vec![])?)?;

    // Worker A saves initial target count=16
    let init = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-rust-ci",
                "gpu": "CPU",
                "count": 16,
                "keep_alive": true
            }).to_string()
        }),
        &worker_a,
    );
    assert_eq!(init.get("status").and_then(Value::as_u64), Some(200));

    // Sibling stdio-stream Worker B boots with count=16 in its in-memory ClusterState
    let storage_b: Arc<dyn ClusterStoragePort> =
        Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let worker_b = ColabCronService::new(
        storage_b,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(now + 5)),
    )?
    .with_colab_api(Arc::new(Mock503FailoverColabApi {
        attempts: Mutex::new(Vec::new()),
    }))
    .with_github_actions(Arc::new(MockMultiTargetGitHubApi));

    // User clicks Save Target (count=18) -> handled by Worker A!
    let save_18 = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-cpu-worker",
                "gpu": "CPU",
                "count": 18,
                "keep_alive": true
            }).to_string()
        }),
        &worker_a,
    );
    assert_eq!(save_18.get("status").and_then(Value::as_u64), Some(200));

    // Sibling Worker B runs a single-runner launch (triggering 503 cooldown + session slot persist)
    // WITHOUT having received the Save Target request — MUST NOT clobber count=18 back to count=16!
    let _ = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-rust-ci-11",
                "account_id": "acct-503-tos",
                "gpu": "CPU"
            }).to_string()
        }),
        &worker_b,
    );
    let _ = worker_b.reconcile_saved_runner_targets(true)?;

    let targets_a = worker_a.list_saved_runner_targets_live()?;
    assert_eq!(targets_a.len(), 1);
    assert_eq!(
        targets_a[0].count, 18,
        "sibling stdio-stream worker background persistence must never revert Save Target count=18"
    );
    assert_eq!(targets_a[0].runner_name, "colab-rust-ci");

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
