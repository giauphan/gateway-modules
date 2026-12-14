use colab_cron::handlers::handle_request;
use colab_cron::ports::{ClockPort, NoopDispatcher};
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::github_actions::LiveGitHubActionsAdapter;
use serde_json::{json, Value};
use std::error::Error;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;

struct StaticClock(u64);
impl ClockPort for StaticClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

fn temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_ghr_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn parse_body_json(resp: &Value) -> Result<Value, Box<dyn Error>> {
    let raw = resp
        .get("body")
        .and_then(Value::as_str)
        .ok_or("missing response body")?;
    Ok(serde_json::from_str(raw)?)
}

fn spawn_mock_github_api() -> Result<String, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    std::thread::spawn(move || {
        for stream_res in listener.incoming().take(10) {
            let Ok(mut stream) = stream_res else { break };
            let mut reader = BufReader::new(&stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).is_err() {
                continue;
            }
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                    break;
                }
            }
            let (status, body) = if req_line
                .starts_with("POST /repos/acme/demo/actions/runners/registration-token ")
            {
                (
                    "201 Created",
                    json!({
                        "token": "AXXXX_MOCK_GH_REG_TOKEN_123",
                        "expires_at": "2026-12-12T10:59:00Z"
                    })
                    .to_string(),
                )
            } else if req_line.starts_with("GET /repos/acme/demo/actions/runners") {
                (
                    "200 OK",
                    json!({
                        "total_count": 1,
                        "runners": [{
                            "id": 42,
                            "name": "colab-t4-runner",
                            "os": "linux",
                            "status": "online",
                            "busy": false,
                            "labels": [
                                {"name": "self-hosted"},
                                {"name": "colab"},
                                {"name": "T4"}
                            ]
                        }]
                    })
                    .to_string(),
                )
            } else {
                ("404 Not Found", json!({"message": "not found"}).to_string())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    Ok(base_url)
}

#[test]
fn github_runner_generate_validates_inputs_and_builds_notebook() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("generate")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_700_000_000)),
    )?;

    let ok_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/generate",
            "body": json!({
                "repo_full_name": "acme/demo",
                "runner_name": "colab-t4-runner",
                "labels": "self-hosted,colab,gpu",
                "gpu": "T4",
                "ephemeral": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(ok_resp.get("status").and_then(Value::as_u64), Some(200));
    let body = parse_body_json(&ok_resp)?;
    let script = body["bundle"]["runner_script"]
        .as_str()
        .ok_or("missing script")?;
    assert!(script.contains("RUNNER_ALLOW_RUNASROOT=1"));
    assert!(script.contains("https://github.com/acme/demo"));
    assert!(script.contains("--ephemeral"));
    assert_eq!(body["bundle"]["notebook"]["nbformat"].as_u64(), Some(4));

    // Reject shell injection in repo_full_name and runner_name
    let bad_repo = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/generate",
            "body": json!({ "repo_full_name": "acme/demo; rm -rf /" }).to_string()
        }),
        &svc,
    );
    assert_eq!(bad_repo.get("status").and_then(Value::as_u64), Some(400));

    let bad_name = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/generate",
            "body": json!({ "repo_full_name": "acme/demo", "runner_name": "$(whoami)" }).to_string()
        }),
        &svc,
    );
    assert_eq!(bad_name.get("status").and_then(Value::as_u64), Some(400));
    Ok(())
}

#[test]
fn github_runner_token_list_launch_and_ui_markers() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("live_flow")?;
    let mock_gh = spawn_mock_github_api()?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let gh_adapter = Arc::new(LiveGitHubActionsAdapter::new(Some(mock_gh)));
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_700_000_000)),
    )?
    .with_github_actions(gh_adapter);

    svc.set_secret("GITHUB_TOKEN", "ghp_mock_test_pat_999")?;

    // 1. Fetch registration token
    let tok_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/token",
            "body": json!({ "repo_full_name": "acme/demo" }).to_string()
        }),
        &svc,
    );
    assert_eq!(tok_resp.get("status").and_then(Value::as_u64), Some(200));
    let tok_body = parse_body_json(&tok_resp)?;
    assert_eq!(
        tok_body["token"].as_str(),
        Some("AXXXX_MOCK_GH_REG_TOKEN_123")
    );

    // 2. List live GitHub self-hosted runners
    let list_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/list",
            "body": json!({ "repo_full_name": "acme/demo" }).to_string()
        }),
        &svc,
    );
    assert_eq!(list_resp.get("status").and_then(Value::as_u64), Some(200));
    let list_body = parse_body_json(&list_resp)?;
    assert_eq!(list_body["count"].as_u64(), Some(1));
    assert_eq!(
        list_body["runners"][0]["name"].as_str(),
        Some("colab-t4-runner")
    );

    // 3. Launch runner on Colab (no online pull-worker -> returns ready notebook & token expiry)
    let launch_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch",
            "body": json!({
                "repo_full_name": "acme/demo",
                "runner_name": "colab-t4-runner",
                "gpu": "T4",
                "auto_provision": false
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(launch_resp.get("status").and_then(Value::as_u64), Some(200));
    let launch_body = parse_body_json(&launch_resp)?;
    assert_eq!(
        launch_body["launch"]["token_expires_at"].as_str(),
        Some("2026-12-12T10:59:00Z")
    );
    assert!(launch_body["launch"]["bundle"]["notebook"]["cells"].is_array());

    // 4. Dashboard HTML renders the GitHub Self-Hosted Runner card
    let ui_resp = handle_request(
        &json!({ "method": "GET", "path": "/ui?tab=accounts" }),
        &svc,
    );
    let html = ui_resp["body"].as_str().ok_or("missing ui html")?;
    for marker in [
        "ghr-repo",
        "ghr-account",
        "ghr-runner-token",
        "applyGhRunnerTemplate('org_cpu')",
        "launchGhRunnerOnColab()",
        "downloadGhRunnerNotebook()",
        "listGhRepoRunners()",
    ] {
        assert!(html.contains(marker), "missing UI marker: {marker}");
    }
    Ok(())
}

#[test]
fn github_runner_direct_token_launch_works_without_pat_for_org() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("direct_tok")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_700_000_000)),
    )?;

    // No GITHUB_TOKEN PAT saved — pasting registration_token directly works for an Org
    let launch_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-cpu-worker",
                "labels": "self-hosted,linux,colab,cpu",
                "gpu": "CPU",
                "registration_token": "AXXXX_DIRECT_RUNNER_TOK_42",
                "auto_provision": false
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(launch_resp.get("status").and_then(Value::as_u64), Some(200));
    let body = parse_body_json(&launch_resp)?;
    assert_eq!(
        body["launch"]["token_expires_at"].as_str(),
        Some("direct-token")
    );
    let cell = body["launch"]["bundle"]["colab_cell_snippet"]
        .as_str()
        .ok_or("missing cell")?;
    assert!(cell.contains("AXXXX_DIRECT_RUNNER_TOK_42"));
    assert!(cell.contains("https://github.com/giauphan-kingking"));

    // Reject quotes/newlines in registration_token
    let bad_tok = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/generate",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "registration_token": "bad\"token"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(bad_tok.get("status").and_then(Value::as_u64), Some(400));
    Ok(())
}

#[test]
fn github_runner_batch_launch_creates_unique_named_runners() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("batch_launch")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_700_000_000)),
    )?;

    let batch_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch-batch",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-cpu",
                "labels": "self-hosted,linux,colab,cpu",
                "gpu": "CPU",
                "count": 3,
                "registration_token": "AXXXX_BATCH_TOK_99",
                "auto_provision": false
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(batch_resp.get("status").and_then(Value::as_u64), Some(200));
    let body = parse_body_json(&batch_resp)?;
    assert_eq!(body["batch"]["count"].as_u64(), Some(3));
    let launched = body["batch"]["launched"]
        .as_array()
        .ok_or("missing launched array")?;
    assert_eq!(launched.len(), 3);
    assert_eq!(launched[0]["runner_name"].as_str(), Some("colab-cpu-1"));
    assert_eq!(launched[1]["runner_name"].as_str(), Some("colab-cpu-2"));
    assert_eq!(launched[2]["runner_name"].as_str(), Some("colab-cpu-3"));
    assert!(launched[2]["bundle"]["colab_cell_snippet"]
        .as_str()
        .is_some_and(|c| c.contains("AXXXX_BATCH_TOK_99")));

    // Out-of-range count rejected with 400
    let bad_count = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch-batch",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "count": 20,
                "registration_token": "AXXXX_BATCH_TOK_99"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(bad_count.get("status").and_then(Value::as_u64), Some(400));
    Ok(())
}

#[test]
fn github_runner_multi_repo_bulk_parse_and_launch() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("multi_repo")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_700_000_000)),
    )?;

    let bulk_text = "
# Personal repos + org mixed together
giauphan/my-video-agent = AXXXX_TOK_VIDEO x2
giauphan-kingking = AYYYY_TOK_ORG
./config.sh --url https://github.com/giauphan/gateway-modules --token AZZZZ_TOK_GW
";

    let resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch-multi",
            "body": json!({
                "bulk_text": bulk_text,
                "labels": "self-hosted,linux,colab,cpu",
                "gpu": "CPU",
                "auto_provision": false
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(resp.get("status").and_then(Value::as_u64), Some(200));
    let body = parse_body_json(&resp)?;
    assert_eq!(body["batch"]["count"].as_u64(), Some(4));
    let launched = body["batch"]["launched"]
        .as_array()
        .ok_or("missing launched")?;
    assert_eq!(launched.len(), 4);
    assert_eq!(
        launched[0]["runner_name"].as_str(),
        Some("my-video-agent-1")
    );
    assert_eq!(
        launched[1]["runner_name"].as_str(),
        Some("my-video-agent-2")
    );
    assert_eq!(
        launched[2]["runner_name"].as_str(),
        Some("giauphan-kingking-1")
    );
    assert_eq!(
        launched[3]["runner_name"].as_str(),
        Some("gateway-modules-1")
    );
    assert!(launched[3]["bundle"]["colab_cell_snippet"]
        .as_str()
        .is_some_and(|c| c.contains("AZZZZ_TOK_GW")
            && c.contains("https://github.com/giauphan/gateway-modules")));

    // Invalid line returns 400
    let bad = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch-multi",
            "body": json!({ "bulk_text": "not-a-valid-line-without-token" }).to_string()
        }),
        &svc,
    );
    assert_eq!(bad.get("status").and_then(Value::as_u64), Some(400));
    Ok(())
}

#[test]
fn saved_runner_targets_persist_in_sqlite_and_launch_all() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = std::env::temp_dir().join(format!(
        "colab-cron-saved-targets-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp)?;
    let db_path = tmp.join("gateway.db");
    let storage: Arc<dyn colab_cron::ports::ClusterStoragePort> = Arc::new(
        colab_cron::storage::SqliteClusterStorage::open(&db_path, &tmp)?,
    );
    let svc = ColabCronService::new(
        Arc::clone(&storage),
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_760_000_000)),
    )?;

    // 1. Upsert single target with registration token
    let upsert_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan/my-video-agent",
                "runner_name": "colab-video",
                "gpu": "CPU",
                "count": 2,
                "registration_token": "ASECRET_TOK_1"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(upsert_resp.get("status").and_then(Value::as_u64), Some(200));
    let upsert_body = parse_body_json(&upsert_resp)?;
    assert!(!upsert_resp.to_string().contains("ASECRET_TOK_1"));
    assert_eq!(
        upsert_body["target"]["has_registration_token"].as_bool(),
        Some(true)
    );

    // 2. Bulk upsert additional repos
    let bulk_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/bulk-upsert",
            "body": json!({
                "gpu": "CPU",
                "bulk_text": "giauphan-kingking = ASECRET_TOK_ORG\n./config.sh --url https://github.com/giauphan/gateway-modules --token ASECRET_TOK_GW"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(bulk_resp.get("status").and_then(Value::as_u64), Some(200));

    // 3. Reload from SQLite in a fresh service instance to prove DB persistence
    let storage2: Arc<dyn colab_cron::ports::ClusterStoragePort> = Arc::new(
        colab_cron::storage::SqliteClusterStorage::open(&db_path, &tmp)?,
    );
    let svc2 = ColabCronService::new(
        storage2,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_760_000_100)),
    )?;
    let list_resp = handle_request(
        &json!({ "method": "GET", "path": "/github-runners/targets" }),
        &svc2,
    );
    assert_eq!(list_resp.get("status").and_then(Value::as_u64), Some(200));
    assert!(!list_resp.to_string().contains("ASECRET_TOK_1"));
    let list_body = parse_body_json(&list_resp)?;
    let targets = list_body["targets"]
        .as_array()
        .ok_or("missing targets array")?;
    assert_eq!(targets.len(), 3);

    // 4. Launch all saved targets (2 + 1 + 1 = 4 runners)
    let launch_all = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/launch-all",
            "body": json!({ "auto_provision": false }).to_string()
        }),
        &svc2,
    );
    assert_eq!(launch_all.get("status").and_then(Value::as_u64), Some(200));
    let la_body = parse_body_json(&launch_all)?;
    assert_eq!(la_body["count"].as_u64(), Some(4));

    // 5. Delete one target and confirm 2 remain
    let del_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/delete",
            "body": json!({ "id": "giauphan-kingking" }).to_string()
        }),
        &svc2,
    );
    assert_eq!(del_resp.get("status").and_then(Value::as_u64), Some(200));
    assert_eq!(svc2.list_saved_runner_targets()?.len(), 2);

    // 6. UI JS regression check: saved target launch calls renderGhRunnerBatchList (never undefined)
    let html = colab_cron::ui::render_dashboard_html(&svc2);
    assert!(html.contains("function renderGhRunnerBatchList("));
    assert!(!html.contains("renderGhRunnerBatchResult"));

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

struct MockHeadlessColabApi {
    executed: std::sync::Mutex<Vec<(String, String, String)>>,
}

impl colab_cron::ports::ColabApiPort for MockHeadlessColabApi {
    fn list_runtimes(
        &self,
        _account: &colab_cron::domain::ColabAccount,
    ) -> Result<Vec<colab_cron::ports::ColabRuntimeInfo>, colab_cron::domain::DomainError> {
        Ok(Vec::new())
    }

    fn create_runtime(
        &self,
        _account: &colab_cron::domain::ColabAccount,
        gpu: &colab_cron::domain::GpuType,
        request_id: &str,
    ) -> Result<colab_cron::ports::ColabRuntimeInfo, colab_cron::domain::DomainError> {
        Ok(colab_cron::ports::ColabRuntimeInfo {
            name: format!("runtimes/{request_id}"),
            state: "RUNNING".to_string(),
            machine_type: format!("{gpu:?}"),
            accelerator: None,
            proxy_url: None,
            proxy_token: None,
        })
    }

    fn delete_runtime(
        &self,
        _account: &colab_cron::domain::ColabAccount,
        _runtime_name: &str,
    ) -> Result<(), colab_cron::domain::DomainError> {
        Ok(())
    }

    fn check_auth_status(
        &self,
        _account: &colab_cron::domain::ColabAccount,
    ) -> Result<String, colab_cron::domain::DomainError> {
        Ok("active".to_string())
    }

    fn execute_script_on_session(
        &self,
        account: &colab_cron::domain::ColabAccount,
        session_name: &str,
        _gpu: &colab_cron::domain::GpuType,
        python_script: &str,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<String, colab_cron::domain::DomainError> {
        if let Ok(mut guard) = self.executed.lock() {
            guard.push((
                account.id.as_str().to_string(),
                session_name.to_string(),
                python_script.to_string(),
            ));
        }
        Ok("STARTED pid=4242 alive=True".to_string())
    }
}

#[test]
fn headless_colab_cli_auto_boots_github_runner_session() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("headless_boot")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let mock_api = Arc::new(MockHeadlessColabApi {
        executed: std::sync::Mutex::new(Vec::new()),
    });
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_760_000_000)),
    )?
    .with_colab_api(Arc::clone(&mock_api) as Arc<dyn colab_cron::ports::ColabApiPort>);

    // Save a logged-in Google Colab account
    let acct_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/upsert",
            "body": json!({
                "id": "acct-headless",
                "email": "headless@example.com",
                "access_token": "ya29.mock-oauth-token",
                "preferred_gpu": "CPU"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(acct_resp.get("status").and_then(Value::as_u64), Some(200));

    // Launch a GitHub Actions runner with auto_provision=true (no online pull-workers)
    let launch_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/launch",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-auto-1",
                "gpu": "CPU",
                "registration_token": "AHEADLESS_TOK_99",
                "auto_provision": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(launch_resp.get("status").and_then(Value::as_u64), Some(200));
    let body = parse_body_json(&launch_resp)?;
    assert_eq!(
        body["launch"]["dispatched_task_id"].as_str(),
        Some("colab-session:colab-auto-1")
    );
    assert!(body["launch"]["status_message"]
        .as_str()
        .is_some_and(|m| m.contains("Booted Colab session") && m.contains("STARTED pid=4242")));

    let calls = mock_api
        .executed
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "acct-headless");
    assert_eq!(calls[0].1, "colab-auto-1");
    assert!(calls[0].2.contains("AHEADLESS_TOK_99"));
    assert!(calls[0].2.contains("nohup"));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

struct MockWatchdogGitHubApi {
    online_runners: std::sync::Mutex<Vec<colab_cron::ports::GitHubActionsRunnerInfo>>,
}

impl colab_cron::ports::GitHubActionsPort for MockWatchdogGitHubApi {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<colab_cron::ports::GitHubRegistrationToken, colab_cron::domain::DomainError> {
        Ok(colab_cron::ports::GitHubRegistrationToken {
            token: "AFRESH_PAT_TOKEN_777".to_string(),
            expires_at: "2026-12-12T16:00:00Z".to_string(),
        })
    }

    fn list_repo_runners(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<colab_cron::ports::GitHubActionsRunnerInfo>, colab_cron::domain::DomainError>
    {
        Ok(self.online_runners.lock().map_or_default(|g| g.clone()))
    }
}

#[test]
fn keep_alive_watchdog_detects_offline_runners_and_heals_via_pat() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("keep_alive_watchdog")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let mock_colab = Arc::new(MockHeadlessColabApi {
        executed: std::sync::Mutex::new(Vec::new()),
    });
    let mock_gh = Arc::new(MockWatchdogGitHubApi {
        online_runners: std::sync::Mutex::new(vec![
            colab_cron::ports::GitHubActionsRunnerInfo {
                id: 101,
                name: "colab-keep-1".to_string(),
                os: "linux".to_string(),
                status: "online".to_string(),
                busy: false,
                labels: vec!["self-hosted".to_string(), "colab".to_string()],
            },
            colab_cron::ports::GitHubActionsRunnerInfo {
                id: 102,
                name: "colab-keep-2".to_string(),
                os: "linux".to_string(),
                status: "offline".to_string(),
                busy: false,
                labels: vec!["self-hosted".to_string(), "colab".to_string()],
            },
        ]),
    });
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_760_000_000)),
    )?
    .with_colab_api(Arc::clone(&mock_colab) as Arc<dyn colab_cron::ports::ColabApiPort>)
    .with_github_actions(Arc::clone(&mock_gh) as Arc<dyn colab_cron::ports::GitHubActionsPort>);

    // 1. Save PAT + Colab account + Saved Runner Target (count=2, keep_alive=true)
    svc.set_secret("GITHUB_TOKEN", "ghp_watchdog_pat")?;
    let acct_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/upsert",
            "body": json!({
                "id": "acct-wd",
                "access_token": "ya29.wd-token",
                "preferred_gpu": "CPU"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(acct_resp.get("status").and_then(Value::as_u64), Some(200));

    let save_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-keep",
                "gpu": "CPU",
                "count": 2,
                "keep_alive": true,
                "check_interval_secs": 120
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(save_resp.get("status").and_then(Value::as_u64), Some(200));

    // 2. Run tick() -> detects only colab-keep-1 is online, auto-heals ONLY colab-keep-2 via PAT!
    svc.tick()?;
    let calls = mock_colab
        .executed
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone();
    assert_eq!(calls.len(), 1, "must boot only the 1 missing runner");
    assert_eq!(calls[0].1, "colab-keep-2");
    assert!(calls[0].2.contains("AFRESH_PAT_TOKEN_777"));

    // 3. Once both are online, forced heal does not boot any extra sessions
    if let Ok(mut g) = mock_gh.online_runners.lock() {
        g[1].status = "online".to_string();
    }
    let heal_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/heal",
            "body": json!({ "force": true }).to_string()
        }),
        &svc,
    );
    assert_eq!(heal_resp.get("status").and_then(Value::as_u64), Some(200));
    let heal_body = parse_body_json(&heal_resp)?;
    assert_eq!(heal_body["report"]["healed_runners"].as_u64(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

struct MockCleanupColabApi {
    cleaned: std::sync::Mutex<Vec<(String, Vec<String>, bool)>>,
}

impl colab_cron::ports::ColabApiPort for MockCleanupColabApi {
    fn list_runtimes(
        &self,
        _account: &colab_cron::domain::ColabAccount,
    ) -> Result<Vec<colab_cron::ports::ColabRuntimeInfo>, colab_cron::domain::DomainError> {
        Ok(Vec::new())
    }
    fn create_runtime(
        &self,
        _account: &colab_cron::domain::ColabAccount,
        _gpu: &colab_cron::domain::GpuType,
        request_id: &str,
    ) -> Result<colab_cron::ports::ColabRuntimeInfo, colab_cron::domain::DomainError> {
        Ok(colab_cron::ports::ColabRuntimeInfo {
            name: request_id.to_string(),
            state: "RUNNING".to_string(),
            machine_type: "CPU".to_string(),
            accelerator: None,
            proxy_url: None,
            proxy_token: None,
        })
    }
    fn delete_runtime(
        &self,
        _account: &colab_cron::domain::ColabAccount,
        _runtime_name: &str,
    ) -> Result<(), colab_cron::domain::DomainError> {
        Ok(())
    }
    fn check_auth_status(
        &self,
        _account: &colab_cron::domain::ColabAccount,
    ) -> Result<String, colab_cron::domain::DomainError> {
        Ok("active".to_string())
    }
    fn cleanup_trash_sessions(
        &self,
        account: &colab_cron::domain::ColabAccount,
        protected_online_names: &[String],
        prune_offline_named: bool,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<(usize, usize, Vec<String>), colab_cron::domain::DomainError> {
        if let Ok(mut g) = self.cleaned.lock() {
            g.push((
                account.id.as_str().to_string(),
                protected_online_names.to_vec(),
                prune_offline_named,
            ));
        }
        Ok((2, 1, Vec::new()))
    }
}

struct MockCleanupGitHubApi {
    deleted: std::sync::Mutex<Vec<(String, u64)>>,
}

impl colab_cron::ports::GitHubActionsPort for MockCleanupGitHubApi {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<colab_cron::ports::GitHubRegistrationToken, colab_cron::domain::DomainError> {
        Ok(colab_cron::ports::GitHubRegistrationToken {
            token: "ATOK".to_string(),
            expires_at: "2026-12-13T00:00:00Z".to_string(),
        })
    }
    fn list_repo_runners(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<colab_cron::ports::GitHubActionsRunnerInfo>, colab_cron::domain::DomainError>
    {
        Ok(vec![
            colab_cron::ports::GitHubActionsRunnerInfo {
                id: 201,
                name: "colab-cpu-worker-1".to_string(),
                os: "linux".to_string(),
                status: "online".to_string(),
                busy: true,
                labels: vec!["self-hosted".to_string()],
            },
            colab_cron::ports::GitHubActionsRunnerInfo {
                id: 202,
                name: "colab-cpu-worker-2".to_string(),
                os: "linux".to_string(),
                status: "offline".to_string(),
                busy: false,
                labels: vec!["self-hosted".to_string(), "colab".to_string()],
            },
            colab_cron::ports::GitHubActionsRunnerInfo {
                id: 203,
                name: "vps-unrelated-runner".to_string(),
                os: "linux".to_string(),
                status: "offline".to_string(),
                busy: false,
                labels: vec!["self-hosted".to_string()],
            },
        ])
    }
    fn delete_repo_runner(
        &self,
        repo_full_name: &str,
        runner_id: u64,
        _github_pat: &str,
    ) -> Result<(), colab_cron::domain::DomainError> {
        if let Ok(mut g) = self.deleted.lock() {
            g.push((repo_full_name.to_string(), runner_id));
        }
        Ok(())
    }
}

#[test]
fn cleanup_sessions_prunes_colab_trash_and_offline_github_runners_only(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("session_cleanup")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let mock_colab = Arc::new(MockCleanupColabApi {
        cleaned: std::sync::Mutex::new(Vec::new()),
    });
    let mock_gh = Arc::new(MockCleanupGitHubApi {
        deleted: std::sync::Mutex::new(Vec::new()),
    });
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_760_000_000)),
    )?
    .with_colab_api(Arc::clone(&mock_colab) as Arc<dyn colab_cron::ports::ColabApiPort>)
    .with_github_actions(Arc::clone(&mock_gh) as Arc<dyn colab_cron::ports::GitHubActionsPort>);

    svc.set_secret("GITHUB_TOKEN", "ghp_clean_pat")?;
    let acct_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/upsert",
            "body": json!({ "id": "acct-clean", "access_token": "ya29.tok", "preferred_gpu": "CPU" }).to_string()
        }),
        &svc,
    );
    assert_eq!(acct_resp.get("status").and_then(Value::as_u64), Some(200));
    let tgt_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({ "repo_full_name": "giauphan-kingking", "runner_name": "colab-cpu-worker", "count": 2 }).to_string()
        }),
        &svc,
    );
    assert_eq!(tgt_resp.get("status").and_then(Value::as_u64), Some(200));

    let resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/sessions/cleanup",
            "body": json!({ "prune_offline_named": true }).to_string()
        }),
        &svc,
    );
    assert_eq!(resp.get("status").and_then(Value::as_u64), Some(200));
    let body = parse_body_json(&resp)?;
    assert_eq!(body["report"]["accounts_scanned"].as_u64(), Some(1));
    assert_eq!(body["report"]["orphans_reclaimed"].as_u64(), Some(2));
    assert_eq!(body["report"]["offline_named_reclaimed"].as_u64(), Some(1));
    assert_eq!(body["report"]["github_offline_removed"].as_u64(), Some(1));

    let cleaned = mock_colab.cleaned.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(cleaned.len(), 1);
    assert!(cleaned[0].1.contains(&"colab-cpu-worker-1".to_string()));
    assert!(cleaned[0].2);

    // Only Colab-owned offline runner #202 is deleted; unrelated VPS runner #203 is untouched!
    let deleted = mock_gh.deleted.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(deleted, vec![("giauphan-kingking".to_string(), 202)]);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

struct MockFailoverColabApi {
    events: std::sync::Mutex<Vec<String>>,
    booted: std::sync::Mutex<Vec<(String, String)>>,
}

impl colab_cron::ports::ColabApiPort for MockFailoverColabApi {
    fn list_runtimes(
        &self,
        _account: &colab_cron::domain::ColabAccount,
    ) -> Result<Vec<colab_cron::ports::ColabRuntimeInfo>, colab_cron::domain::DomainError> {
        Ok(Vec::new())
    }
    fn create_runtime(
        &self,
        _account: &colab_cron::domain::ColabAccount,
        _gpu: &colab_cron::domain::GpuType,
        request_id: &str,
    ) -> Result<colab_cron::ports::ColabRuntimeInfo, colab_cron::domain::DomainError> {
        Ok(colab_cron::ports::ColabRuntimeInfo {
            name: request_id.to_string(),
            state: "RUNNING".to_string(),
            machine_type: "CPU".to_string(),
            accelerator: None,
            proxy_url: None,
            proxy_token: None,
        })
    }
    fn delete_runtime(
        &self,
        _account: &colab_cron::domain::ColabAccount,
        _runtime_name: &str,
    ) -> Result<(), colab_cron::domain::DomainError> {
        Ok(())
    }
    fn check_auth_status(
        &self,
        _account: &colab_cron::domain::ColabAccount,
    ) -> Result<String, colab_cron::domain::DomainError> {
        Ok("ok".to_string())
    }
    fn execute_script_on_session(
        &self,
        account: &colab_cron::domain::ColabAccount,
        session_name: &str,
        _gpu: &colab_cron::domain::GpuType,
        _python_code: &str,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<String, colab_cron::domain::DomainError> {
        if let Ok(mut ev) = self.events.lock() {
            ev.push(format!("boot:{}:{session_name}", account.id));
        }
        if account.id.as_str() == "acct-full" {
            return Err(colab_cron::domain::DomainError::Dispatch(
                "[colab] Allocation refused (precondition failed). Too many active sessions (412)."
                    .to_string(),
            ));
        }
        if let Ok(mut b) = self.booted.lock() {
            b.push((account.id.as_str().to_string(), session_name.to_string()));
        }
        Ok(format!("booted {session_name} on {}", account.id))
    }
    fn cleanup_trash_sessions(
        &self,
        account: &colab_cron::domain::ColabAccount,
        _protected_online: &[String],
        _prune_offline_named: bool,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<(usize, usize, Vec<String>), colab_cron::domain::DomainError> {
        if let Ok(mut ev) = self.events.lock() {
            ev.push(format!("clean:{}", account.id));
        }
        if account.id.as_str() == "acct-full" {
            return Ok((1, 1, Vec::new()));
        }
        Ok((0, 0, Vec::new()))
    }
}

#[test]
fn keep_alive_auto_cleans_and_fails_over_across_accounts_until_enough() -> Result<(), Box<dyn Error>>
{
    let dir = temp_dir("auto_clean_failover")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let mock_colab = Arc::new(MockFailoverColabApi {
        events: std::sync::Mutex::new(Vec::new()),
        booted: std::sync::Mutex::new(Vec::new()),
    });
    let mock_gh = Arc::new(MockCleanupGitHubApi {
        deleted: std::sync::Mutex::new(Vec::new()),
    });
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_760_000_000)),
    )?
    .with_colab_api(Arc::clone(&mock_colab) as Arc<dyn colab_cron::ports::ColabApiPort>)
    .with_github_actions(Arc::clone(&mock_gh) as Arc<dyn colab_cron::ports::GitHubActionsPort>);

    svc.set_secret("GITHUB_TOKEN", "ghp_failover_pat")?;
    for acct_id in ["acct-full", "acct-ok-1", "acct-ok-2"] {
        let resp = handle_request(
            &json!({
                "method": "POST",
                "path": "/accounts/upsert",
                "body": json!({
                    "id": acct_id,
                    "access_token": format!("ya29.{acct_id}"),
                    "preferred_gpu": "CPU"
                }).to_string()
            }),
            &svc,
        );
        assert_eq!(resp.get("status").and_then(Value::as_u64), Some(200));
    }

    // Target wants 4 runners; MockCleanupGitHubApi has colab-cpu-worker-1 online & #202 offline
    let tgt_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-cpu-worker",
                "gpu": "CPU",
                "count": 4,
                "keep_alive": true,
                "check_interval_secs": 120
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(tgt_resp.get("status").and_then(Value::as_u64), Some(200));

    let heal_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/heal",
            "body": json!({ "force": true }).to_string()
        }),
        &svc,
    );
    assert_eq!(heal_resp.get("status").and_then(Value::as_u64), Some(200));
    let body = parse_body_json(&heal_resp)?;

    // 1. Auto-cleanup ran first and cleaned both Colab trash & offline GitHub runner #202
    assert_eq!(body["report"]["orphans_reclaimed"].as_u64(), Some(1));
    assert_eq!(body["report"]["offline_named_reclaimed"].as_u64(), Some(1));
    assert_eq!(body["report"]["github_offline_removed"].as_u64(), Some(1));
    assert_eq!(body["report"]["healed_runners"].as_u64(), Some(3));

    // 2. Verify cleanup happened strictly BEFORE any boot call
    let events = mock_colab.events.lock().map_err(|_| "poisoned")?.clone();
    let first_boot = events
        .iter()
        .position(|e| e.starts_with("boot:"))
        .ok_or("expected boot event")?;
    let last_clean = events
        .iter()
        .rposition(|e| e.starts_with("clean:"))
        .ok_or("expected clean event")?;
    assert!(
        last_clean < first_boot,
        "cleanup must finish before booting missing runners: {events:?}"
    );

    // 3. Verify all 3 missing slots (2, 3, 4) booted by failing over from acct-full to acct-ok-*
    let booted = mock_colab.booted.lock().map_err(|_| "poisoned")?.clone();
    let mut booted_names: Vec<&str> = booted.iter().map(|(_, n)| n.as_str()).collect();
    booted_names.sort_unstable();
    assert_eq!(
        booted_names,
        vec![
            "colab-cpu-worker-2",
            "colab-cpu-worker-3",
            "colab-cpu-worker-4"
        ]
    );
    assert!(
        booted.iter().all(|(acct, _)| acct != "acct-full"),
        "full account must be failed over away from"
    );

    // 4. Verify offline GitHub runner #202 was auto-deleted during the keep-alive cycle
    let deleted = mock_gh.deleted.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(deleted, vec![("giauphan-kingking".to_string(), 202)]);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn keep_alive_cross_process_lock_prevents_concurrent_stampede() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("keepalive_xproc_lock")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let mock_colab = Arc::new(MockFailoverColabApi {
        events: std::sync::Mutex::new(Vec::new()),
        booted: std::sync::Mutex::new(Vec::new()),
    });
    let mock_gh = Arc::new(MockCleanupGitHubApi {
        deleted: std::sync::Mutex::new(Vec::new()),
    });
    let now = 1_760_000_000_u64;
    let svc = ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(now)),
    )?
    .with_colab_api(Arc::clone(&mock_colab) as Arc<dyn colab_cron::ports::ColabApiPort>)
    .with_github_actions(Arc::clone(&mock_gh) as Arc<dyn colab_cron::ports::GitHubActionsPort>);

    svc.set_secret("GITHUB_TOKEN", "ghp_lock_pat")?;
    let acct_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/upsert",
            "body": json!({ "id": "acct-ok-1", "access_token": "ya29.lock", "preferred_gpu": "CPU" }).to_string()
        }),
        &svc,
    );
    assert_eq!(acct_resp.get("status").and_then(Value::as_u64), Some(200));
    let tgt_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-runners/targets/upsert",
            "body": json!({
                "repo_full_name": "giauphan-kingking",
                "runner_name": "colab-cpu-worker",
                "count": 2,
                "keep_alive": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(tgt_resp.get("status").and_then(Value::as_u64), Some(200));

    // Simulate a LIVE sibling colab-cron worker process holding a fresh lock
    let lock_path = dir.join(".state").join("colab-cron-keepalive.lock");
    std::fs::write(&lock_path, format!("{}:{now}\n", std::process::id()))?;
    let skipped = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(skipped.checked_targets, 0, "fresh live lock must skip");
    assert_eq!(skipped.healed_runners, 0);
    assert!(
        !skipped.errors.is_empty(),
        "manual force heal should report active lock contention"
    );
    assert!(mock_colab.events.lock().map_err(|_| "poisoned")?.is_empty());

    // Simulate a KILLED/reloaded worker (dead PID with FRESH timestamp) -> must recover immediately!
    std::fs::write(&lock_path, format!("999999999:{now}\n"))?;
    let recovered = svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(recovered.checked_targets, 1);
    assert_eq!(recovered.healed_runners, 1);
    assert!(
        !lock_path.exists(),
        "RAII lease must remove lock file on exit"
    );

    // Headless colab-cli boot must never poison account cooldown_until via legacy v1beta API
    let acct = svc
        .list_colab_accounts()?
        .into_iter()
        .find(|a| a.id.as_str() == "acct-ok-1")
        .ok_or("expected acct-ok-1")?;
    assert!(
        acct.cooldown_until.is_none(),
        "headless colab-cli boot must not set legacy cooldown_until"
    );

    // Live target query (?live=1) must report real-time GitHub Active/Idle/Offline counts
    let live_resp = handle_request(
        &json!({
            "method": "GET",
            "path": "/github-runners/targets?live=1"
        }),
        &svc,
    );
    assert_eq!(live_resp.get("status").and_then(Value::as_u64), Some(200));
    let live_body = parse_body_json(&live_resp)?;
    let t0 = &live_body["targets"][0];
    assert_eq!(t0["last_online_count"].as_u64(), Some(1));
    assert_eq!(t0["live_counts"]["active"].as_u64(), Some(1));
    assert_eq!(t0["live_counts"]["idle"].as_u64(), Some(0));
    assert_eq!(t0["live_counts"]["offline"].as_u64(), Some(1));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
