//! `v1.18.6` Regression Suite:
//! 1. Organization-Target Child Repository Offline Runner Cleanup: when a `SavedRunnerTarget`
//!    points to a GitHub Organization (e.g. `giauphan-kingking`), cleanup discovers non-archived
//!    child repositories (`giauphan-kingking/KPAH`) via `list_org_repos` and removes stale
//!    `offline` (`busy == false`) Colab runners (`ci-rec-*` with `colab` label, `colab-cpu-rec-*`,
//!    and `colab-cpu-worker-2` even when registered without a custom `colab` label) while strictly
//!    preserving `online`, `busy`, and unrelated non-Colab runners (`dedicated-vps-ubuntu`).
//! 2. Multi-Page GitHub REST API Pagination (`LiveGitHubActionsAdapter`): `list_repo_runners`
//!    and `list_org_repos` walk `page=1..=N` (`per_page=100`) so `> 100` accumulated offline
//!    runners are swept completely in one pass.
//! 3. Periodic 15m Cleanup & Instant `POST /github-runners/prune-offline` HTTP Route: ensures
//!    daemon ticks execute periodic full cleanup even when `due_targets` is empty between
//!    target intervals, and supports instant `github_only` offline runner pruning.

use colab_cron::domain::{DomainError, GpuType};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{
    ClockPort, GitHubActionsPort, GitHubActionsRunnerInfo, GitHubRegistrationToken,
    NoopColabApiAdapter, NoopDispatcher,
};
use colab_cron::service::gh_runner_targets::SaveRunnerTargetInput;
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::github_actions::LiveGitHubActionsAdapter;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type TestResult = Result<(), Box<dyn Error>>;

fn make_temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_v1186_{label}_{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

struct MutableClock(Arc<AtomicU64>);

impl ClockPort for MutableClock {
    fn now_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct OrgAndChildRepoGitHubMock {
    deleted: Arc<Mutex<Vec<(String, u64)>>>,
}

impl GitHubActionsPort for OrgAndChildRepoGitHubMock {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Ok(GitHubRegistrationToken {
            token: "TOK_V1186".to_string(),
            expires_at: "2026-12-31T00:00:00Z".to_string(),
        })
    }

    fn list_org_repos(&self, org: &str, _github_pat: &str) -> Result<Vec<String>, DomainError> {
        if org.eq_ignore_ascii_case("giauphan-kingking") {
            Ok(vec![
                "giauphan-kingking/KPAH".to_string(),
                "giauphan-kingking/register-muse-ai-with-mumu".to_string(),
            ])
        } else {
            Ok(Vec::new())
        }
    }

    fn list_repo_runners(
        &self,
        repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        if repo_full_name.eq_ignore_ascii_case("giauphan-kingking") {
            Ok(vec![
                GitHubActionsRunnerInfo {
                    id: 1,
                    name: "colab-cpu-worker-1".into(),
                    os: "Linux".into(),
                    status: "online".into(),
                    busy: true,
                    labels: vec!["self-hosted".into(), "colab".into(), "cpu".into()],
                },
                GitHubActionsRunnerInfo {
                    id: 2,
                    name: "colab-cpu-worker-2".into(),
                    os: "Linux".into(),
                    status: "online".into(),
                    busy: false,
                    labels: vec!["self-hosted".into(), "colab".into(), "cpu".into()],
                },
            ])
        } else if repo_full_name.eq_ignore_ascii_case("giauphan-kingking/KPAH") {
            Ok(vec![
                GitHubActionsRunnerInfo {
                    id: 201,
                    name: "ci-rec-1413-a".into(),
                    os: "Linux".into(),
                    status: "offline".into(),
                    busy: false,
                    labels: vec![
                        "self-hosted".into(),
                        "Linux".into(),
                        "X64".into(),
                        "colab".into(),
                        "cpu".into(),
                    ],
                },
                GitHubActionsRunnerInfo {
                    id: 202,
                    name: "colab-cpu-rec-c1".into(),
                    os: "Linux".into(),
                    status: "offline".into(),
                    busy: false,
                    labels: vec![
                        "self-hosted".into(),
                        "Linux".into(),
                        "X64".into(),
                        "colab".into(),
                        "cpu".into(),
                    ],
                },
                GitHubActionsRunnerInfo {
                    id: 22,
                    name: "colab-cpu-worker-2".into(),
                    os: "Linux".into(),
                    status: "offline".into(),
                    busy: false,
                    labels: vec!["self-hosted".into(), "Linux".into(), "X64".into()],
                },
                GitHubActionsRunnerInfo {
                    id: 203,
                    name: "ci-rec-busy-job".into(),
                    os: "Linux".into(),
                    status: "offline".into(),
                    busy: true,
                    labels: vec!["self-hosted".into(), "colab".into()],
                },
                GitHubActionsRunnerInfo {
                    id: 204,
                    name: "ci-rec-live-apk".into(),
                    os: "Linux".into(),
                    status: "online".into(),
                    busy: false,
                    labels: vec!["self-hosted".into(), "colab".into()],
                },
                GitHubActionsRunnerInfo {
                    id: 205,
                    name: "dedicated-vps-ubuntu".into(),
                    os: "Linux".into(),
                    status: "offline".into(),
                    busy: false,
                    labels: vec!["self-hosted".into(), "Linux".into(), "X64".into()],
                },
            ])
        } else {
            Ok(Vec::new())
        }
    }

    fn delete_repo_runner(
        &self,
        repo_full_name: &str,
        runner_id: u64,
        _github_pat: &str,
    ) -> Result<(), DomainError> {
        if let Ok(mut guard) = self.deleted.lock() {
            guard.push((repo_full_name.to_string(), runner_id));
        }
        Ok(())
    }
}

#[test]
fn v1186_org_target_sweeps_child_repo_offline_runners_and_protects_online_busy_non_colab(
) -> TestResult {
    let dir = make_temp_dir("org_child_sweep")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let dispatcher = Arc::new(NoopDispatcher);
    let now_val = Arc::new(AtomicU64::new(1_797_830_000));
    let deleted = Arc::new(Mutex::new(Vec::<(String, u64)>::new()));

    let svc = ColabCronService::new(
        storage,
        dispatcher.clone(),
        dispatcher,
        Arc::new(MutableClock(Arc::clone(&now_val))),
    )?
    .with_colab_api(Arc::new(NoopColabApiAdapter))
    .with_github_actions(Arc::new(OrgAndChildRepoGitHubMock {
        deleted: Arc::clone(&deleted),
    }));

    svc.set_secret("GITHUB_TOKEN", "ghp_v1186_test_secret")?;
    svc.upsert_saved_runner_target(&SaveRunnerTargetInput {
        id: None,
        repo_full_name: "giauphan-kingking".to_string(),
        runner_name: "colab-cpu-worker".to_string(),
        labels: vec![
            "self-hosted".into(),
            "linux".into(),
            "colab".into(),
            "cpu".into(),
        ],
        gpu: GpuType::Cpu,
        count: 2,
        account_id: None,
        ephemeral: false,
        github_secret_name: "GITHUB_TOKEN".to_string(),
        registration_token: None,
        keep_alive: Some(true),
        check_interval_secs: Some(300),
    })?;

    let req = json!({
        "method": "POST",
        "path": "/github-runners/prune-offline",
        "body": {}
    });
    let resp = handle_request(&req, &svc);
    assert_eq!(resp["status"].as_u64(), Some(200));
    let body_val: Value = serde_json::from_str(resp["body"].as_str().unwrap_or("{}"))?;
    assert_eq!(
        body_val["report"]["github_offline_removed"].as_u64(),
        Some(3)
    );

    let mut got = deleted.lock().map_err(|_| "poisoned")?.clone();
    got.sort_by_key(|(_, id)| *id);
    assert_eq!(
        got,
        vec![
            ("giauphan-kingking/KPAH".to_string(), 22),
            ("giauphan-kingking/KPAH".to_string(), 201),
            ("giauphan-kingking/KPAH".to_string(), 202),
        ]
    );

    if let Ok(mut g) = deleted.lock() {
        g.clear();
    }
    let _ = svc.reconcile_saved_runner_targets(false)?;
    if let Ok(mut g) = deleted.lock() {
        g.clear();
    }
    now_val.fetch_add(60, Ordering::SeqCst);
    let rep_idle = svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep_idle.github_offline_removed, 0);

    svc.toggle_saved_runner_keep_alive("giauphan-kingking", false, None)?;
    now_val.fetch_add(900, Ordering::SeqCst);
    let rep_periodic = svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep_periodic.github_offline_removed, 3);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn handle_mock_github_stream(mut stream: std::net::TcpStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    loop {
        let mut hdr = String::new();
        if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }

    let body = if first.contains("/orgs/test-org/repos") {
        json!([
            { "full_name": "test-org/active-repo", "archived": false },
            { "full_name": "test-org/archived-old", "archived": true }
        ])
        .to_string()
    } else if first.contains("/repos/test-org/active-repo/actions/runners")
        && first.contains("&page=1 ")
    {
        let page1: Vec<Value> = (1..=100_u64)
            .map(|id| {
                json!({
                    "id": id,
                    "name": format!("ci-rec-{id}"),
                    "os": "Linux",
                    "status": "offline",
                    "busy": false,
                    "labels": [{ "name": "colab" }]
                })
            })
            .collect();
        json!({ "total_count": 125, "runners": page1 }).to_string()
    } else if first.contains("/repos/test-org/active-repo/actions/runners")
        && first.contains("&page=2 ")
    {
        let page2: Vec<Value> = (101..=125_u64)
            .map(|id| {
                json!({
                    "id": id,
                    "name": format!("ci-rec-{id}"),
                    "os": "Linux",
                    "status": "offline",
                    "busy": false,
                    "labels": [{ "name": "colab" }]
                })
            })
            .collect();
        json!({ "total_count": 125, "runners": page2 }).to_string()
    } else {
        "{}".to_string()
    };

    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[test]
fn v1186_live_github_adapter_paginates_over_100_runners_and_filters_archived_org_repos(
) -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    std::thread::spawn(move || handle_mock_github_stream(stream));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let adapter = LiveGitHubActionsAdapter::new(Some(format!("http://{addr}")));
    let repos = adapter.list_org_repos("test-org", "ghp_tok")?;
    assert_eq!(repos, vec!["test-org/active-repo".to_string()]);

    let runners = adapter.list_repo_runners("test-org/active-repo", "ghp_tok")?;
    assert_eq!(runners.len(), 125);
    assert_eq!(runners[0].id, 1);
    assert_eq!(runners[124].id, 125);

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
    Ok(())
}
