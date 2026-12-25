//! `v1.18.4` Regression & Performance Suite:
//! 1. Zero-Python Native Rust Colab Session Cleanup (`cleanup_account_colab_sessions_native_in`)
//!    via `/tun/m/assignments?authuser=0` + local `sessions.json` + `.hosted_runners.json`,
//!    automatic pruning of server-vanished `sessions.json` entries, shared-VM guest protection,
//!    unmatched-online-runner orphan protection, and automatic HTTP 401 OAuth token refresh —
//!    with **zero** external CLI subprocesses.
//! 2. Healthy Watchdog Fast-Path & Single-Snapshot Deduplication (`reconcile_saved_runner_targets`):
//!    once all due `keep_alive` targets satisfy `online >= desired` with `0` stale offline Colab
//!    runners, background `reconcile_saved_runner_targets(false)` skips `cleanup_all_colab_sessions`
//!    completely (`0` Colab API calls) for 15 minutes (`900s`) while immediately running full
//!    cleanup and healing whenever a stale offline runner appears, a runner drops missing,
//!    15 minutes elapse, or `force == true` (`Heal Now`) is requested.

use colab_cron::domain::{AccountId, ColabAccount, ColabAuthMode, DomainError, GpuType};
use colab_cron::ports::{
    ClockPort, ColabApiPort, ColabRuntimeInfo, GitHubActionsPort, GitHubActionsRunnerInfo,
    GitHubRegistrationToken, NoopDispatcher,
};
use colab_cron::service::gh_runner_targets::SaveRunnerTargetInput;
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::colab_cli_exec::read_tracked_account_sessions_in;
use colab_cron::transport::colab_orphan_reclaim::cleanup_account_colab_sessions_native_in;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type TestResult = Result<(), Box<dyn Error>>;

fn make_temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_v1184_{label}_{}",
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
        subscription_tier: "pro".to_string(),
        preferred_gpu: GpuType::Cpu,
        high_ram: false,
        background_execution: false,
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

fn read_http_head_and_body(stream: &mut std::net::TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 8192];
    let mut raw = Vec::new();
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                    let cl = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if raw.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
        }
    }
    String::from_utf8_lossy(&raw).to_string()
}

fn write_http_json(stream: &mut std::net::TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn spawn_mock_native_cleanup_server(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    unassigned: Arc<Mutex<Vec<String>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let req = read_http_head_and_body(&mut stream);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("GET /tun/m/assignments") {
                        let body = ")]}'\n{\"assignments\":[\
                            {\"endpoint\":\"m-s-online-host\",\"runtimeProxyInfo\":{\"url\":\"https://8080-m-s-online.colab.dev\",\"token\":\"tok1\"}},\
                            {\"endpoint\":\"m-s-offline-named\"},\
                            {\"endpoint\":\"m-s-orphan-trash\"}\
                        ]}";
                        write_http_json(&mut stream, "200 OK", body);
                    } else if first_line.starts_with("GET /tun/m/unassign/") {
                        write_http_json(&mut stream, "200 OK", ")]}'\n{\"token\":\"xsrf_v1184\"}");
                    } else if let Some(rest) = first_line.strip_prefix("POST /tun/m/unassign/") {
                        let ep = rest.split(['?', ' ']).next().unwrap_or("").to_string();
                        if req
                            .to_ascii_lowercase()
                            .contains("x-goog-colab-token: xsrf_v1184")
                        {
                            if let Ok(mut g) = unassigned.lock() {
                                g.push(ep);
                            }
                            write_http_json(&mut stream, "200 OK", "{}");
                        } else {
                            write_http_json(
                                &mut stream,
                                "403 Forbidden",
                                "{\"error\":\"missing xsrf\"}",
                            );
                        }
                    } else {
                        write_http_json(&mut stream, "404 Not Found", "{}");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    })
}

#[test]
fn v1184_native_cleanup_reclaims_orphans_and_offline_and_prunes_vanished_without_python(
) -> TestResult {
    let root = make_temp_dir("native_cleanup")?;
    let base_dir = root.join("colab_state");
    let acct_dir = base_dir.join("acct-native");
    fs::create_dir_all(&acct_dir)?;

    let sessions_json = json!({
        "sessions": {
            "colab-cpu-worker-1": { "endpoint": "m-s-online-host" },
            "colab-cpu-worker-9": { "endpoint": "m-s-offline-named" },
            "colab-cpu-worker-stale": { "endpoint": "m-s-vanished-on-google" }
        }
    });
    fs::write(
        acct_dir.join("sessions.json"),
        serde_json::to_vec_pretty(&sessions_json)?,
    )?;
    fs::write(
        acct_dir.join(".hosted_runners.json"),
        serde_json::to_vec_pretty(&json!({ "colab-cpu-worker-1": ["colab-cpu-worker-2"] }))?,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let unassigned = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let srv_handle =
        spawn_mock_native_cleanup_server(listener, Arc::clone(&stop), Arc::clone(&unassigned));

    let acct = make_account("acct-native")?;
    let protected_online = vec!["colab-cpu-worker-2".to_string()];
    let (orphans, offline, errors) = cleanup_account_colab_sessions_native_in(
        &base_dir,
        &format!("http://{addr}"),
        &acct,
        &protected_online,
        true,
        None,
    )?;

    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(orphans, 1);
    assert_eq!(offline, 1);

    let mut got_unassigned = unassigned.lock().map_err(|_| "poisoned")?.clone();
    got_unassigned.sort();
    assert_eq!(
        got_unassigned,
        vec![
            "m-s-offline-named".to_string(),
            "m-s-orphan-trash".to_string()
        ]
    );

    let updated_json: Value =
        serde_json::from_str(&fs::read_to_string(acct_dir.join("sessions.json"))?)?;
    let sess_obj = updated_json["sessions"]
        .as_object()
        .ok_or("missing sessions object")?;
    let remaining_keys: Vec<String> = sess_obj.keys().cloned().collect();
    assert_eq!(remaining_keys, vec!["colab-cpu-worker-1".to_string()]);

    let tracked_live =
        read_tracked_account_sessions_in(&base_dir, &acct).ok_or("missing .live_sessions.json")?;
    assert_eq!(tracked_live, vec!["colab-cpu-worker-2".to_string()]);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn v1184_native_cleanup_protects_unnamed_orphan_and_sessions_json_when_online_runner_unmatched(
) -> TestResult {
    let root = make_temp_dir("native_orphan_safety")?;
    let base_dir = root.join("colab_state");
    let acct_dir = base_dir.join("acct-safe");
    fs::create_dir_all(&acct_dir)?;

    // `colab-cpu-worker-1` is online on GitHub, but local `sessions.json` holds an outdated
    // endpoint `m-s-old-ep` while Colab's `/tun/m/assignments` reports `m-s-reassigned-live`.
    fs::write(
        acct_dir.join("sessions.json"),
        serde_json::to_vec_pretty(&json!({
            "sessions": { "colab-cpu-worker-1": { "endpoint": "m-s-old-ep" } }
        }))?,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let unassigned = Arc::new(Mutex::new(Vec::<String>::new()));
    let unassigned_srv = Arc::clone(&unassigned);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv_handle = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let req = read_http_head_and_body(&mut stream);
                    let first = req.lines().next().unwrap_or("");
                    if first.starts_with("GET /tun/m/assignments") {
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            ")]}'\n{\"assignments\":[{\"endpoint\":\"m-s-reassigned-live\"}]}",
                        );
                    } else if let Some(rest) = first.strip_prefix("POST /tun/m/unassign/") {
                        if let Ok(mut g) = unassigned_srv.lock() {
                            g.push(rest.split(['?', ' ']).next().unwrap_or("").to_string());
                        }
                        write_http_json(&mut stream, "200 OK", "{}");
                    } else {
                        write_http_json(&mut stream, "200 OK", ")]}'\n{\"token\":\"xsrf\"}");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let acct = make_account("acct-safe")?;
    let (orphans, offline, errors) = cleanup_account_colab_sessions_native_in(
        &base_dir,
        &format!("http://{addr}"),
        &acct,
        &["colab-cpu-worker-1".to_string()],
        true,
        None,
    )?;

    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(orphans, 0);
    assert_eq!(offline, 0);
    assert_eq!(
        *unassigned.lock().map_err(|_| "poisoned")?,
        Vec::<String>::new()
    );

    // Must keep `colab-cpu-worker-1` in `sessions.json` so future ticks continue protecting it!
    let updated: Value =
        serde_json::from_str(&fs::read_to_string(acct_dir.join("sessions.json"))?)?;
    assert!(updated["sessions"]["colab-cpu-worker-1"].is_object());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

fn spawn_mock_401_refresh_server(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let req = read_http_head_and_body(&mut stream);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("POST /oauth/token") {
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            "{\"access_token\":\"fresh_tok_1184\"}",
                        );
                    } else if !req.to_ascii_lowercase().contains("bearer fresh_tok_1184") {
                        write_http_json(&mut stream, "401 Unauthorized", "{\"error\":\"expired\"}");
                    } else if first_line.starts_with("GET /tun/m/assignments") {
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            ")]}'\n{\"assignments\":[{\"endpoint\":\"m-s-orphan-401\"}]}",
                        );
                    } else if first_line.starts_with("GET /tun/m/unassign/m-s-orphan-401") {
                        write_http_json(&mut stream, "200 OK", ")]}'\n{\"token\":\"xsrf_401\"}");
                    } else if first_line.starts_with("POST /tun/m/unassign/m-s-orphan-401") {
                        write_http_json(&mut stream, "200 OK", "{}");
                    } else {
                        write_http_json(&mut stream, "404 Not Found", "{}");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    })
}

#[test]
fn v1184_native_cleanup_refreshes_expired_401_token_automatically() -> TestResult {
    let root = make_temp_dir("native_401_refresh")?;
    let base_dir = root.join("colab_state");
    let cfg_dir = base_dir.join("acct-401").join(".config").join("colab-cli");
    fs::create_dir_all(&cfg_dir)?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;

    let token_json = json!({
        "type": "authorized_user",
        "token": "expired_tok_1184",
        "refresh_token": "refresh_tok_1184",
        "client_id": "cid_1184",
        "client_secret": "csec_1184",
        "token_uri": format!("http://{addr}/oauth/token")
    });
    fs::write(
        cfg_dir.join("token.json"),
        serde_json::to_vec_pretty(&token_json)?,
    )?;

    let stop = Arc::new(AtomicBool::new(false));
    let srv_handle = spawn_mock_401_refresh_server(listener, Arc::clone(&stop));

    let mut acct = make_account("acct-401")?;
    acct.access_token = Some("expired_tok_1184".to_string());
    acct.refresh_token = Some("refresh_tok_1184".to_string());

    let (orphans, offline, errors) = cleanup_account_colab_sessions_native_in(
        &base_dir,
        &format!("http://{addr}"),
        &acct,
        &[],
        true,
        Some(("cid_1184", "csec_1184")),
    )?;

    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(orphans, 1);
    assert_eq!(offline, 0);

    let refreshed_disk: Value =
        serde_json::from_str(&fs::read_to_string(cfg_dir.join("token.json"))?)?;
    assert_eq!(refreshed_disk["token"].as_str(), Some("fresh_tok_1184"));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

struct CountingColabApi {
    cleanup_calls: Arc<AtomicUsize>,
    booted_slots: Arc<Mutex<Vec<String>>>,
}

impl ColabApiPort for CountingColabApi {
    fn list_runtimes(&self, _account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        Ok(Vec::new())
    }

    fn create_runtime(
        &self,
        _account: &ColabAccount,
        _gpu: &GpuType,
        _request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        Err(DomainError::Dispatch("unused in fastpath test".into()))
    }

    fn delete_runtime(&self, _account: &ColabAccount, _name: &str) -> Result<(), DomainError> {
        Ok(())
    }

    fn check_auth_status(&self, _account: &ColabAccount) -> Result<String, DomainError> {
        Ok("ok".into())
    }

    fn execute_script_on_session(
        &self,
        _account: &ColabAccount,
        session_name: &str,
        _gpu: &GpuType,
        _python_script: &str,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<String, DomainError> {
        if let Ok(mut g) = self.booted_slots.lock() {
            g.push(session_name.to_string());
        }
        Ok(format!("booted:{session_name}"))
    }

    fn cleanup_trash_sessions(
        &self,
        _account: &ColabAccount,
        _protected_online_names: &[String],
        _prune_offline_named: bool,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<(usize, usize, Vec<String>), DomainError> {
        self.cleanup_calls.fetch_add(1, Ordering::SeqCst);
        Ok((0, 0, Vec::new()))
    }
}

struct DynamicGitHubApi {
    list_calls: Arc<AtomicUsize>,
    inject_stale_offline: Arc<AtomicBool>,
    drop_beta_slot_two: Arc<AtomicBool>,
    deleted_ids: Arc<Mutex<Vec<u64>>>,
}

impl GitHubActionsPort for DynamicGitHubApi {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Ok(GitHubRegistrationToken {
            token: "FASTPATH_REG_TOK".to_string(),
            expires_at: "2026-12-31T00:00:00Z".to_string(),
        })
    }

    fn list_repo_runners(
        &self,
        repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        let is_beta = repo_full_name.eq_ignore_ascii_case("acme/repo-beta");
        let base = if is_beta {
            "beta-worker"
        } else {
            "alpha-worker"
        };
        let mut out = vec![GitHubActionsRunnerInfo {
            id: 101,
            name: format!("{base}-1"),
            os: "Linux".into(),
            status: "online".into(),
            busy: true,
            labels: vec!["colab".into()],
        }];
        if !(is_beta && self.drop_beta_slot_two.load(Ordering::SeqCst)) {
            out.push(GitHubActionsRunnerInfo {
                id: 102,
                name: format!("{base}-2"),
                os: "Linux".into(),
                status: "online".into(),
                busy: false,
                labels: vec!["colab".into()],
            });
        }
        if is_beta && self.inject_stale_offline.load(Ordering::SeqCst) {
            out.push(GitHubActionsRunnerInfo {
                id: 999,
                name: "beta-worker-1-r54321".into(),
                os: "Linux".into(),
                status: "offline".into(),
                busy: false,
                labels: vec!["colab".into()],
            });
        }
        Ok(out)
    }

    fn delete_repo_runner(
        &self,
        _repo_full_name: &str,
        runner_id: u64,
        _github_pat: &str,
    ) -> Result<(), DomainError> {
        if let Ok(mut g) = self.deleted_ids.lock() {
            g.push(runner_id);
        }
        self.inject_stale_offline.store(false, Ordering::SeqCst);
        Ok(())
    }
}

struct FastPathHarness {
    dir: PathBuf,
    svc: ColabCronService,
    now_val: Arc<AtomicU64>,
    cleanup_calls: Arc<AtomicUsize>,
    gh_list_calls: Arc<AtomicUsize>,
    inject_stale_offline: Arc<AtomicBool>,
    drop_beta_slot_two: Arc<AtomicBool>,
    deleted_ids: Arc<Mutex<Vec<u64>>>,
    booted_slots: Arc<Mutex<Vec<String>>>,
}

fn setup_fastpath_harness(label: &str) -> Result<FastPathHarness, Box<dyn Error>> {
    let dir = make_temp_dir(label)?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let dispatcher = Arc::new(NoopDispatcher);
    let now_val = Arc::new(AtomicU64::new(1_770_000_000));
    let cleanup_calls = Arc::new(AtomicUsize::new(0));
    let gh_list_calls = Arc::new(AtomicUsize::new(0));
    let inject_stale_offline = Arc::new(AtomicBool::new(false));
    let drop_beta_slot_two = Arc::new(AtomicBool::new(false));
    let deleted_ids = Arc::new(Mutex::new(Vec::new()));
    let booted_slots = Arc::new(Mutex::new(Vec::new()));

    let svc = ColabCronService::new(
        storage,
        dispatcher.clone(),
        dispatcher,
        Arc::new(MutableClock(Arc::clone(&now_val))),
    )?
    .with_colab_api(Arc::new(CountingColabApi {
        cleanup_calls: Arc::clone(&cleanup_calls),
        booted_slots: Arc::clone(&booted_slots),
    }))
    .with_github_actions(Arc::new(DynamicGitHubApi {
        list_calls: Arc::clone(&gh_list_calls),
        inject_stale_offline: Arc::clone(&inject_stale_offline),
        drop_beta_slot_two: Arc::clone(&drop_beta_slot_two),
        deleted_ids: Arc::clone(&deleted_ids),
    }));

    svc.set_secret("GITHUB_TOKEN", "ghp_fastpath_1184")?;
    for id in ["acct-1", "acct-2", "acct-3"] {
        svc.upsert_colab_account(make_account(id)?)?;
    }
    for (repo, runner) in [
        ("org-alpha", "alpha-worker"),
        ("acme/repo-beta", "beta-worker"),
    ] {
        svc.upsert_saved_runner_target(&SaveRunnerTargetInput {
            id: None,
            repo_full_name: repo.to_string(),
            runner_name: runner.to_string(),
            labels: vec!["self-hosted".into(), "linux".into(), "colab".into()],
            gpu: GpuType::Cpu,
            ephemeral: false,
            count: 2,
            account_id: None,
            github_secret_name: "GITHUB_TOKEN".to_string(),
            registration_token: None,
            keep_alive: Some(true),
            check_interval_secs: Some(60),
        })?;
    }

    Ok(FastPathHarness {
        dir,
        svc,
        now_val,
        cleanup_calls,
        gh_list_calls,
        inject_stale_offline,
        drop_beta_slot_two,
        deleted_ids,
        booted_slots,
    })
}

#[test]
fn v1184_healthy_fast_path_skips_cleanup_until_15m_sweep_or_offline_runner_or_force() -> TestResult
{
    let h = setup_fastpath_harness("healthy_fastpath")?;

    // 1. Initial tick (`last_full_cleanup_at == 0`) runs 1 initial sweep across 3 accounts.
    let rep1 = h.svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep1.checked_targets, 2);
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 3);

    // 2. Next due tick (+120s, < 900s, all 4 runners online & 0 offline): Healthy Fast-Path!
    h.now_val.fetch_add(120, Ordering::SeqCst);
    let gh_before = h.gh_list_calls.load(Ordering::SeqCst);
    let rep2 = h.svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep2.checked_targets, 2);
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 3);
    assert_eq!(h.gh_list_calls.load(Ordering::SeqCst) - gh_before, 2);

    // 3. Stale `offline` Colab runner appears on `acme/repo-beta`: fast-path yields to cleanup!
    h.now_val.fetch_add(120, Ordering::SeqCst);
    h.inject_stale_offline.store(true, Ordering::SeqCst);
    let rep3 = h.svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep3.github_offline_removed, 1);
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 6);
    assert_eq!(*h.deleted_ids.lock().map_err(|_| "poisoned")?, vec![999]);

    // 4. Healthy again (+120s, < 900s since step 3): fast-path skips Colab cleanup again!
    h.now_val.fetch_add(120, Ordering::SeqCst);
    let rep4 = h.svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep4.checked_targets, 2);
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 6);

    // 5. After 15 minutes (+900s since step 3), periodic sweep runs once, then fast-path resumes!
    h.now_val.fetch_add(800, Ordering::SeqCst);
    let rep5 = h.svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep5.checked_targets, 2);
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 9);

    h.now_val.fetch_add(120, Ordering::SeqCst);
    let rep6 = h.svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep6.checked_targets, 2);
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 9);

    // 6. Manual `Heal Now` (`force = true`) always runs full cleanup immediately.
    let rep7 = h.svc.reconcile_saved_runner_targets(true)?;
    assert_eq!(rep7.checked_targets, 2);
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 12);

    let _ = fs::remove_dir_all(&h.dir);
    Ok(())
}

#[test]
fn v1184_healthy_fast_path_immediately_exits_and_heals_when_one_runner_drops_missing() -> TestResult
{
    let h = setup_fastpath_harness("fastpath_drop_heal")?;

    // Initial tick stamps full cleanup (`cleanup_calls == 3`), next tick (+120s) fast-paths (`3`).
    let _ = h.svc.reconcile_saved_runner_targets(false)?;
    h.now_val.fetch_add(120, Ordering::SeqCst);
    let _ = h.svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 3);

    // Still inside 15m window (+120s), `beta-worker-2` drops missing (`1/2 online`):
    // Watchdog MUST immediately exit fast-path, run cleanup (`6`), and heal `beta-worker-2`!
    h.now_val.fetch_add(120, Ordering::SeqCst);
    h.drop_beta_slot_two.store(true, Ordering::SeqCst);
    let rep = h.svc.reconcile_saved_runner_targets(false)?;
    assert_eq!(rep.checked_targets, 2);
    assert_eq!(rep.healed_runners, 1);
    assert_eq!(h.cleanup_calls.load(Ordering::SeqCst), 6);
    assert_eq!(
        *h.booted_slots.lock().map_err(|_| "poisoned")?,
        vec!["beta-worker-2".to_string()]
    );

    let targets = h.svc.list_saved_runner_targets()?;
    let beta = targets
        .iter()
        .find(|t| t.repo_full_name == "acme/repo-beta")
        .ok_or("missing acme/repo-beta")?;
    assert_eq!(
        beta.last_heal_message.as_deref(),
        Some("Auto-healed 1 missing runner(s) (1 -> 2/2 online/booting)")
    );

    let _ = fs::remove_dir_all(&h.dir);
    Ok(())
}
