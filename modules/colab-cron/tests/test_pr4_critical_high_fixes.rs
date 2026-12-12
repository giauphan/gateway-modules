use colab_cron::domain::{
    validate_external_url, DomainError, GpuType, JobStatus, Pipeline, PipelineId, PipelineJob,
    PipelineStep, RegisterWorkerInput, RunStatus, StepCondition, StepKind, TransportMode,
    TriggerSource, WorkerHardwareStats, WorkerId, WorkerStatus,
};
use colab_cron::handlers::{handle_request, handle_request_with_origin, TransportOrigin};
use colab_cron::ports::{
    ClockPort, ClusterSnapshot, ClusterStoragePort, NoopDispatcher, NotificationPort,
};
use colab_cron::rpc::parse_query_params;
use colab_cron::service::notebook_gen::{generate_colab_bootstrap_python, ColabBootstrapOptions};
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::crypto::decode_base64;
use colab_cron::transport::http_client::{resolve_and_validate_url, UreqWorkerDispatcher};
use colab_cron::transport::http_server::{sanitize_header_value, start_http_listener};
use ring::hmac;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct FakeClock(AtomicU64);
impl FakeClock {
    fn new(ts: u64) -> Self {
        Self(AtomicU64::new(ts))
    }
    fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}
impl ClockPort for FakeClock {
    fn now_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct ToggleFailStorage {
    fail_saves: AtomicBool,
    last_saved: Mutex<ClusterSnapshot>,
}
impl ToggleFailStorage {
    fn new() -> Self {
        Self {
            fail_saves: AtomicBool::new(false),
            last_saved: Mutex::new(ClusterSnapshot::default()),
        }
    }
}
impl ClusterStoragePort for ToggleFailStorage {
    fn load_snapshot(&self) -> Result<ClusterSnapshot, DomainError> {
        let guard = self
            .last_saved
            .lock()
            .map_err(|_| DomainError::Storage("poisoned".to_string()))?;
        Ok(guard.clone())
    }
    fn save_snapshot(&self, snapshot: &ClusterSnapshot) -> Result<(), DomainError> {
        if self.fail_saves.load(Ordering::SeqCst) {
            return Err(DomainError::Storage("simulated disk full".to_string()));
        }
        let mut guard = self
            .last_saved
            .lock()
            .map_err(|_| DomainError::Storage("poisoned".to_string()))?;
        *guard = snapshot.clone();
        Ok(())
    }
    fn save_artifact(
        &self,
        _run_id: &str,
        _name: &str,
        _bytes: &[u8],
    ) -> Result<(String, String), DomainError> {
        Err(DomainError::Storage("not used".to_string()))
    }
    fn read_artifact(&self, _run_id: &str, _name: &str) -> Result<Vec<u8>, DomainError> {
        Err(DomainError::Storage("not used".to_string()))
    }
}

fn temp_dir(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_pr4_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn new_service(
    dir: &std::path::Path,
) -> Result<(ColabCronService, Arc<FakeClock>), Box<dyn Error>> {
    let storage = Arc::new(FileStorageAdapter::try_new(dir)?);
    let noop = Arc::new(NoopDispatcher);
    let clock = Arc::new(FakeClock::new(1_767_225_600));
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&noop) as _,
        noop,
        Arc::clone(&clock) as _,
    )?;
    Ok((svc, clock))
}

fn make_job(id: &str, needs: &[&str], max_retries: u32) -> PipelineJob {
    PipelineJob {
        id: id.to_string(),
        name: format!("Job {id}"),
        needs: needs.iter().map(|s| (*s).to_string()).collect(),
        runs_on: vec!["colab".to_string()],
        required_gpu: None,
        matrix: BTreeMap::new(),
        steps: vec![PipelineStep {
            name: "step".to_string(),
            kind: StepKind::Shell,
            command: Some("echo ok".to_string()),
            params: BTreeMap::new(),
            timeout_secs: Some(60),
            continue_on_error: false,
        }],
        timeout_secs: 60,
        max_retries,
        allow_failure: false,
        condition: StepCondition::OnSuccess,
        working_dir: None,
        env: BTreeMap::new(),
    }
}

fn reg_a100_worker(
    id: &str,
    max_conc: u32,
    max_sess: u64,
) -> Result<RegisterWorkerInput, DomainError> {
    Ok(RegisterWorkerInput {
        id: WorkerId::parse(id)?,
        name: format!("Worker {id}"),
        account_label: "acct".to_string(),
        gpu_type: GpuType::A100,
        transport_mode: TransportMode::PullAgent,
        endpoint_url: None,
        labels: vec!["colab".to_string()],
        priority: 1,
        max_concurrent_jobs: max_conc,
        max_session_secs: max_sess,
        allow_private_endpoints: false,
    })
}

fn sign_github(secret: &str, body: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, body.as_bytes());
    let mut sig = String::from("sha256=");
    for b in tag.as_ref() {
        use std::fmt::Write;
        let _ = write!(sig, "{b:02x}");
    }
    sig
}

#[test]
fn query_parser_percent_decoding_handles_oauth_codes_and_urls() {
    let q = parse_query_params(
        "?code=4%2F0AfJohXn_test%2Bplus&state=st_123&orchestrator_url=https%3A%2F%2Fci.example.com%2Fcustom%2Fcolab-cron&label=gpu+a100&utf8=%E2%9C%85",
    );
    assert_eq!(
        q.get("code").and_then(Value::as_str),
        Some("4/0AfJohXn_test+plus")
    );
    assert_eq!(q.get("state").and_then(Value::as_str), Some("st_123"));
    assert_eq!(
        q.get("orchestrator_url").and_then(Value::as_str),
        Some("https://ci.example.com/custom/colab-cron")
    );
    assert_eq!(q.get("label").and_then(Value::as_str), Some("gpu a100"));
    assert_eq!(q.get("utf8").and_then(Value::as_str), Some("✅"));
}

#[test]
fn decode_base64_supports_unpadded_and_rejects_midstream_or_trailing_after_pad(
) -> Result<(), Box<dyn Error>> {
    assert_eq!(decode_base64("")?, b"");
    assert_eq!(decode_base64("YQ==")?, b"a");
    assert_eq!(decode_base64("YQ")?, b"a");
    assert_eq!(decode_base64("YWI=")?, b"ab");
    assert_eq!(decode_base64("YWI")?, b"ab");
    assert_eq!(decode_base64("YWJj")?, b"abc");
    assert_eq!(decode_base64("YWJjZA")?, b"abcd");
    assert_eq!(decode_base64("YWJjZGU")?, b"abcde");

    for invalid in ["Y", "YWJjZ", "YQ=A", "YQ==YWJj", "Y===", "====", "YQ="] {
        assert!(
            decode_base64(invalid).is_err(),
            "expected invalid base64 '{invalid}' to be rejected"
        );
    }
    Ok(())
}

#[test]
fn three_stage_dag_failure_propagates_skipped_in_single_pass() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("dag3")?;
    let (svc, _) = new_service(&dir)?;
    svc.register_worker(reg_a100_worker("wk-dag", 1, 3600)?)?;

    svc.upsert_pipeline(Pipeline {
        id: PipelineId::parse("dag-3stage")?,
        name: "3 Stage DAG".to_string(),
        description: String::new(),
        repo_url: None,
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: None,
        notify_webhook_url: None,
        jobs: vec![
            make_job("stage_a", &[], 0),
            make_job("stage_b", &["stage_a"], 0),
            make_job("stage_c", &["stage_b"], 0),
            make_job("stage_d", &["stage_c"], 0),
        ],
        created_at: 0,
        updated_at: 0,
    })?;

    let run = svc.trigger_pipeline(
        "dag-3stage",
        TriggerSource::Manual {
            actor: "t".to_string(),
        },
        None,
        None,
        BTreeMap::new(),
    )?;
    let claimed = svc.poll_next_job("wk-dag", None)?.ok_or("claim stage_a")?;
    let finished = svc.complete_job(
        run.id.as_str(),
        &claimed.exec_id,
        Some("wk-dag"),
        false,
        Some(1),
        &["compile error".to_string()],
        Some("stage_a failed"),
    )?;

    assert_eq!(finished.status, RunStatus::Failed);
    assert_eq!(finished.job_executions[0].status, JobStatus::Failed);
    assert_eq!(finished.job_executions[1].status, JobStatus::Skipped);
    assert_eq!(finished.job_executions[2].status, JobStatus::Skipped);
    assert_eq!(finished.job_executions[3].status, JobStatus::Skipped);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ssrf_blocks_nat64_ipv4_compat_reserved_zone_id_dns_and_redirects() -> Result<(), Box<dyn Error>>
{
    for blocked_url in [
        "http://[64:ff9b::7f00:1]/run",
        "http://[64:ff9b::8.8.8.8]/run",
        "http://[64:ff9b:1::1]/run",
        "http://[2001::1]/run",
        "http://[2001:db8::1]/run",
        "http://[::ffff:0:8.8.8.8]/run",
        "http://[::127.0.0.1]/run",
        "http://[::7f00:1]/run",
        "http://[::8.8.8.8]/run",
        "http://240.0.0.1/run",
        "http://250.1.2.3/run",
        "http://[fe80::1%eth0]/run",
        "http://[fe80::1%25eth0]/run",
        "http://0177.0.0.1/run",
        "http://2130706433/run",
    ] {
        let res = validate_external_url(blocked_url, false);
        assert!(
            matches!(res, Err(DomainError::SsrfBlocked { .. })),
            "expected SsrfBlocked for {blocked_url}, got {res:?}"
        );
    }

    assert!(validate_external_url("https://[2606:4700:4700::1111]/webhook", false).is_ok());
    assert!(matches!(
        resolve_and_validate_url("http://127.0.0.1:8080/health", false),
        Err(DomainError::SsrfBlocked { .. })
    ));

    let redirect_srv = TcpListener::bind(("127.0.0.1", 0))?;
    let port = redirect_srv.local_addr()?.port();
    let srv_handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = redirect_srv.accept() {
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let disp = UreqWorkerDispatcher::new(true, None);
    let redir_res = disp.send_webhook(&format!("http://127.0.0.1:{port}/hook"), r#"{"ok":true}"#);
    assert!(
        redir_res.is_err(),
        "302 redirect must be rejected, got {redir_res:?}"
    );
    let _ = srv_handle.join();
    Ok(())
}

#[test]
fn webhook_secret_ref_restricts_env_lookup_to_colab_cron_prefix() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("wh_env_prefix")?;
    let (svc, _) = new_service(&dir)?;

    std::env::set_var("UNPREFIXED_HOST_SECRET_KEY", "host_oracle_secret");
    std::env::set_var("COLAB_CRON_WEBHOOK_SECRET_ALLOWED", "prefixed_wh_secret");

    let mut bad_pipe = Pipeline {
        id: PipelineId::parse("pipe-unprefixed")?,
        name: "Unprefixed".to_string(),
        description: String::new(),
        repo_url: None,
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: Some("UNPREFIXED_HOST_SECRET_KEY".to_string()),
        notify_webhook_url: None,
        jobs: vec![make_job("build", &[], 0)],
        created_at: 0,
        updated_at: 0,
    };
    svc.upsert_pipeline(bad_pipe.clone())?;

    bad_pipe.id = PipelineId::parse("pipe-prefixed")?;
    bad_pipe.webhook_secret_ref = Some("COLAB_CRON_WEBHOOK_SECRET_ALLOWED".to_string());
    svc.upsert_pipeline(bad_pipe)?;

    let body = r#"{"ref":"refs/heads/main","after":"abcdef123456"}"#;
    let oracle_sig = sign_github("host_oracle_secret", body);
    let denied = handle_request(
        &json!({
            "method": "POST",
            "path": "/webhooks/github?pipeline_id=pipe-unprefixed",
            "headers": {"x-hub-signature-256": oracle_sig, "x-github-event": "push"},
            "body": body
        }),
        &svc,
    );
    assert_eq!(denied["status"], 401);

    let allowed_sig = sign_github("prefixed_wh_secret", body);
    let ok = handle_request(
        &json!({
            "method": "POST",
            "path": "/webhooks/github?pipeline_id=pipe-prefixed",
            "headers": {"x-hub-signature-256": allowed_sig, "x-github-event": "push"},
            "body": body
        }),
        &svc,
    );
    assert_eq!(ok["status"], 200);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn atomic_snapshot_persistence_rolls_back_ram_on_storage_failure() -> Result<(), Box<dyn Error>> {
    let storage = Arc::new(ToggleFailStorage::new());
    let noop = Arc::new(NoopDispatcher);
    let clock = Arc::new(FakeClock::new(1_767_225_600));
    let svc = ColabCronService::new(
        Arc::clone(&storage) as _,
        Arc::clone(&noop) as _,
        noop,
        clock,
    )?;

    svc.set_secret("GOOD_SECRET", "persisted_val")?;
    assert_eq!(svc.list_secrets()?.len(), 1);

    storage.fail_saves.store(true, Ordering::SeqCst);
    let err_res = svc.set_secret("FAILED_SECRET", "must_not_linger_in_ram");
    assert!(matches!(err_res, Err(DomainError::Storage(_))));

    let secrets = svc.list_secrets()?;
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].name.as_str(), "GOOD_SECRET");
    Ok(())
}

#[test]
fn worker_reregister_blank_gpu_and_log_artifact_ownership() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("wk_ownership")?;
    let (svc, _) = new_service(&dir)?;
    svc.register_worker(reg_a100_worker("wk-1", 1, 600)?)?;
    svc.register_worker(reg_a100_worker("wk-2", 1, 600)?)?;

    let after_hb = svc.heartbeat_worker(
        "wk-1",
        Some(WorkerHardwareStats {
            gpu_model: Some(String::new()),
            vram_mb: Some(40_960),
            ..WorkerHardwareStats::default()
        }),
        false,
    )?;
    assert_eq!(after_hb.gpu_type, GpuType::A100);

    svc.upsert_pipeline(Pipeline {
        id: PipelineId::parse("p-own")?,
        name: "Own Pipe".to_string(),
        description: String::new(),
        repo_url: None,
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: None,
        notify_webhook_url: None,
        jobs: vec![make_job("train", &[], 2)],
        created_at: 0,
        updated_at: 0,
    })?;

    let run = svc.trigger_pipeline(
        "p-own",
        TriggerSource::Manual {
            actor: "t".to_string(),
        },
        None,
        None,
        BTreeMap::new(),
    )?;
    let claimed = svc.poll_next_job("wk-1", None)?.ok_or("claim wk-1")?;
    assert_eq!(svc.list_workers()?[0].active_jobs, 1);

    assert!(matches!(
        svc.register_artifact(
            run.id.as_str(),
            &claimed.exec_id,
            Some("wk-2"),
            "stolen.bin",
            b"bad"
        ),
        Err(DomainError::Conflict(_))
    ));
    assert!(svc.read_artifact(run.id.as_str(), "stolen.bin").is_err());
    assert!(matches!(
        svc.ingest_job_logs(
            run.id.as_str(),
            &claimed.exec_id,
            Some("wk-2"),
            "stdout",
            &["hi".to_string()]
        ),
        Err(DomainError::Conflict(_))
    ));
    assert_eq!(
        svc.ingest_job_logs(
            run.id.as_str(),
            &claimed.exec_id,
            Some("wk-1"),
            "stdout",
            &["legit".to_string()]
        )?,
        1
    );

    let rereg = svc.register_worker(reg_a100_worker("wk-1", 1, 600)?)?;
    assert_eq!(rereg.active_jobs, 0);
    assert_eq!(rereg.status, WorkerStatus::Online);
    assert_eq!(
        svc.get_run(run.id.as_str())?.job_executions[0].status,
        JobStatus::Queued
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn reaper_draining_cooldown_offline_and_run_eviction_slot_release() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("wk_reap_evict")?;
    let (svc, clock) = new_service(&dir)?;
    svc.register_worker(reg_a100_worker("wk-drain", 1, 600)?)?;
    svc.register_worker(reg_a100_worker("wk-evict", 16, 3600)?)?;

    svc.upsert_pipeline(Pipeline {
        id: PipelineId::parse("p-reap")?,
        name: "Reap Pipe".to_string(),
        description: String::new(),
        repo_url: None,
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: None,
        notify_webhook_url: None,
        jobs: vec![make_job("train", &[], 2)],
        created_at: 0,
        updated_at: 0,
    })?;

    let run = svc.trigger_pipeline(
        "p-reap",
        TriggerSource::Manual {
            actor: "t".to_string(),
        },
        None,
        None,
        BTreeMap::new(),
    )?;
    let _claimed = svc
        .poll_next_job("wk-drain", None)?
        .ok_or("claim wk-drain")?;
    clock.advance(350);
    assert_eq!(
        svc.heartbeat_worker("wk-drain", None, false)?.status,
        WorkerStatus::Draining
    );

    clock.advance(100);
    assert_eq!(svc.reap_stale_workers()?, 1);
    assert_eq!(svc.list_workers()?[0].status, WorkerStatus::Offline);
    assert_eq!(svc.list_workers()?[0].active_jobs, 0);
    assert_eq!(
        svc.get_run(run.id.as_str())?.job_executions[0].status,
        JobStatus::Queued
    );

    // Offline worker must not resurrect on subsequent sweeps, and MAX_STORED_RUNS eviction must release active_jobs
    let _evict_claim = svc
        .poll_next_job("wk-evict", None)?
        .ok_or("claim wk-evict")?;
    assert_eq!(svc.list_workers()?[1].active_jobs, 1);
    for _ in 0..201 {
        svc.trigger_pipeline(
            "p-reap",
            TriggerSource::Manual {
                actor: "t".to_string(),
            },
            None,
            None,
            BTreeMap::new(),
        )?;
    }
    assert_eq!(svc.list_workers()?[1].active_jobs, 0);
    assert_eq!(svc.list_workers()?[0].status, WorkerStatus::Offline);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn mutating_admin_routes_reject_get_with_405_and_http_server_hardening(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("http_405_framing")?;
    let (svc_raw, _) = new_service(&dir)?;
    let svc = Arc::new(svc_raw);
    svc.update_config(&json!({"admin_api_token": "adm-tok-405"}))?;

    for route in [
        "/accounts/upsert",
        "/accounts/delete",
        "/accounts/refresh",
        "/accounts/import-cli",
        "/accounts/token",
        "/accounts/runtimes/provision",
        "/accounts/runtimes/delete",
        "/github-links/upsert",
        "/github-links/delete",
        "/pipelines/upsert",
        "/pipelines/delete",
        "/pipelines/trigger",
        "/cron/upsert",
        "/cron/toggle",
        "/cron/delete",
    ] {
        let resp = handle_request_with_origin(
            &json!({
                "method": "GET",
                "path": route,
                "headers": {"x-admin-token": "adm-tok-405"}
            }),
            &svc,
            TransportOrigin::DirectHttp,
        );
        assert_eq!(resp["status"], 405, "expected 405 on GET {route}");
    }

    assert_eq!(
        sanitize_header_value("text/plain\r\nX-Injected: pwn").as_ref(),
        "text/plainX-Injected: pwn"
    );

    let probe = TcpListener::bind(("127.0.0.1", 0))?;
    let port = probe.local_addr()?.port();
    drop(probe);
    let _http = start_http_listener(port, Arc::clone(&svc))?;
    std::thread::sleep(std::time::Duration::from_millis(30));

    for bad_raw in [
        "POST /health HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n{}",
        "POST /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 20\r\n\r\nshort",
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n",
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", port))?;
        s.write_all(bad_raw.as_bytes())?;
        s.shutdown(std::net::Shutdown::Write)?;
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line)?;
        assert!(
            line.contains("400 Bad Request"),
            "expected 400 for {bad_raw:?}, got {line:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn generated_python_worker_has_heartbeat_shallow_sha_fetch_and_tmp_cleanup(
) -> Result<(), Box<dyn Error>> {
    let py = generate_colab_bootstrap_python(&ColabBootstrapOptions {
        worker_id: "wk-gen-1",
        orchestrator_url: "http://127.0.0.1:3190",
        auth_token: Some("tok"),
        account_label: "acct",
        labels: &["colab".to_string()],
        mount_drive_cache: false,
        max_session_secs: 3600,
    });
    assert!(py.contains("threading.Thread(target=_heartbeat_loop"));
    assert!(py.contains("daemon=True"));
    assert!(py.contains("[\"git\", \"fetch\", \"--depth=1\", \"origin\", sha]"));
    assert!(py.contains("[\"git\", \"checkout\", \"FETCH_HEAD\"]"));
    assert!(py.contains("shutil.rmtree(workdir, ignore_errors=True)"));

    let dir = temp_dir("py_syntax")?;
    let script_path = dir.join("bootstrap_check.py");
    std::fs::write(&script_path, &py)?;
    let out = Command::new("python3")
        .args(["-m", "py_compile"])
        .arg(&script_path)
        .output()?;
    assert!(
        out.status.success(),
        "py_compile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
