use colab_cron::domain::{
    ColabWorker, DomainError, GpuType, Pipeline, PipelineId, PipelineJob, PipelineStep,
    RegisterWorkerInput, RunStatus, StepCondition, StepKind, TransportMode, TriggerSource,
    WorkerId, WorkerStatus,
};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{
    ClockPort, ClusterSnapshot, ClusterStoragePort, DispatchPayload, NotificationPort,
    WorkerPushDispatchPort,
};
use colab_cron::rpc::parse_query_params;
use colab_cron::service::notebook_gen::{generate_colab_bootstrap_python, ColabBootstrapOptions};
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use serde_json::json;
use std::collections::BTreeMap;
use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct StaticClock(u64);
impl ClockPort for StaticClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

struct NoopPorts;
impl WorkerPushDispatchPort for NoopPorts {
    fn push_job(&self, _w: &ColabWorker, _p: &DispatchPayload) -> Result<(), DomainError> {
        Ok(())
    }
    fn probe_health(
        &self,
        _w: &ColabWorker,
    ) -> Result<colab_cron::domain::WorkerHardwareStats, DomainError> {
        Ok(colab_cron::domain::WorkerHardwareStats::default())
    }
}
impl NotificationPort for NoopPorts {
    fn send_webhook(&self, _url: &str, _body: &str) -> Result<(), DomainError> {
        Ok(())
    }
}

struct FailingStorage {
    fail_saves: AtomicBool,
}
impl ClusterStoragePort for FailingStorage {
    fn load_snapshot(&self) -> Result<ClusterSnapshot, DomainError> {
        Ok(ClusterSnapshot::default())
    }
    fn save_snapshot(&self, _snapshot: &ClusterSnapshot) -> Result<(), DomainError> {
        if self.fail_saves.load(Ordering::SeqCst) {
            return Err(DomainError::Storage("simulated disk full".to_string()));
        }
        Ok(())
    }
    fn save_artifact(
        &self,
        _run_id: &str,
        _name: &str,
        _bytes: &[u8],
    ) -> Result<(String, String), DomainError> {
        Ok(("sha".to_string(), "path".to_string()))
    }
    fn read_artifact(&self, _run_id: &str, _name: &str) -> Result<Vec<u8>, DomainError> {
        Ok(Vec::new())
    }
}

fn temp_dir(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_reg_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn cc01_storage_failure_rolls_back_in_memory_state() -> Result<(), Box<dyn Error>> {
    let storage = Arc::new(FailingStorage {
        fail_saves: AtomicBool::new(true),
    });
    let ports = Arc::new(NoopPorts);
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&ports) as _,
        ports,
        Arc::new(StaticClock(1_767_225_600)),
    )?;

    assert!(matches!(
        svc.set_secret("API_KEY", "secret-val"),
        Err(DomainError::Storage(_))
    ));
    assert_eq!(svc.list_secrets()?.len(), 0);
    Ok(())
}

#[test]
fn cc02_notebook_gen_has_background_heartbeat_cleanup_and_sha_fetch() {
    let opts = ColabBootstrapOptions {
        orchestrator_url: "https://example.com",
        worker_id: "colab-w1",
        account_label: "acct",
        auth_token: None,
        labels: &["colab".to_string()],
        mount_drive_cache: false,
        max_session_secs: 3600,
    };
    let py = generate_colab_bootstrap_python(&opts);
    assert!(py.contains("import threading"));
    assert!(py.contains("threading.Thread(target=_heartbeat_loop, daemon=True)"));
    assert!(py.contains("shutil.rmtree(workdir, ignore_errors=True)"));
    assert!(py.contains("\"git\", \"fetch\", \"--depth=1\", \"origin\", sha"));
}

#[test]
fn cc03_query_params_percent_decodes_oauth_code() {
    let q = parse_query_params("state=st1&code=4%2F0AfJohX%2Babc%3D%3D");
    assert_eq!(q["state"], "st1");
    assert_eq!(q["code"], "4/0AfJohX+abc==");
}

#[test]
fn reregister_resets_active_jobs_and_reaps_orphans_and_multihop_dag_skips(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("rereg_dag")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let ports = Arc::new(NoopPorts);
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&ports) as _,
        ports,
        Arc::new(StaticClock(1_767_225_600)),
    )?;

    let make_job = |id: &str, needs: Vec<&str>| PipelineJob {
        id: id.to_string(),
        name: id.to_string(),
        needs: needs.into_iter().map(str::to_string).collect(),
        runs_on: vec!["colab".to_string()],
        required_gpu: None,
        matrix: BTreeMap::new(),
        steps: vec![PipelineStep {
            name: "s".to_string(),
            kind: StepKind::Shell,
            command: Some("echo hi".to_string()),
            params: BTreeMap::new(),
            timeout_secs: None,
            continue_on_error: false,
        }],
        timeout_secs: 300,
        max_retries: 0,
        allow_failure: false,
        condition: StepCondition::OnSuccess,
        working_dir: None,
        env: BTreeMap::new(),
    };

    svc.upsert_pipeline(Pipeline {
        id: PipelineId::parse("dag3")?,
        name: "DAG 3".to_string(),
        description: String::new(),
        repo_url: None,
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: None,
        notify_webhook_url: None,
        jobs: vec![
            make_job("a", vec![]),
            make_job("b", vec!["a"]),
            make_job("c", vec!["b"]),
        ],
        created_at: 0,
        updated_at: 0,
    })?;

    svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse("w-pull")?,
        name: "Pull".to_string(),
        account_label: "acct".to_string(),
        gpu_type: GpuType::T4,
        transport_mode: TransportMode::PullAgent,
        endpoint_url: None,
        labels: vec!["colab".to_string()],
        priority: 1,
        max_concurrent_jobs: 1,
        max_session_secs: 3600,
        allow_private_endpoints: false,
    })?;

    let run = svc.trigger_pipeline(
        "dag3",
        TriggerSource::Manual {
            actor: "test".to_string(),
        },
        None,
        None,
        BTreeMap::new(),
    )?;
    let job_a = svc.poll_next_job("w-pull", None)?.ok_or("expected job a")?;
    assert_eq!(job_a.job_id, "a");

    // Re-register w-pull (simulating Colab runtime restart): active_jobs must reset to 0 and job a reaped (Failed since max_retries=0)
    let rereg = svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse("w-pull")?,
        name: "Pull".to_string(),
        account_label: "acct".to_string(),
        gpu_type: GpuType::T4,
        transport_mode: TransportMode::PullAgent,
        endpoint_url: None,
        labels: vec!["colab".to_string()],
        priority: 1,
        max_concurrent_jobs: 1,
        max_session_secs: 3600,
        allow_private_endpoints: false,
    })?;
    assert_eq!(rereg.active_jobs, 0);
    assert_eq!(rereg.status, WorkerStatus::Online);

    // Run should be Failed and BOTH b and c should be Skipped (not stuck in WaitingDeps/Queued)
    let after = svc.get_run(run.id.as_str())?;
    assert_eq!(after.status, RunStatus::Failed);
    assert_eq!(
        after
            .job_executions
            .iter()
            .filter(|j| j.status == colab_cron::domain::JobStatus::Skipped)
            .count(),
        2
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn webhook_secret_ref_blocks_arbitrary_env_vars() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("wh_env")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let ports = Arc::new(NoopPorts);
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&ports) as _,
        ports,
        Arc::new(StaticClock(1_767_225_600)),
    )?;

    std::env::set_var("UNSAFE_ARBITRARY_ENV_VAR", "leak_me");
    svc.upsert_pipeline(Pipeline {
        id: PipelineId::parse("wh-unsafe")?,
        name: "Unsafe".to_string(),
        description: String::new(),
        repo_url: None,
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: Some("UNSAFE_ARBITRARY_ENV_VAR".to_string()),
        notify_webhook_url: None,
        jobs: vec![PipelineJob {
            id: "s".to_string(),
            name: "S".to_string(),
            needs: vec![],
            runs_on: vec![],
            required_gpu: None,
            matrix: BTreeMap::new(),
            steps: vec![PipelineStep {
                name: "s".to_string(),
                kind: StepKind::Shell,
                command: Some("echo 1".to_string()),
                params: BTreeMap::new(),
                timeout_secs: None,
                continue_on_error: false,
            }],
            timeout_secs: 60,
            max_retries: 0,
            allow_failure: false,
            condition: StepCondition::OnSuccess,
            working_dir: None,
            env: BTreeMap::new(),
        }],
        created_at: 0,
        updated_at: 0,
    })?;

    let resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/webhooks/github?pipeline_id=wh-unsafe",
            "headers": { "x-hub-signature-256": "sha256=0000", "x-github-event": "push" },
            "body": r#"{"ref":"refs/heads/main"}"#
        }),
        &svc,
    );
    assert_eq!(resp["status"], 401);
    assert!(resp["body"]
        .as_str()
        .unwrap_or("")
        .contains("pipeline webhook secret not configured"));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
