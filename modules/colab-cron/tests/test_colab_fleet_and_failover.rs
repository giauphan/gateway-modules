use colab_cron::domain::{
    CronExpression, CronJobId, DomainError, GpuType, JobStatus, OverlapPolicy, Pipeline,
    PipelineId, PipelineJob, PipelineStep, RegisterWorkerInput, RunStatus, StepCondition, StepKind,
    TransportMode, TriggerSource, WorkerHardwareStats, WorkerId, WorkerStatus,
};
use colab_cron::ports::{ClockPort, NoopDispatcher};
use colab_cron::service::scheduler_ops::UpsertCronInput;
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use std::collections::BTreeMap;
use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct FakeClock(AtomicU64);

impl FakeClock {
    fn new(start: u64) -> Self {
        Self(AtomicU64::new(start))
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

fn temp_dir(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_test_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn make_service(
    name: &str,
    start_ts: u64,
) -> Result<(ColabCronService, Arc<FakeClock>, std::path::PathBuf), Box<dyn Error>> {
    let dir = temp_dir(name)?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let noop = Arc::new(NoopDispatcher);
    let clock = Arc::new(FakeClock::new(start_ts));
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&noop) as _,
        noop,
        Arc::clone(&clock) as _,
    )?;
    Ok((svc, clock, dir))
}

fn sample_pipeline(id: &str) -> Result<Pipeline, DomainError> {
    Ok(Pipeline {
        id: PipelineId::parse(id)?,
        name: "Multi-Colab DAG".to_string(),
        description: "Build & train".to_string(),
        repo_url: Some("https://github.com/example/repo".to_string()),
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: None,
        notify_webhook_url: None,
        jobs: vec![
            PipelineJob {
                id: "build".to_string(),
                name: "Build".to_string(),
                needs: vec![],
                runs_on: vec!["colab".to_string()],
                required_gpu: None,
                matrix: BTreeMap::new(),
                steps: vec![PipelineStep {
                    name: "cargo build".to_string(),
                    kind: StepKind::Shell,
                    command: Some("cargo build --release".to_string()),
                    params: BTreeMap::new(),
                    timeout_secs: None,
                    continue_on_error: false,
                }],
                timeout_secs: 600,
                max_retries: 2,
                allow_failure: false,
                condition: StepCondition::OnSuccess,
                working_dir: None,
                env: BTreeMap::new(),
            },
            PipelineJob {
                id: "eval_gpu".to_string(),
                name: "GPU Eval".to_string(),
                needs: vec!["build".to_string()],
                runs_on: vec!["colab".to_string(), "gpu".to_string()],
                required_gpu: Some(GpuType::T4),
                matrix: BTreeMap::new(),
                steps: vec![PipelineStep {
                    name: "gpu check".to_string(),
                    kind: StepKind::Shell,
                    command: Some("nvidia-smi".to_string()),
                    params: BTreeMap::new(),
                    timeout_secs: None,
                    continue_on_error: false,
                }],
                timeout_secs: 600,
                max_retries: 1,
                allow_failure: false,
                condition: StepCondition::OnSuccess,
                working_dir: None,
                env: BTreeMap::new(),
            },
        ],
        created_at: 0,
        updated_at: 0,
    })
}

#[test]
fn ssrf_blocks_private_push_tunnel_endpoints() -> Result<(), Box<dyn Error>> {
    let (svc, _clock, dir) = make_service("ssrf", 1_767_225_600)?;

    let res = svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse("bad-local")?,
        name: "Bad".to_string(),
        account_label: "acct-1".to_string(),
        gpu_type: GpuType::T4,
        transport_mode: TransportMode::PushTunnel,
        endpoint_url: Some("http://169.254.169.254/latest".to_string()),
        labels: vec!["colab".to_string()],
        priority: 1,
        max_concurrent_jobs: 1,
        max_session_secs: 3600,
        allow_private_endpoints: false,
    });
    assert!(matches!(res, Err(DomainError::SsrfBlocked { .. })));

    let res_loop = svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse("bad-loopback")?,
        name: "Bad Loop".to_string(),
        account_label: "acct-1".to_string(),
        gpu_type: GpuType::Cpu,
        transport_mode: TransportMode::PushTunnel,
        endpoint_url: Some("http://127.0.0.1:9999".to_string()),
        labels: vec!["colab".to_string()],
        priority: 1,
        max_concurrent_jobs: 1,
        max_session_secs: 3600,
        allow_private_endpoints: false,
    });
    assert!(matches!(res_loop, Err(DomainError::SsrfBlocked { .. })));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn multi_colab_cron_dag_and_heartbeat_failover() -> Result<(), Box<dyn Error>> {
    let (svc, clock, dir) = make_service("failover", 1_767_225_600)?;

    // Register 2 Colab workers across different Google accounts
    svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse("colab-cpu-1")?,
        name: "Colab CPU Alpha".to_string(),
        account_label: "google-acct-1".to_string(),
        gpu_type: GpuType::Cpu,
        transport_mode: TransportMode::PullAgent,
        endpoint_url: None,
        labels: vec!["colab".to_string()],
        priority: 1,
        max_concurrent_jobs: 1,
        max_session_secs: 39_600,
        allow_private_endpoints: false,
    })?;
    svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse("colab-t4-2")?,
        name: "Colab T4 Beta".to_string(),
        account_label: "google-acct-2".to_string(),
        gpu_type: GpuType::T4,
        transport_mode: TransportMode::PullAgent,
        endpoint_url: None,
        labels: vec!["colab".to_string(), "gpu".to_string()],
        priority: 2,
        max_concurrent_jobs: 1,
        max_session_secs: 39_600,
        allow_private_endpoints: false,
    })?;

    svc.upsert_pipeline(sample_pipeline("ml-ci")?)?;
    svc.upsert_cron_job(UpsertCronInput {
        id: CronJobId::parse("every-min")?,
        name: "Every Minute".to_string(),
        pipeline_id: PipelineId::parse("ml-ci")?,
        schedule: CronExpression::parse("@every 60s")?,
        enabled: true,
        overlap_policy: OverlapPolicy::SkipIfRunning,
        branch_override: None,
        inputs: BTreeMap::new(),
    })?;

    // Advance 61s so cron fires
    clock.advance(61);
    let report = svc.tick()?;
    assert_eq!(report.cron_triggered, 1);

    // Trigger again with SkipIfRunning while active -> must NOT start a second run
    clock.advance(65);
    let report2 = svc.tick()?;
    assert_eq!(report2.cron_triggered, 0);
    assert_eq!(svc.list_runs(None, None, 10)?.len(), 1);

    // Colab CPU Alpha polls and claims 'build', while 'eval_gpu' waits on DAG dependency
    let job1 = svc
        .poll_next_job("colab-cpu-1", None)?
        .ok_or("expected colab-cpu-1 to receive build job")?;
    assert_eq!(job1.job_id, "build");
    assert!(svc.poll_next_job("colab-t4-2", None)?.is_none());

    // Simulate Colab CPU Alpha disconnecting (heartbeat timeout > 90s)
    clock.advance(100);
    svc.heartbeat_worker(
        "colab-t4-2",
        Some(WorkerHardwareStats {
            gpu_model: Some("Tesla T4".to_string()),
            vram_mb: Some(15_360),
            ..WorkerHardwareStats::default()
        }),
        false,
    )?;

    let reap_report = svc.tick()?;
    assert_eq!(reap_report.stale_failovers, 1);

    let workers = svc.list_workers()?;
    let cpu_w = workers
        .iter()
        .find(|w| w.id.as_str() == "colab-cpu-1")
        .ok_or("missing colab-cpu-1")?;
    assert_eq!(cpu_w.status, WorkerStatus::Offline);

    // Healthy Colab T4 Beta picks up the failed-over 'build' job!
    let failover_job = svc
        .poll_next_job("colab-t4-2", None)?
        .ok_or("expected colab-t4-2 to claim failed-over build job")?;
    assert_eq!(failover_job.job_id, "build");

    // Complete 'build' -> DAG should automatically promote 'eval_gpu' to Queued
    let after_build = svc.complete_job(
        &failover_job.run_id,
        &failover_job.exec_id,
        Some("colab-t4-2"),
        true,
        Some(0),
        &["Build succeeded".to_string()],
        None,
    )?;
    assert_eq!(after_build.job_executions[1].status, JobStatus::Queued);

    // Colab T4 Beta claims and completes 'eval_gpu'
    let gpu_job = svc
        .poll_next_job("colab-t4-2", None)?
        .ok_or("expected colab-t4-2 to receive eval_gpu job")?;
    assert_eq!(gpu_job.job_id, "eval_gpu");

    let final_run = svc.complete_job(
        &gpu_job.run_id,
        &gpu_job.exec_id,
        Some("colab-t4-2"),
        true,
        Some(0),
        &["Tesla T4 OK".to_string()],
        None,
    )?;
    assert_eq!(final_run.status, RunStatus::Succeeded);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn colab_session_ttl_triggers_graceful_drain() -> Result<(), Box<dyn Error>> {
    let (svc, clock, dir) = make_service("ttl_drain", 1_000_000)?;
    svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse("colab-ttl")?,
        name: "TTL Worker".to_string(),
        account_label: "acct".to_string(),
        gpu_type: GpuType::T4,
        transport_mode: TransportMode::PullAgent,
        endpoint_url: None,
        labels: vec!["colab".to_string()],
        priority: 1,
        max_concurrent_jobs: 1,
        max_session_secs: 600,
        allow_private_endpoints: false,
    })?;

    // Advance 350s (only 250s left <= 300s drain threshold) and heartbeat so it doesn't timeout
    clock.advance(80);
    svc.heartbeat_worker("colab-ttl", None, false)?;
    clock.advance(80);
    svc.heartbeat_worker("colab-ttl", None, false)?;
    clock.advance(80);
    svc.heartbeat_worker("colab-ttl", None, false)?;
    clock.advance(110);
    let updated = svc.heartbeat_worker("colab-ttl", None, false)?;
    assert_eq!(updated.status, WorkerStatus::Draining);

    svc.upsert_pipeline(sample_pipeline("p1")?)?;
    svc.trigger_pipeline(
        "p1",
        TriggerSource::Manual {
            actor: "test".to_string(),
        },
        None,
        None,
        BTreeMap::new(),
    )?;
    // Draining worker must NOT accept new jobs before Colab kills its runtime
    assert!(svc.poll_next_job("colab-ttl", None)?.is_none());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
