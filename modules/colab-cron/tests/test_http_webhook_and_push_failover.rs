use colab_cron::domain::{
    ColabWorker, GpuType, Pipeline, PipelineId, PipelineJob, PipelineStep, RegisterWorkerInput,
    RunStatus, StepCondition, StepKind, TransportMode, TriggerSource, WorkerId,
};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{ClockPort, DispatchPayload, NotificationPort, WorkerPushDispatchPort};
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::http_server::start_http_listener;
use ring::hmac;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct StaticClock(u64);
impl ClockPort for StaticClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

struct FlakyPushDispatcher {
    fail_worker_id: String,
    calls: AtomicUsize,
}

impl WorkerPushDispatchPort for FlakyPushDispatcher {
    fn push_job(
        &self,
        worker: &ColabWorker,
        _payload: &DispatchPayload,
    ) -> Result<(), colab_cron::domain::DomainError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if worker.id.as_str() == self.fail_worker_id {
            return Err(colab_cron::domain::DomainError::Dispatch(
                "tunnel 502 bad gateway".to_string(),
            ));
        }
        Ok(())
    }

    fn probe_health(
        &self,
        _worker: &ColabWorker,
    ) -> Result<colab_cron::domain::WorkerHardwareStats, colab_cron::domain::DomainError> {
        Ok(colab_cron::domain::WorkerHardwareStats::default())
    }
}

impl NotificationPort for FlakyPushDispatcher {
    fn send_webhook(
        &self,
        _url: &str,
        _body_json: &str,
    ) -> Result<(), colab_cron::domain::DomainError> {
        Ok(())
    }
}

fn temp_dir(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_http_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn register_push_worker(
    svc: &ColabCronService,
    id: &str,
    url: &str,
    priority: u32,
) -> Result<(), Box<dyn Error>> {
    svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse(id)?,
        name: id.to_string(),
        account_label: "acct".to_string(),
        gpu_type: GpuType::T4,
        transport_mode: TransportMode::PushTunnel,
        endpoint_url: Some(url.to_string()),
        labels: vec!["colab".to_string()],
        priority,
        max_concurrent_jobs: 1,
        max_session_secs: 3600,
        allow_private_endpoints: false,
    })?;
    Ok(())
}

fn make_push_dag_pipeline() -> Result<Pipeline, Box<dyn Error>> {
    Ok(Pipeline {
        id: PipelineId::parse("push-dag")?,
        name: "Push DAG".to_string(),
        description: String::new(),
        repo_url: None,
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: None,
        notify_webhook_url: None,
        jobs: vec![
            PipelineJob {
                id: "step1".to_string(),
                name: "Step 1".to_string(),
                needs: vec![],
                runs_on: vec!["colab".to_string()],
                required_gpu: None,
                matrix: BTreeMap::new(),
                steps: vec![PipelineStep {
                    name: "run".to_string(),
                    kind: StepKind::Shell,
                    command: Some("echo 1".to_string()),
                    params: BTreeMap::new(),
                    timeout_secs: None,
                    continue_on_error: false,
                }],
                timeout_secs: 300,
                max_retries: 2,
                allow_failure: false,
                condition: StepCondition::OnSuccess,
                working_dir: None,
                env: BTreeMap::new(),
            },
            PipelineJob {
                id: "cleanup".to_string(),
                name: "Cleanup Always".to_string(),
                needs: vec!["step1".to_string()],
                runs_on: vec!["colab".to_string()],
                required_gpu: None,
                matrix: BTreeMap::new(),
                steps: vec![PipelineStep {
                    name: "clean".to_string(),
                    kind: StepKind::Shell,
                    command: Some("echo cleanup".to_string()),
                    params: BTreeMap::new(),
                    timeout_secs: None,
                    continue_on_error: false,
                }],
                timeout_secs: 300,
                max_retries: 1,
                allow_failure: false,
                condition: StepCondition::Always,
                working_dir: None,
                env: BTreeMap::new(),
            },
        ],
        created_at: 0,
        updated_at: 0,
    })
}

#[test]
fn push_tunnel_failover_and_dag_on_failure_step() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("push_failover")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let disp = Arc::new(FlakyPushDispatcher {
        fail_worker_id: "colab-push-bad".to_string(),
        calls: AtomicUsize::new(0),
    });
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&disp) as _,
        Arc::clone(&disp) as _,
        Arc::new(StaticClock(1_767_225_600)),
    )?;

    register_push_worker(&svc, "colab-push-bad", "https://bad-tunnel.example.com", 1)?;
    register_push_worker(
        &svc,
        "colab-push-good",
        "https://good-tunnel.example.com",
        2,
    )?;
    svc.upsert_pipeline(make_push_dag_pipeline()?)?;

    let run = svc.trigger_pipeline(
        "push-dag",
        TriggerSource::Manual {
            actor: "test".to_string(),
        },
        None,
        None,
        BTreeMap::new(),
    )?;

    let t1 = svc.tick()?;
    assert_eq!(t1.push_failed_over, 1);

    let t2 = svc.tick()?;
    assert_eq!(t2.push_dispatched, 1);

    let after = svc.complete_job(
        run.id.as_str(),
        &run.job_executions[0].exec_id,
        Some("colab-push-good"),
        true,
        Some(0),
        &[],
        None,
    )?;
    assert_eq!(after.status, RunStatus::Running);
    let t3 = svc.tick()?;
    assert_eq!(t3.push_dispatched, 1);

    let done = svc.complete_job(
        run.id.as_str(),
        &run.job_executions[1].exec_id,
        Some("colab-push-good"),
        true,
        Some(0),
        &[],
        None,
    )?;
    assert_eq!(done.status, RunStatus::Succeeded);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn github_webhook_hmac_and_direct_http_listener() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("http_srv")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let noop = Arc::new(FlakyPushDispatcher {
        fail_worker_id: String::new(),
        calls: AtomicUsize::new(0),
    });
    let svc = Arc::new(ColabCronService::new(
        storage,
        Arc::clone(&noop) as _,
        noop,
        Arc::new(StaticClock(1_767_225_600)),
    )?);

    std::env::set_var("COLAB_CRON_WEBHOOK_SECRET_TEST_GH", "top_secret_wh");
    svc.upsert_pipeline(Pipeline {
        id: PipelineId::parse("gh-ci")?,
        name: "GH CI".to_string(),
        description: String::new(),
        repo_url: Some("https://github.com/example/gh-ci".to_string()),
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: Some("COLAB_CRON_WEBHOOK_SECRET_TEST_GH".to_string()),
        notify_webhook_url: None,
        jobs: vec![PipelineJob {
            id: "test".to_string(),
            name: "Test".to_string(),
            needs: vec![],
            runs_on: vec!["colab".to_string()],
            required_gpu: None,
            matrix: BTreeMap::new(),
            steps: vec![PipelineStep {
                name: "test".to_string(),
                kind: StepKind::Shell,
                command: Some("cargo test".to_string()),
                params: BTreeMap::new(),
                timeout_secs: None,
                continue_on_error: false,
            }],
            timeout_secs: 300,
            max_retries: 1,
            allow_failure: false,
            condition: StepCondition::OnSuccess,
            working_dir: None,
            env: BTreeMap::new(),
        }],
        created_at: 0,
        updated_at: 0,
    })?;

    let payload = r#"{"ref":"refs/heads/feat/colab","after":"deadbeef1234"}"#;
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"top_secret_wh");
    let tag = hmac::sign(&key, payload.as_bytes());
    let mut sig = String::from("sha256=");
    for b in tag.as_ref() {
        use std::fmt::Write;
        let _ = write!(sig, "{b:02x}");
    }

    // Invalid signature -> 401
    let bad_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/webhooks/github?pipeline_id=gh-ci",
            "headers": { "x-hub-signature-256": "sha256=0000", "x-github-event": "push" },
            "body": payload
        }),
        &svc,
    );
    assert_eq!(bad_resp["status"], 401);

    // Valid signature -> 200 & triggers run on branch feat/colab
    let ok_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/webhooks/github?pipeline_id=gh-ci",
            "headers": { "x-hub-signature-256": sig, "x-github-event": "push" },
            "body": payload
        }),
        &svc,
    );
    assert_eq!(ok_resp["status"], 200);
    let ok_body: Value = serde_json::from_str(ok_resp["body"].as_str().ok_or("missing body")?)?;
    assert_eq!(ok_body["run"]["branch"], "feat/colab");
    assert_eq!(ok_body["run"]["commit_sha"], "deadbeef1234");

    // Start direct HTTP/1.1 listener on a high port and query /health
    let port = 39_190_u16;
    let _handle = start_http_listener(port, Arc::clone(&svc))?;
    std::thread::sleep(std::time::Duration::from_millis(40));

    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    assert!(status_line.contains("200 OK"));
    let mut raw = String::new();
    reader.read_to_string(&mut raw)?;
    assert!(raw.contains("\"module\":\"colab-cron\""));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
