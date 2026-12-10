use colab_cron::domain::{
    CronExpression, CronJobId, OverlapPolicy, Pipeline, PipelineId, PipelineJob, PipelineStep,
    RunStatus, StepCondition, StepKind, TriggerSource,
};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{ClockPort, NoopDispatcher};
use colab_cron::service::scheduler_ops::UpsertCronInput;
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::http_server::start_http_listener;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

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

fn temp_dir(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_e2e_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn http_get_with_token(
    port: u16,
    path: &str,
    admin_token: Option<&str>,
) -> Result<(String, String), Box<dyn Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    let auth_line = admin_token.map_or_default(|t| format!("X-Admin-Token: {t}\r\n"));
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth_line}Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let mut header_line = String::new();
    loop {
        header_line.clear();
        let n = reader.read_line(&mut header_line)?;
        if n == 0 || header_line == "\r\n" || header_line == "\n" {
            break;
        }
    }
    let mut body = String::new();
    reader.read_to_string(&mut body)?;
    Ok((status_line, body))
}

fn make_step(
    name: &str,
    kind: StepKind,
    cmd: Option<&str>,
    params: &[(&str, &str)],
) -> PipelineStep {
    let mut param_map = BTreeMap::new();
    for &(k, v) in params {
        param_map.insert(k.to_string(), v.to_string());
    }
    PipelineStep {
        name: name.to_string(),
        kind,
        command: cmd.map(str::to_string),
        params: param_map,
        timeout_secs: Some(30),
        continue_on_error: false,
    }
}

fn make_e2e_job(
    id: &str,
    needs: &[&str],
    matrix: BTreeMap<String, Vec<String>>,
    working_dir: String,
    steps: Vec<PipelineStep>,
) -> PipelineJob {
    PipelineJob {
        id: id.to_string(),
        name: id.to_string(),
        needs: needs.iter().map(|s| (*s).to_string()).collect(),
        runs_on: vec!["colab".to_string()],
        required_gpu: None,
        matrix,
        steps,
        timeout_secs: 60,
        max_retries: 1,
        allow_failure: false,
        condition: StepCondition::OnSuccess,
        working_dir: Some(working_dir),
        env: BTreeMap::new(),
    }
}

fn build_e2e_dag_matrix_pipeline(work_root: &std::path::Path) -> Result<Pipeline, Box<dyn Error>> {
    let prep_dir = work_root.join("prep").to_string_lossy().into_owned();
    let test_dir = work_root.join("test").to_string_lossy().into_owned();
    let pkg_dir = work_root.join("pkg").to_string_lossy().into_owned();

    let mut matrix = BTreeMap::new();
    matrix.insert(
        "target".to_string(),
        vec!["linux-x86_64".to_string(), "linux-aarch64".to_string()],
    );

    Ok(Pipeline {
        id: PipelineId::parse("e2e-multi-colab-ci")?,
        name: "E2E Multi-Colab Matrix CI".to_string(),
        description: "Runs prep -> 2x matrix -> artifact package across 2 Colab workers"
            .to_string(),
        repo_url: None,
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: None,
        notify_webhook_url: None,
        jobs: vec![
            make_e2e_job(
                "prepare",
                &[],
                BTreeMap::new(),
                prep_dir,
                vec![
                    make_step(
                        "Write cache seed",
                        StepKind::Shell,
                        Some("mkdir -p cached && echo 'seed-ok' > cached/seed.txt && echo \"secret=$CI_SIGNING_KEY\""),
                        &[],
                    ),
                    make_step(
                        "Save cache",
                        StepKind::CacheSave,
                        None,
                        &[("key", "e2e-seed"), ("path", "cached")],
                    ),
                ],
            ),
            make_e2e_job(
                "matrix_test",
                &["prepare"],
                matrix,
                test_dir,
                vec![
                    make_step(
                        "Restore cache",
                        StepKind::CacheRestore,
                        None,
                        &[("key", "e2e-seed"), ("path", "restored")],
                    ),
                    make_step(
                        "Verify matrix target",
                        StepKind::Shell,
                        Some("grep -q 'seed-ok' restored/seed.txt && echo \"tested-$MATRIX_TARGET\""),
                        &[],
                    ),
                ],
            ),
            make_e2e_job(
                "package",
                &["matrix_test"],
                BTreeMap::new(),
                pkg_dir,
                vec![
                    make_step(
                        "Create bundle",
                        StepKind::Shell,
                        Some("echo 'bundle-v1.2.1' > release.txt"),
                        &[],
                    ),
                    make_step(
                        "Upload bundle",
                        StepKind::UploadArtifact,
                        None,
                        &[("path", "release.txt"), ("name", "release.txt")],
                    ),
                ],
            ),
        ],
        created_at: 0,
        updated_at: 0,
    })
}

const PY_MULTI_WORKER_HARNESS: &str = r#"
import importlib.util, json, sys, threading, time, urllib.error, urllib.request

def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

w1, w2, run_id, admin_tok = load_mod("w1", sys.argv[1]), load_mod("w2", sys.argv[2]), sys.argv[3], sys.argv[4]

# Worker token must NOT grant access to admin endpoints
try:
    w1.api_call("/config")
    raise RuntimeError("expected 401 on /config with worker token")
except urllib.error.HTTPError as he:
    assert he.code == 401, f"expected 401, got {he.code}"

for w in (w1, w2):
    hw = w.probe_hardware()
    try:
        w.api_call("/workers/register", {
            "id": w.WORKER_ID, "name": f"Sim {w.WORKER_ID}", "account_label": w.ACCOUNT_LABEL,
            "gpu_type": hw["gpu_model"], "transport_mode": "pull_agent", "labels": w.LABELS,
            "max_concurrent_jobs": 1, "max_session_secs": 3600,
        })
    except Exception as e:
        body = e.read().decode() if hasattr(e, "read") else ""
        raise RuntimeError(f"register failed for {w.WORKER_ID} url={w.ORCHESTRATOR_URL}: {e} body={body}")

def admin_get(path):
    req = urllib.request.Request(f"{w1.ORCHESTRATOR_URL}{path}", headers={"X-Admin-Token": admin_tok})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))

stop, errors = threading.Event(), []
def worker_loop(w):
    while not stop.is_set():
        try:
            job = w.api_call("/jobs/poll", {"worker_id": w.WORKER_ID}).get("job")
            if job:
                w.execute_job(job)
                continue
        except Exception as e:
            errors.append(f"{w.WORKER_ID}: {e}")
            break
        time.sleep(0.05)

threads = [threading.Thread(target=worker_loop, args=(w,)) for w in (w1, w2)]
for t in threads: t.start()
deadline, final_status = time.time() + 20.0, None
while time.time() < deadline:
    st = admin_get(f"/runs/get?run_id={run_id}")["run"]["status"]
    if st in ("succeeded", "failed", "cancelled", "partially_failed"):
        final_status = st
        break
    time.sleep(0.05)
stop.set()
for t in threads: t.join(timeout=5)
assert not errors, f"worker errors: {errors}"
assert final_status == "succeeded", f"unexpected run status: {final_status}"
"#;

#[test]
fn e2e_generated_python_colab_workers_execute_dag_matrix_over_http() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("python_workers")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let noop = Arc::new(NoopDispatcher);
    let svc = Arc::new(ColabCronService::new(
        storage,
        Arc::clone(&noop) as _,
        noop,
        Arc::new(FakeClock::new(1_767_225_600)),
    )?);

    let port = 39_295_u16;
    let _http = start_http_listener(port, Arc::clone(&svc))?;
    std::thread::sleep(std::time::Duration::from_millis(40));

    // Unconfigured HTTP listener must fail closed (401) on admin endpoints
    let (unauth_st, _) = http_get_with_token(port, "/bootstrap.py?worker_id=colab-sim-1", None)?;
    assert!(unauth_st.contains("401"));

    svc.update_config(&json!({
        "worker_registration_token": "e2e-worker-secret-tok",
        "admin_api_token": "e2e-admin-secret-tok"
    }))?;

    // Unauthenticated still 401; authenticated admin receives redacted config & bootstrap script
    let (unauth_cfg_st, _) = http_get_with_token(port, "/config", None)?;
    assert!(unauth_cfg_st.contains("401"));
    let (cfg_st, cfg_raw) = http_get_with_token(port, "/config", Some("e2e-admin-secret-tok"))?;
    assert!(cfg_st.contains("200 OK"));
    assert!(!cfg_raw.contains("e2e-worker-secret-tok"));
    assert!(!cfg_raw.contains("e2e-admin-secret-tok"));

    svc.set_secret("CI_SIGNING_KEY", "super_secret_e2e_key_99")?;
    svc.upsert_pipeline(build_e2e_dag_matrix_pipeline(&dir.join("work"))?)?;
    let run = svc.trigger_pipeline(
        "e2e-multi-colab-ci",
        TriggerSource::Manual {
            actor: "e2e-test".to_string(),
        },
        None,
        None,
        BTreeMap::new(),
    )?;

    let py1_path = dir.join("worker1.py");
    let py2_path = dir.join("worker2.py");
    for (wid, target_path) in [("colab-sim-1", &py1_path), ("colab-sim-2", &py2_path)] {
        let (st, body) = http_get_with_token(
            port,
            &format!(
                "/bootstrap.py?worker_id={wid}&orchestrator_url=http://127.0.0.1:{port}&labels=colab,rust&mount_drive_cache=false"
            ),
            Some("e2e-admin-secret-tok"),
        )?;
        assert!(st.contains("200 OK"));
        std::fs::write(target_path, body)?;
    }

    let runner_script = dir.join("run_sim.py");
    std::fs::write(&runner_script, PY_MULTI_WORKER_HARNESS)?;
    let out = Command::new("python3")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .arg(&runner_script)
        .arg(&py1_path)
        .arg(&py2_path)
        .arg(run.id.as_str())
        .arg("e2e-admin-secret-tok")
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(
            format!("Python E2E worker failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}").into(),
        );
    }

    let final_run = svc.get_run(run.id.as_str())?;
    assert_eq!(final_run.status, RunStatus::Succeeded);
    assert_eq!(final_run.job_executions.len(), 4);

    let prep_logs: Vec<&str> = final_run.job_executions[0]
        .logs
        .iter()
        .map(|l| l.message.as_str())
        .collect();
    assert!(prep_logs.iter().any(|l| l.contains("***REDACTED***")));
    assert!(!prep_logs
        .iter()
        .any(|l| l.contains("super_secret_e2e_key_99")));

    let art_bytes = svc.read_artifact(run.id.as_str(), "release.txt")?;
    assert_eq!(String::from_utf8_lossy(&art_bytes).trim(), "bundle-v1.2.1");

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn self_hosted_ci_blueprint_loads_and_cron_cancel_previous_works() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("blueprint_cron")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let noop = Arc::new(NoopDispatcher);
    let clock = Arc::new(FakeClock::new(1_767_225_600));
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&noop) as _,
        noop,
        Arc::clone(&clock) as _,
    )?;

    let raw = std::fs::read_to_string("pipelines/self-hosted-ci.json")?;
    let mut val: Value = serde_json::from_str(&raw)?;
    if let Some(obj) = val.as_object_mut() {
        obj.entry("created_at").or_insert_with(|| json!(0));
        obj.entry("updated_at").or_insert_with(|| json!(0));
    }
    let pipeline: Pipeline = serde_json::from_value(val)?;
    let saved = svc.upsert_pipeline(pipeline)?;
    assert_eq!(saved.jobs.len(), 3);

    svc.upsert_cron_job(UpsertCronInput {
        id: CronJobId::parse("self-ci-cron")?,
        name: "Self CI Cron".to_string(),
        pipeline_id: saved.id.clone(),
        schedule: CronExpression::parse("@every 60s")?,
        enabled: true,
        overlap_policy: OverlapPolicy::CancelPrevious,
        branch_override: None,
        inputs: BTreeMap::new(),
    })?;

    clock.advance(61);
    assert_eq!(svc.tick()?.cron_triggered, 1);
    clock.advance(61);
    assert_eq!(svc.tick()?.cron_triggered, 1);

    let runs = svc.list_runs(Some(saved.id.as_str()), None, 10)?;
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].status, RunStatus::Pending);
    assert_eq!(runs[1].status, RunStatus::Cancelled);

    let cfg_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/colab-cron/config",
            "body": json!({ "worker_selection_strategy": "round_robin" }).to_string()
        }),
        &svc,
    );
    assert_eq!(cfg_resp["status"], 200);
    assert_eq!(
        svc.get_config()?.worker_selection_strategy,
        colab_cron::domain::WorkerSelectionStrategy::RoundRobin
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
