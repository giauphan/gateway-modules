use colab_cron::domain::{
    redact_secrets, DomainError, GpuType, RegisterWorkerInput, TransportMode, WorkerId,
};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{NoopDispatcher, SystemClock};
use colab_cron::service::ColabCronService;
use colab_cron::storage::SqliteClusterStorage;
use colab_cron::transport::crypto::verify_github_signature;
use ring::hmac;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::error::Error;
use std::sync::Arc;

fn temp_dir(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_sec_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn parse_resp_body(resp: &Value) -> Result<Value, Box<dyn Error>> {
    let body_str = resp["body"].as_str().ok_or("missing body string")?;
    Ok(serde_json::from_str(body_str)?)
}

#[test]
fn cow_secret_redaction_borrows_when_clean_and_masks_matches() {
    let secrets = ["super_secret_token_123", "ghp_abcdef987654"];

    let clean = redact_secrets("cargo test passed with 0 warnings", &secrets);
    assert!(matches!(clean, Cow::Borrowed(_)));
    assert_eq!(clean, "cargo test passed with 0 warnings");

    let leaked = redact_secrets("curl -H 'Authorization: Bearer ghp_abcdef987654'", &secrets);
    assert!(matches!(leaked, Cow::Owned(_)));
    assert!(!leaked.contains("ghp_abcdef987654"));
    assert!(leaked.contains("***REDACTED***"));
}

#[test]
fn github_hmac_signature_verification() {
    let secret = "my_webhook_secret_key";
    let payload = br#"{"ref":"refs/heads/main","after":"abc123"}"#;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, payload);
    let mut hex = String::from("sha256=");
    for b in tag.as_ref() {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }

    assert!(verify_github_signature(secret, payload, &hex));
    assert!(!verify_github_signature(secret, b"tampered", &hex));
    assert!(!verify_github_signature("wrong", payload, &hex));
    assert!(!verify_github_signature(secret, payload, "invalid"));
}

fn mcp_call(
    svc: &ColabCronService,
    name: &str,
    arguments: &Value,
) -> Result<Value, Box<dyn Error>> {
    let req = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": json!({ "name": name, "arguments": arguments }).to_string()
    });
    let resp = handle_request(&req, svc);
    assert_eq!(resp["status"], 200);
    let body = parse_resp_body(&resp)?;
    let text = body["content"][0]["text"]
        .as_str()
        .ok_or("missing mcp text")?;
    Ok(serde_json::from_str(text)?)
}

#[test]
fn sqlite_roundtrip_and_secret_redaction_via_mcp() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("sqlite_mcp")?;
    let db_path = dir.join("colab_cron.db");

    {
        let storage = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
        let noop = Arc::new(NoopDispatcher);
        let svc =
            ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;

        mcp_call(
            &svc,
            "colab-cron__register_worker",
            &json!({
                "id": "colab-a100-1",
                "name": "Colab A100 Node",
                "gpu_type": "A100",
                "labels": ["colab", "gpu", "a100"]
            }),
        )?;
        mcp_call(
            &svc,
            "set_secret",
            &json!({ "name": "HF_TOKEN", "value": "hf_live_secret_9999" }),
        )?;
        mcp_call(
            &svc,
            "upsert_pipeline",
            &json!({
                "id": "hf-train",
                "name": "HF Train",
                "jobs": [{
                    "id": "train",
                    "name": "Train",
                    "runs_on": ["colab", "gpu"],
                    "steps": [{ "name": "Run", "kind": "shell", "command": "python3 train.py" }]
                }]
            }),
        )?;

        let trig_json = mcp_call(
            &svc,
            "trigger_pipeline",
            &json!({ "pipeline_id": "hf-train" }),
        )?;
        let run_id = trig_json["run"]["id"].as_str().ok_or("missing run id")?;
        let exec_id = trig_json["run"]["job_executions"][0]["exec_id"]
            .as_str()
            .ok_or("missing exec id")?;

        let poll = svc
            .poll_next_job("colab-a100-1", None)?
            .ok_or("expected queued job")?;
        assert_eq!(
            poll.secrets.get("HF_TOKEN").map(String::as_str),
            Some("hf_live_secret_9999")
        );

        svc.complete_job(
            run_id,
            exec_id,
            Some("colab-a100-1"),
            true,
            Some(0),
            &["Using token hf_live_secret_9999".to_string()],
            None,
        )?;

        let run = svc.get_run(run_id)?;
        let log_msg = &run.job_executions[0].logs[0].message;
        assert!(!log_msg.contains("hf_live_secret_9999"));
        assert!(log_msg.contains("***REDACTED***"));
    }

    let storage2 = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let noop2 = Arc::new(NoopDispatcher);
    let svc2 = ColabCronService::new(
        storage2,
        Arc::clone(&noop2) as _,
        noop2,
        Arc::new(SystemClock),
    )?;
    assert_eq!(svc2.list_workers()?.len(), 1);
    assert_eq!(svc2.list_pipelines()?.len(), 1);
    assert_eq!(svc2.list_secrets()?.len(), 1);
    assert_eq!(svc2.list_runs(None, None, 10)?.len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn artifact_traversal_notebook_gen_and_ui_render() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("art_nb_ui")?;
    let db_path = dir.join("colab_cron.db");
    let storage = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let noop = Arc::new(NoopDispatcher);
    let svc = ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;

    let pipe_req = json!({
        "method": "POST",
        "path": "/pipelines/upsert",
        "body": json!({
            "id": "p-art",
            "name": "Art Pipe",
            "jobs": [{
                "id": "build",
                "name": "Build",
                "steps": [{ "name": "Build", "kind": "shell", "command": "echo hi" }]
            }]
        }).to_string()
    });
    assert_eq!(handle_request(&pipe_req, &svc)["status"], 200);

    let trig_body = parse_resp_body(&handle_request(
        &json!({
            "method": "POST",
            "path": "/pipelines/trigger",
            "body": json!({ "pipeline_id": "p-art" }).to_string()
        }),
        &svc,
    ))?;
    let run_id = trig_body["run"]["id"].as_str().ok_or("missing run id")?;
    let exec_id = trig_body["run"]["job_executions"][0]["exec_id"]
        .as_str()
        .ok_or("missing exec id")?;

    // Queued (inactive) job must reject artifact upload before writing to disk
    let inactive_art =
        svc.register_artifact(run_id, exec_id, Some("wk-art"), "early.json", b"nope");
    assert!(matches!(inactive_art, Err(DomainError::Conflict(_))));
    assert!(svc.read_artifact(run_id, "early.json").is_err());

    svc.register_worker(RegisterWorkerInput {
        id: WorkerId::parse("wk-art")?,
        name: "Art Worker".to_string(),
        account_label: "acct".to_string(),
        gpu_type: GpuType::Cpu,
        transport_mode: TransportMode::PullAgent,
        endpoint_url: None,
        labels: vec!["colab".to_string()],
        priority: 1,
        max_concurrent_jobs: 1,
        max_session_secs: 3600,
        allow_private_endpoints: false,
    })?;
    let _claimed = svc.poll_next_job("wk-art", None)?.ok_or("claim art job")?;

    let art = svc.register_artifact(
        run_id,
        exec_id,
        Some("wk-art"),
        "metrics.json",
        br#"{"acc":0.99}"#,
    )?;
    assert_eq!(art.size_bytes, 12);
    assert_eq!(
        svc.read_artifact(run_id, "metrics.json")?,
        br#"{"acc":0.99}"#
    );

    let bad_art = svc.register_artifact(run_id, exec_id, Some("wk-art"), "../escape.txt", b"bad");
    assert!(matches!(bad_art, Err(DomainError::Validation(_))));

    let nb_req = json!({
        "method": "POST",
        "path": "/tools/call",
        "body": json!({
            "name": "colab-cron__generate_colab_notebook",
            "arguments": {
                "worker_id": "colab-a100-1",
                "orchestrator_url": "https://ci.example.com/custom/colab-cron"
            }
        }).to_string()
    });
    let nb_body = parse_resp_body(&handle_request(&nb_req, &svc))?;
    let nb_text = nb_body["content"][0]["text"]
        .as_str()
        .ok_or("missing nb text")?;
    let nb_json: Value = serde_json::from_str(nb_text)?;
    assert_eq!(nb_json["notebook_ipynb"]["nbformat"], 4);

    let ui_resp = handle_request(
        &json!({ "method": "GET", "path": "/custom/colab-cron/ui" }),
        &svc,
    );
    assert_eq!(ui_resp["status"], 200);
    let ui_html = ui_resp["body"].as_str().ok_or("missing html")?;
    assert!(ui_html.contains("Colab CI/CD &amp; Cron Orchestrator"));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
