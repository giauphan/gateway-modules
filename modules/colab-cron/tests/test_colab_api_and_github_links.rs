use colab_cron::domain::{
    AccountId, ColabAccount, ColabAuthMode, DomainError, GpuType, Pipeline, PipelineId,
    PipelineJob, PipelineStep, StepCondition, StepKind,
};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{ClockPort, ColabApiPort, ColabRuntimeInfo, NoopDispatcher};
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::colab_api_client::LiveColabApiAdapter;
use ring::hmac;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

struct StaticClock(u64);
impl ClockPort for StaticClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

struct FailoverColabApiFake {
    fail_account_id: String,
}

impl ColabApiPort for FailoverColabApiFake {
    fn list_runtimes(&self, account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        Ok(vec![ColabRuntimeInfo {
            name: format!("runtimes/{}-1", account.id),
            state: "RUNNING".to_string(),
            machine_type: "nvidia-tesla-t4".to_string(),
            accelerator: Some("T4".to_string()),
            proxy_url: None,
            proxy_token: None,
        }])
    }

    fn create_runtime(
        &self,
        account: &ColabAccount,
        _gpu: &GpuType,
        request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        if account.id.as_str() == self.fail_account_id {
            return Err(DomainError::Dispatch(
                "429 RESOURCE_EXHAUSTED: GPU quota reached".to_string(),
            ));
        }
        Ok(ColabRuntimeInfo {
            name: format!("runtimes/{}-{}", account.id, &request_id[..8]),
            state: "RUNNING".to_string(),
            machine_type: "nvidia-tesla-t4".to_string(),
            accelerator: Some("T4".to_string()),
            proxy_url: Some("https://colab-proxy.example.com".to_string()),
            proxy_token: Some("proxy-tok-123".to_string()),
        })
    }

    fn delete_runtime(
        &self,
        _account: &ColabAccount,
        _runtime_name: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    fn check_auth_status(&self, _account: &ColabAccount) -> Result<String, DomainError> {
        Ok("pro".to_string())
    }
}

fn temp_dir(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_acc_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn make_test_pipeline(id: &str) -> Result<Pipeline, Box<dyn Error>> {
    Ok(Pipeline {
        id: PipelineId::parse(id)?,
        name: "GitHub Linked CI".to_string(),
        description: String::new(),
        repo_url: Some("https://github.com/giauphan/gateway-modules".to_string()),
        default_branch: "main".to_string(),
        env: BTreeMap::new(),
        webhook_secret_ref: None,
        notify_webhook_url: None,
        jobs: vec![PipelineJob {
            id: "ci".to_string(),
            name: "CI".to_string(),
            needs: vec![],
            runs_on: vec!["colab".to_string()],
            required_gpu: Some(GpuType::T4),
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
    })
}

fn handle_mock_colab_http(stream: &mut std::net::TcpStream) -> Result<(), Box<dyn Error>> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    reader.read_line(&mut req_line)?;
    let mut content_len = 0_usize;
    let mut auth_ok = false;
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h)?;
        if n == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        let lower = h.to_ascii_lowercase();
        if lower.starts_with("authorization: bearer ya29.test_oauth_tok") {
            auth_ok = true;
        }
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    if content_len > 0 {
        let mut buf = vec![0_u8; content_len];
        reader.read_exact(&mut buf)?;
    }

    let (status, body) = if !auth_ok {
        ("401 Unauthorized", json!({"error": "missing token"}))
    } else if req_line.starts_with("GET /v1beta/subscription") {
        ("200 OK", json!({"subscriptionTier": "pro_plus"}))
    } else if req_line.starts_with("POST /v1beta/runtimes") {
        (
            "200 OK",
            json!({
                "name": "runtimes/rt-mock-99",
                "state": "RUNNING",
                "runtimeSpec": { "machineType": "nvidia-tesla-t4" },
                "connectionInfo": { "url": "https://mock-colab.example.com", "token": "rt-tok" }
            }),
        )
    } else if req_line.starts_with("GET /v1beta/runtimes") {
        (
            "200 OK",
            json!({"runtimes": [{"name": "runtimes/rt-mock-99", "state": "RUNNING"}]}),
        )
    } else {
        ("200 OK", json!({"deleted": true}))
    };
    let body_str = body.to_string();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    stream.write_all(resp.as_bytes())?;
    Ok(())
}

#[test]
fn live_colab_api_adapter_oauth_lifecycle_against_mock_v1beta() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().take(4).flatten() {
            let _ = handle_mock_colab_http(&mut s);
        }
    });

    let dir = temp_dir("live_api")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let noop = Arc::new(NoopDispatcher);
    let api = Arc::new(LiveColabApiAdapter::new(
        Some(format!("http://127.0.0.1:{port}/v1beta")),
        None,
    ));
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&noop) as _,
        noop,
        Arc::new(StaticClock(1_767_225_600)),
    )?
    .with_colab_api(api);

    let saved = svc.upsert_colab_account(ColabAccount {
        id: AccountId::parse("acct-oauth")?,
        email: Some("dev@example.com".to_string()),
        colab_profile: "dev@example.com".to_string(),
        auth_mode: ColabAuthMode::OAuthToken,
        access_token: Some("ya29.test_oauth_tok".to_string()),
        refresh_token: None,
        subscription_tier: "free".to_string(),
        preferred_gpu: GpuType::T4,
        high_ram: false,
        background_execution: false,
        compute_units: None,
        active_gpu_sessions: 0,
        active_gpu_runtime_names: vec![],
        enabled: true,
        cooldown_until: None,
        active_runtime_names: vec![],
        last_verified_at: None,
        created_at: 0,
        updated_at: 0,
    })?;
    assert!(saved.has_access_token);
    let list_json = serde_json::to_string(&svc.list_colab_accounts()?)?;
    assert!(!list_json.contains("ya29.test_oauth_tok"));

    let verified = svc.verify_colab_account("acct-oauth")?;
    assert_eq!(verified.subscription_tier, "pro_plus");

    let rt = svc.provision_runtime_for_account("acct-oauth", Some(GpuType::T4))?;
    assert_eq!(rt.name, "runtimes/rt-mock-99");
    assert_eq!(svc.list_colab_accounts()?[0].active_gpu_sessions, 1);
    assert_eq!(svc.list_account_runtimes("acct-oauth")?.len(), 1);
    assert_eq!(svc.list_colab_accounts()?[0].active_gpu_sessions, 1);
    svc.delete_account_runtime("acct-oauth", "runtimes/rt-mock-99")?;
    assert_eq!(svc.list_colab_accounts()?[0].active_gpu_sessions, 0);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn github_repo_link_auto_provisions_with_multi_account_failover() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("gh_link_failover")?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    let noop = Arc::new(NoopDispatcher);
    let fake_api = Arc::new(FailoverColabApiFake {
        fail_account_id: "acct-1".to_string(),
    });
    let svc = ColabCronService::new(
        storage,
        Arc::clone(&noop) as _,
        noop,
        Arc::new(StaticClock(1_767_225_600)),
    )?
    .with_colab_api(fake_api);

    for (id, profile) in [("acct-1", "one@example.com"), ("acct-2", "two@example.com")] {
        let req = json!({
            "method": "POST",
            "path": "/accounts/upsert",
            "body": json!({
                "id": id,
                "email": profile,
                "colab_profile": profile,
                "auth_mode": "colab_cli_profile",
                "preferred_gpu": "T4"
            }).to_string()
        });
        assert_eq!(handle_request(&req, &svc)["status"], 200);
    }

    svc.upsert_pipeline(make_test_pipeline("gw-self-ci")?)?;
    svc.set_secret("GH_LINK_SECRET", "gh_wh_secret_123")?;

    let link_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/github-links/upsert",
            "body": json!({
                "id": "link-gw",
                "repo_full_name": "giauphan/gateway-modules",
                "pipeline_id": "gw-self-ci",
                "colab_account_ids": ["acct-1", "acct-2"],
                "branch_filter": "feat/*",
                "auto_provision_runtime": true,
                "preferred_gpu": "T4",
                "webhook_secret_name": "GH_LINK_SECRET"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(link_resp["status"], 200);

    let payload = r#"{"ref":"refs/heads/feat/colab-api","after":"11223344","repository":{"full_name":"giauphan/gateway-modules"}}"#;
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"gh_wh_secret_123");
    let tag = hmac::sign(&key, payload.as_bytes());
    let mut sig = String::from("sha256=");
    for b in tag.as_ref() {
        use std::fmt::Write;
        let _ = write!(sig, "{b:02x}");
    }

    let wh_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/webhooks/github",
            "headers": { "x-hub-signature-256": sig, "x-github-event": "push" },
            "body": payload
        }),
        &svc,
    );
    assert_eq!(wh_resp["status"], 200);
    let body: Value = serde_json::from_str(wh_resp["body"].as_str().ok_or("missing body")?)?;
    assert_eq!(body["auto_provisioned"]["account_id"], "acct-2");
    assert_eq!(body["run"]["pipeline_id"], "gw-self-ci");

    let accounts = svc.list_colab_accounts()?;
    let a1 = accounts
        .iter()
        .find(|a| a.id.as_str() == "acct-1")
        .ok_or("missing acct-1")?;
    assert!(a1.cooldown_until.is_some());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
