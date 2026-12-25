use colab_cron::domain::{ColabAccount, DomainError, GpuType};
use colab_cron::handlers::handle_request;
use colab_cron::ports::{ClockPort, ColabApiPort, ColabRuntimeInfo, NoopDispatcher};
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct StaticClock(u64);
impl ClockPort for StaticClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

struct CountingColabApi(AtomicUsize);
impl ColabApiPort for CountingColabApi {
    fn list_runtimes(&self, _account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        Ok(Vec::new())
    }

    fn create_runtime(
        &self,
        account: &ColabAccount,
        gpu: &GpuType,
        _request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        let seq = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(ColabRuntimeInfo {
            name: format!("runtimes/{}-rt-{seq}", account.id),
            state: "RUNNING".to_string(),
            machine_type: if gpu.is_cpu() {
                "n1-standard-2".to_string()
            } else {
                "n1-standard-4".to_string()
            },
            accelerator: (!gpu.is_cpu()).then(|| format!("{gpu:?}")),
            proxy_url: None,
            proxy_token: None,
        })
    }

    fn delete_runtime(&self, _account: &ColabAccount, _name: &str) -> Result<(), DomainError> {
        Ok(())
    }

    fn check_auth_status(&self, account: &ColabAccount) -> Result<String, DomainError> {
        Ok(account.subscription_tier.clone())
    }
}

fn make_service(label: &str) -> Result<ColabCronService, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_tier_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let storage = Arc::new(FileStorageAdapter::try_new(&dir)?);
    Ok(ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_700_000_000)),
    )?
    .with_colab_api(Arc::new(CountingColabApi(AtomicUsize::new(0)))))
}

fn upsert_account(svc: &ColabCronService, payload: &Value) -> Value {
    handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/upsert",
            "body": payload.to_string()
        }),
        svc,
    )
}

#[test]
fn free_tier_allows_four_cpu_sessions_and_throttles_on_gpu() -> Result<(), Box<dyn Error>> {
    let svc = make_service("free_tier")?;
    let resp = upsert_account(
        &svc,
        &json!({
            "id": "free-cpu",
            "colab_profile": "free-cpu@example.com",
            "subscription_tier": "free",
            "preferred_gpu": "CPU"
        }),
    );
    assert_eq!(resp.get("status").and_then(Value::as_u64), Some(200));

    for _ in 0..4 {
        svc.provision_runtime_for_account("free-cpu", Some(GpuType::Cpu))?;
    }
    assert!(svc
        .provision_runtime_for_account("free-cpu", Some(GpuType::Cpu))
        .is_err());

    let gpu_resp = upsert_account(
        &svc,
        &json!({
            "id": "free-gpu",
            "colab_profile": "free-gpu@example.com",
            "subscription_tier": "free",
            "preferred_gpu": "CPU"
        }),
    );
    assert_eq!(gpu_resp.get("status").and_then(Value::as_u64), Some(200));
    svc.provision_runtime_for_account("free-gpu", Some(GpuType::T4))?;
    assert!(svc
        .provision_runtime_for_account("free-gpu", Some(GpuType::T4))
        .is_err());
    svc.provision_runtime_for_account("free-gpu", Some(GpuType::Cpu))?;
    assert!(svc
        .provision_runtime_for_account("free-gpu", Some(GpuType::Cpu))
        .is_err());
    Ok(())
}

#[test]
fn payg_pro_high_ram_and_pro_plus_background_policies() -> Result<(), Box<dyn Error>> {
    let svc = make_service("paid_tiers")?;

    // Pay As You Go: 5 sessions while compute_units > 0, blocked at 0
    upsert_account(
        &svc,
        &json!({
            "id": "payg-ok",
            "colab_profile": "payg@example.com",
            "subscription_tier": "pay_as_you_go",
            "preferred_gpu": "CPU",
            "compute_units": 12.5
        }),
    );
    for _ in 0..5 {
        svc.provision_runtime_for_account("payg-ok", Some(GpuType::Cpu))?;
    }
    assert!(svc
        .provision_runtime_for_account("payg-ok", Some(GpuType::Cpu))
        .is_err());

    upsert_account(
        &svc,
        &json!({
            "id": "payg-empty",
            "colab_profile": "payg-empty@example.com",
            "subscription_tier": "pay_as_you_go",
            "preferred_gpu": "CPU",
            "compute_units": 0.0
        }),
    );
    assert!(svc
        .provision_runtime_for_account("payg-empty", Some(GpuType::Cpu))
        .is_err());

    // Colab Pro with High-RAM on CPU: capped at 3
    upsert_account(
        &svc,
        &json!({
            "id": "pro-highram",
            "colab_profile": "pro@example.com",
            "subscription_tier": "pro",
            "preferred_gpu": "CPU",
            "high_ram": true
        }),
    );
    for _ in 0..3 {
        svc.provision_runtime_for_account("pro-highram", Some(GpuType::Cpu))?;
    }
    assert!(svc
        .provision_runtime_for_account("pro-highram", Some(GpuType::Cpu))
        .is_err());

    // Background execution rejected on Free/Pro, allowed on Pro+ with 5+ sessions
    let bad_bg = upsert_account(
        &svc,
        &json!({
            "id": "bad-bg",
            "colab_profile": "bad@example.com",
            "subscription_tier": "pro",
            "preferred_gpu": "CPU",
            "background_execution": true
        }),
    );
    assert_eq!(bad_bg.get("status").and_then(Value::as_u64), Some(400));

    let pro_plus_resp = upsert_account(
        &svc,
        &json!({
            "id": "pro-plus",
            "colab_profile": "proplus@example.com",
            "subscription_tier": "pro_plus",
            "preferred_gpu": "CPU",
            "background_execution": true
        }),
    );
    assert_eq!(
        pro_plus_resp.get("status").and_then(Value::as_u64),
        Some(200)
    );
    for _ in 0..6 {
        svc.provision_runtime_for_account("pro-plus", Some(GpuType::Cpu))?;
    }

    let accounts = svc.list_colab_accounts()?;
    let pp = accounts
        .iter()
        .find(|a| a.id.as_str() == "pro-plus")
        .ok_or("missing pro-plus")?;
    assert!(pp.session_policy.background_execution_enabled);
    assert_eq!(pp.session_policy.active_sessions, 6);
    Ok(())
}
