//! Google Colab API (`colaboratory.googleapis.com/v1beta`) & `google-colab-cli` (`COLAB_PROFILE`) Adapter.

use crate::domain::{ColabAccount, ColabAuthMode, DomainError, GpuType};
use crate::ports::{ColabApiPort, ColabRuntimeInfo, ColabSessionPulseOutcome};
use crate::transport::oauth::url_encode_component;
use crate::transport::process_runner::{
    run_command_with_timeout, DEFAULT_COLAB_EXEC_TIMEOUT, DEFAULT_COLAB_NEW_TIMEOUT,
};
use serde_json::{json, Value};
use std::process::Command;
use std::time::Duration;

const DEFAULT_COLAB_API_BASE: &str = "https://colaboratory.googleapis.com/v1beta";

pub struct LiveColabApiAdapter {
    api_base_url: String,
}

impl LiveColabApiAdapter {
    #[must_use]
    pub fn new(api_base_url: Option<String>) -> Self {
        let base = api_base_url
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_COLAB_API_BASE.to_string());
        Self { api_base_url: base }
    }

    fn build_agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .timeout_connect(Some(Duration::from_secs(5)))
            .build()
            .into()
    }

    fn require_bearer(account: &ColabAccount) -> Result<&str, DomainError> {
        account
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Unauthorized(format!(
                    "Colab account '{}' has no access_token configured",
                    account.id
                ))
            })
    }

    fn run_colab_cli(profile: &str, args: &[&str]) -> Result<String, DomainError> {
        let timeout = if args.first().copied() == Some("new") {
            DEFAULT_COLAB_NEW_TIMEOUT
        } else {
            DEFAULT_COLAB_EXEC_TIMEOUT
        };
        let mut cmd = Command::new("colab");
        cmd.env("COLAB_PROFILE", profile).args(args);
        let out = run_command_with_timeout(
            &mut cmd,
            timeout,
            &format!("colab-cli (profile '{profile}')"),
        )?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(DomainError::Dispatch(format!(
                "colab-cli exited with {}: {}",
                out.status,
                stderr.trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

impl ColabApiPort for LiveColabApiAdapter {
    fn list_runtimes(&self, account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        match account.auth_mode {
            ColabAuthMode::OAuthToken => {
                let token = Self::require_bearer(account)?;
                let url = format!("{}/runtimes", self.api_base_url);
                let agent = Self::build_agent();
                let mut resp = agent
                    .get(&url)
                    .header("authorization", &format!("Bearer {token}"))
                    .call()
                    .map_err(|e| DomainError::Dispatch(format!("GET {url} failed: {e}")))?;
                let body: Value = resp
                    .body_mut()
                    .read_json()
                    .map_err(|e| DomainError::Dispatch(format!("invalid runtimes JSON: {e}")))?;
                Ok(parse_runtimes_array(&body))
            }
            ColabAuthMode::ColabCliProfile => {
                let stdout = Self::run_colab_cli(&account.colab_profile, &["list", "--json"])
                    .or_else(|_| Self::run_colab_cli(&account.colab_profile, &["list"]))?;
                if let Ok(val) = serde_json::from_str::<Value>(&stdout) {
                    return Ok(parse_runtimes_array(&val));
                }
                Ok(Vec::new())
            }
        }
    }

    fn create_runtime(
        &self,
        account: &ColabAccount,
        gpu: &GpuType,
        request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        match account.auth_mode {
            ColabAuthMode::OAuthToken => {
                let token = Self::require_bearer(account)?;
                let encoded_req = url_encode_component(request_id);
                let url = format!("{}/runtimes?requestId={encoded_req}", self.api_base_url);
                let machine_type = gpu_to_colab_machine_type(gpu);
                let payload = json!({
                    "runtimeSpec": {
                        "machineType": machine_type
                    }
                });
                let agent = Self::build_agent();
                let mut resp = agent
                    .post(&url)
                    .header("authorization", &format!("Bearer {token}"))
                    .send_json(&payload)
                    .map_err(|e| DomainError::Dispatch(format!("POST {url} failed: {e}")))?;
                let body: Value = resp.body_mut().read_json().map_err(|e| {
                    DomainError::Dispatch(format!("invalid create runtime JSON: {e}"))
                })?;
                Ok(parse_single_runtime(&body, machine_type))
            }
            ColabAuthMode::ColabCliProfile => {
                let gpu_arg = gpu_to_cli_flag(gpu);
                let stdout =
                    Self::run_colab_cli(&account.colab_profile, &["new", "--gpu", gpu_arg])?;
                Ok(ColabRuntimeInfo {
                    name: if stdout.is_empty() {
                        format!("runtimes/{}-{request_id}", account.colab_profile)
                    } else {
                        stdout
                    },
                    state: "RUNNING".to_string(),
                    machine_type: gpu_to_colab_machine_type(gpu).to_string(),
                    accelerator: Some(gpu_arg.to_string()),
                    proxy_url: None,
                    proxy_token: None,
                })
            }
        }
    }

    fn delete_runtime(
        &self,
        account: &ColabAccount,
        runtime_name: &str,
    ) -> Result<(), DomainError> {
        let clean_name = runtime_name.trim().trim_start_matches('/');
        if clean_name.is_empty()
            || clean_name.contains("..")
            || clean_name.starts_with('-')
            || clean_name
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '\\'))
        {
            return Err(DomainError::Validation(format!(
                "invalid runtime_name '{runtime_name}'"
            )));
        }
        match account.auth_mode {
            ColabAuthMode::OAuthToken => {
                let token = Self::require_bearer(account)?;
                let path_part = if clean_name.starts_with("runtimes/") {
                    clean_name.to_string()
                } else {
                    format!("runtimes/{clean_name}")
                };
                let url = format!("{}/{path_part}", self.api_base_url);
                let agent = Self::build_agent();
                agent
                    .delete(&url)
                    .header("authorization", &format!("Bearer {token}"))
                    .call()
                    .map_err(|e| DomainError::Dispatch(format!("DELETE {url} failed: {e}")))?;
                Ok(())
            }
            ColabAuthMode::ColabCliProfile => {
                let _ = Self::run_colab_cli(&account.colab_profile, &["rm", "--", clean_name])
                    .or_else(|_| {
                        Self::run_colab_cli(&account.colab_profile, &["rm", clean_name])
                    })?;
                Ok(())
            }
        }
    }

    fn check_auth_status(&self, account: &ColabAccount) -> Result<String, DomainError> {
        match account.auth_mode {
            ColabAuthMode::OAuthToken => {
                let token = Self::require_bearer(account)?;
                let url = format!("{}/subscription", self.api_base_url);
                let agent = Self::build_agent();
                let mut resp = agent
                    .get(&url)
                    .header("authorization", &format!("Bearer {token}"))
                    .call()
                    .map_err(|e| DomainError::Unauthorized(format!("GET {url} failed: {e}")))?;
                let body: Value = resp.body_mut().read_json().map_err(|e| {
                    DomainError::Dispatch(format!("invalid subscription JSON: {e}"))
                })?;
                let tier = body
                    .get("subscriptionTier")
                    .or_else(|| body.get("tier"))
                    .and_then(Value::as_str)
                    .unwrap_or("active");
                Ok(tier.to_string())
            }
            ColabAuthMode::ColabCliProfile => {
                Self::run_colab_cli(&account.colab_profile, &["auth", "status"])
            }
        }
    }

    fn execute_script_on_session(
        &self,
        account: &ColabAccount,
        session_name: &str,
        gpu: &GpuType,
        python_script: &str,
        oauth_client: Option<(&str, &str)>,
    ) -> Result<String, DomainError> {
        crate::transport::colab_cli_exec::execute_script_via_colab_cli(
            account,
            session_name,
            gpu,
            python_script,
            oauth_client,
        )
    }

    fn execute_script_on_shared_session(
        &self,
        account: &ColabAccount,
        guest_runner_name: &str,
        gpu: &GpuType,
        python_script: &str,
        oauth_client: Option<(&str, &str)>,
    ) -> Result<Option<String>, DomainError> {
        crate::transport::colab_hosted_runners::execute_shared_runner_via_colab_cli(
            account,
            guest_runner_name,
            gpu,
            python_script,
            oauth_client,
        )
    }

    fn cleanup_trash_sessions(
        &self,
        account: &ColabAccount,
        protected_online_names: &[String],
        prune_offline_named: bool,
        oauth_client: Option<(&str, &str)>,
    ) -> Result<(usize, usize, Vec<String>), DomainError> {
        crate::transport::colab_orphan_reclaim::cleanup_account_colab_sessions(
            account,
            protected_online_names,
            prune_offline_named,
            oauth_client,
        )
    }

    fn pulse_tracked_sessions(
        &self,
        account: &ColabAccount,
        oauth_client: Option<(&str, &str)>,
    ) -> Result<ColabSessionPulseOutcome, DomainError> {
        crate::transport::colab_session_keepalive::pulse_account_colab_sessions(
            account,
            oauth_client,
        )
    }

    fn read_refreshed_access_token(&self, account: &ColabAccount) -> Option<String> {
        crate::transport::colab_cli_exec::read_refreshed_account_token(account)
    }

    fn read_tracked_sessions(&self, account: &ColabAccount) -> Option<Vec<String>> {
        crate::transport::colab_cli_exec::read_tracked_account_sessions(account)
    }

    fn read_recently_booted_sessions(
        &self,
        account: &ColabAccount,
        grace_secs: u64,
    ) -> Vec<String> {
        crate::transport::colab_cli_exec::read_recently_booted_account_sessions(account, grace_secs)
    }
}

fn gpu_to_colab_machine_type(gpu: &GpuType) -> &'static str {
    match gpu {
        GpuType::Cpu => "n1-standard-2",
        GpuType::T4 | GpuType::Custom(_) => "nvidia-tesla-t4",
        GpuType::L4 => "nvidia-l4",
        GpuType::V100 => "nvidia-tesla-v100",
        GpuType::A100 => "nvidia-tesla-a100",
        GpuType::TpuV2 => "tpu-v5e-1",
    }
}

fn gpu_to_cli_flag(gpu: &GpuType) -> &'static str {
    match gpu {
        GpuType::Cpu => "CPU",
        GpuType::T4 | GpuType::Custom(_) => "T4",
        GpuType::L4 => "L4",
        GpuType::V100 => "V100",
        GpuType::A100 => "A100",
        GpuType::TpuV2 => "TPU",
    }
}

fn parse_runtimes_array(body: &Value) -> Vec<ColabRuntimeInfo> {
    let arr = body
        .get("runtimes")
        .and_then(Value::as_array)
        .or_else(|| body.as_array());
    let Some(items) = arr else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| parse_single_runtime(item, "unknown"))
        .collect()
}

fn parse_single_runtime(body: &Value, default_machine: &str) -> ColabRuntimeInfo {
    let root = body.get("response").unwrap_or(body);
    let name = root
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("runtimes/pending")
        .to_string();
    let state = root
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("PROVISIONING")
        .to_string();
    let machine_type = root
        .get("runtimeSpec")
        .and_then(|s| s.get("machineType"))
        .or_else(|| root.get("machine_type"))
        .and_then(Value::as_str)
        .unwrap_or(default_machine)
        .to_string();
    let accelerator = root
        .get("accelerator")
        .or_else(|| {
            root.get("runtimeSpec")
                .and_then(|s| s.get("acceleratorType").or_else(|| s.get("accelerator")))
        })
        .and_then(Value::as_str)
        .map(str::to_string);
    let conn = root.get("connectionInfo");
    let proxy_url = conn
        .and_then(|c| c.get("url").or_else(|| c.get("proxyUrl")))
        .and_then(Value::as_str)
        .map(str::to_string);
    let proxy_token = conn
        .and_then(|c| c.get("token"))
        .and_then(Value::as_str)
        .map(str::to_string);

    ColabRuntimeInfo {
        name,
        state,
        machine_type,
        accelerator,
        proxy_url,
        proxy_token,
    }
}
