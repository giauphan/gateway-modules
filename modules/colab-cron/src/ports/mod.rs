//! Application Layer: Inbound & Outbound Port Traits and DTOs.

use crate::domain::{
    ColabAccount, ColabWorker, CronJob, DomainError, GitHubRepoLink, GpuType, Pipeline,
    PipelineRun, PipelineStep, SecretEntry, WorkerHardwareStats, WorkerSelectionStrategy,
    DEFAULT_COLAB_MAX_SESSION_SECS, DEFAULT_HEARTBEAT_TIMEOUT_SECS,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterConfig {
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default = "default_tick_interval")]
    pub tick_interval_secs: u64,
    #[serde(default = "default_heartbeat_timeout")]
    pub heartbeat_timeout_secs: u64,
    #[serde(default = "default_max_session")]
    pub default_max_session_secs: u64,
    #[serde(default)]
    pub worker_selection_strategy: WorkerSelectionStrategy,
    #[serde(default)]
    pub public_orchestrator_url: String,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default)]
    pub allow_private_endpoints: bool,
    #[serde(default)]
    pub worker_registration_token: Option<String>,
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    #[serde(default)]
    pub oauth_client_secret: Option<String>,
}

const fn default_http_port() -> u16 {
    3190
}

const fn default_tick_interval() -> u64 {
    5
}

const fn default_heartbeat_timeout() -> u64 {
    DEFAULT_HEARTBEAT_TIMEOUT_SECS
}

const fn default_max_session() -> u64 {
    DEFAULT_COLAB_MAX_SESSION_SECS
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            http_port: default_http_port(),
            tick_interval_secs: default_tick_interval(),
            heartbeat_timeout_secs: default_heartbeat_timeout(),
            default_max_session_secs: default_max_session(),
            worker_selection_strategy: WorkerSelectionStrategy::GpuPriority,
            public_orchestrator_url: String::new(),
            proxy_url: String::new(),
            allow_private_endpoints: false,
            worker_registration_token: None,
            oauth_client_id: None,
            oauth_client_secret: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClusterSnapshot {
    pub config: ClusterConfig,
    pub workers: Vec<ColabWorker>,
    pub pipelines: Vec<Pipeline>,
    pub cron_jobs: Vec<CronJob>,
    pub runs: Vec<PipelineRun>,
    pub secrets: Vec<SecretEntry>,
    #[serde(default)]
    pub colab_accounts: Vec<ColabAccount>,
    #[serde(default)]
    pub github_links: Vec<GitHubRepoLink>,
    pub total_cron_triggers: u64,
    pub total_failovers: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColabRuntimeInfo {
    pub name: String,
    pub state: String,
    pub machine_type: String,
    pub accelerator: Option<String>,
    pub proxy_url: Option<String>,
    pub proxy_token: Option<String>,
}

pub trait ColabApiPort: Send + Sync {
    /// Lists active Colab runtimes for `account` via Colab API (`v1beta/runtimes`) or `colab-cli`.
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` or `DomainError::Unauthorized`.
    fn list_runtimes(&self, account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError>;

    /// Provisions a new Colab runtime for `account` with the requested `gpu` tier.
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` or `DomainError::Unauthorized`.
    fn create_runtime(
        &self,
        account: &ColabAccount,
        gpu: &GpuType,
        request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError>;

    /// Deletes/tears down a Colab runtime by resource `runtime_name` (e.g. `runtimes/abc`).
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` or `DomainError::Unauthorized`.
    fn delete_runtime(&self, account: &ColabAccount, runtime_name: &str)
        -> Result<(), DomainError>;

    /// Verifies authentication / subscription status for `account`.
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` or `DomainError::Dispatch`.
    fn check_auth_status(&self, account: &ColabAccount) -> Result<String, DomainError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchPayload {
    pub run_id: String,
    pub exec_id: String,
    pub pipeline_id: String,
    pub job_id: String,
    pub matrix_label: String,
    pub repo_url: Option<String>,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub working_dir: Option<String>,
    pub env: BTreeMap<String, String>,
    pub secrets: BTreeMap<String, String>,
    pub steps: Vec<PipelineStep>,
    pub timeout_secs: u64,
}

pub trait ClusterStoragePort: Send + Sync {
    /// Loads the persisted cluster snapshot (returning `Default` if uninitialized).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if persisted state is unreadable or corrupted.
    fn load_snapshot(&self) -> Result<ClusterSnapshot, DomainError>;

    /// Atomically persists the full cluster snapshot.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on persistence failure.
    fn save_snapshot(&self, snapshot: &ClusterSnapshot) -> Result<(), DomainError>;

    /// Saves a build artifact under `run_id/name` and returns `(sha256_hex, relative_path)`.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` or `DomainError::Validation` on path traversal or I/O failure.
    fn save_artifact(
        &self,
        run_id: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<(String, String), DomainError>;

    /// Reads a previously saved artifact's raw bytes.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` or `DomainError::Storage`.
    fn read_artifact(&self, run_id: &str, name: &str) -> Result<Vec<u8>, DomainError>;
}

pub trait WorkerPushDispatchPort: Send + Sync {
    /// Pushes a job payload directly to a `PushTunnel` Colab worker endpoint.
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` if the worker rejects or is unreachable.
    fn push_job(&self, worker: &ColabWorker, payload: &DispatchPayload) -> Result<(), DomainError>;

    /// Probes `/health` on a `PushTunnel` Colab worker.
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` on timeout or HTTP failure.
    fn probe_health(&self, worker: &ColabWorker) -> Result<WorkerHardwareStats, DomainError>;
}

pub trait NotificationPort: Send + Sync {
    /// Sends a JSON webhook notification to an external callback URL.
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` or `DomainError::SsrfBlocked`.
    fn send_webhook(&self, url: &str, body_json: &str) -> Result<(), DomainError>;
}

pub trait ClockPort: Send + Sync {
    fn now_secs(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl ClockPort for SystemClock {
    fn now_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

#[derive(Debug, Default)]
pub struct NoopDispatcher;

impl WorkerPushDispatchPort for NoopDispatcher {
    fn push_job(
        &self,
        _worker: &ColabWorker,
        _payload: &DispatchPayload,
    ) -> Result<(), DomainError> {
        Err(DomainError::Dispatch(
            "push dispatcher disabled".to_string(),
        ))
    }

    fn probe_health(&self, _worker: &ColabWorker) -> Result<WorkerHardwareStats, DomainError> {
        Err(DomainError::Dispatch(
            "push health probe disabled".to_string(),
        ))
    }
}

impl NotificationPort for NoopDispatcher {
    fn send_webhook(&self, _url: &str, _body_json: &str) -> Result<(), DomainError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct NoopColabApiAdapter;

impl ColabApiPort for NoopColabApiAdapter {
    fn list_runtimes(&self, _account: &ColabAccount) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        Ok(Vec::new())
    }

    fn create_runtime(
        &self,
        _account: &ColabAccount,
        _gpu: &GpuType,
        _request_id: &str,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        Err(DomainError::Dispatch(
            "Colab API provisioning adapter is disabled".to_string(),
        ))
    }

    fn delete_runtime(
        &self,
        _account: &ColabAccount,
        _runtime_name: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    fn check_auth_status(&self, _account: &ColabAccount) -> Result<String, DomainError> {
        Ok("noop".to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredCliProfile {
    pub profile_name: String,
    pub email: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
}

pub trait OAuthPort: Send + Sync {
    /// Exchanges an authorization code + PKCE `code_verifier` for OAuth tokens and optional email.
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` or `DomainError::Dispatch`.
    fn exchange_code(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<OAuthTokenResponse, DomainError>;

    /// Refreshes an `OAuth2` `access_token` using a stored `refresh_token`.
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` or `DomainError::Dispatch`.
    fn refresh_access_token(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        refresh_token: &str,
    ) -> Result<OAuthTokenResponse, DomainError>;

    /// Scans local `google-colab-cli` profile directories (`~/.config/colab-cli/profiles/*`).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on unexpected I/O failure.
    fn scan_cli_profiles(&self) -> Result<Vec<DiscoveredCliProfile>, DomainError>;
}

#[derive(Debug, Default)]
pub struct NoopOAuthAdapter;

impl OAuthPort for NoopOAuthAdapter {
    fn exchange_code(
        &self,
        _client_id: &str,
        _client_secret: Option<&str>,
        _code: &str,
        _code_verifier: &str,
        _redirect_uri: &str,
    ) -> Result<OAuthTokenResponse, DomainError> {
        Err(DomainError::Dispatch(
            "OAuth adapter is disabled".to_string(),
        ))
    }

    fn refresh_access_token(
        &self,
        _client_id: &str,
        _client_secret: Option<&str>,
        _refresh_token: &str,
    ) -> Result<OAuthTokenResponse, DomainError> {
        Err(DomainError::Dispatch(
            "OAuth adapter is disabled".to_string(),
        ))
    }

    fn scan_cli_profiles(&self) -> Result<Vec<DiscoveredCliProfile>, DomainError> {
        Ok(Vec::new())
    }
}
