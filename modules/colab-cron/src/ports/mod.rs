//! Application Layer: Inbound & Outbound Port Traits and DTOs.

use crate::domain::{
    AccountId, ColabAccount, ColabTask, ColabWorker, CronJob, DomainError, GitHubRepoLink, GpuType,
    Pipeline, PipelineRun, PipelineStep, SavedRunnerTarget, SecretEntry, WorkerHardwareStats,
    WorkerSelectionStrategy, DEFAULT_COLAB_MAX_SESSION_SECS, DEFAULT_HEARTBEAT_TIMEOUT_SECS,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterConfig {
    #[serde(default = "default_http_bind_host")]
    pub http_bind_host: String,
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
    pub allow_private_endpoints: bool,
    #[serde(default)]
    pub worker_registration_token: Option<String>,
    #[serde(default)]
    pub admin_api_token: Option<String>,
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    #[serde(default)]
    pub oauth_client_secret: Option<String>,
}

/// Redacted API view of `ClusterConfig` that never serializes secret/token values.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicClusterConfig {
    pub http_bind_host: String,
    pub http_port: u16,
    pub tick_interval_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub default_max_session_secs: u64,
    pub worker_selection_strategy: WorkerSelectionStrategy,
    pub public_orchestrator_url: String,
    pub allow_private_endpoints: bool,
    pub oauth_client_id: Option<String>,
    pub has_worker_registration_token: bool,
    pub has_admin_api_token: bool,
    pub has_oauth_client_secret: bool,
}

impl ClusterConfig {
    #[must_use]
    pub fn to_public_view(&self) -> PublicClusterConfig {
        PublicClusterConfig {
            http_bind_host: self.http_bind_host.clone(),
            http_port: self.http_port,
            tick_interval_secs: self.tick_interval_secs,
            heartbeat_timeout_secs: self.heartbeat_timeout_secs,
            default_max_session_secs: self.default_max_session_secs,
            worker_selection_strategy: self.worker_selection_strategy,
            public_orchestrator_url: self.public_orchestrator_url.clone(),
            allow_private_endpoints: self.allow_private_endpoints,
            oauth_client_id: self.oauth_client_id.clone(),
            has_worker_registration_token: self
                .worker_registration_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            has_admin_api_token: self
                .admin_api_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            has_oauth_client_secret: self
                .oauth_client_secret
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
        }
    }
}

fn default_http_bind_host() -> String {
    "127.0.0.1".to_string()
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
            http_bind_host: default_http_bind_host(),
            http_port: default_http_port(),
            tick_interval_secs: default_tick_interval(),
            heartbeat_timeout_secs: default_heartbeat_timeout(),
            default_max_session_secs: default_max_session(),
            worker_selection_strategy: WorkerSelectionStrategy::GpuPriority,
            public_orchestrator_url: String::new(),
            allow_private_endpoints: false,
            worker_registration_token: None,
            admin_api_token: None,
            oauth_client_id: None,
            oauth_client_secret: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOAuthFlow {
    pub state: String,
    pub account_id: AccountId,
    #[serde(default)]
    pub auto_derive_id: bool,
    pub preferred_gpu: GpuType,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedOAuthFlow {
    pub state: String,
    pub account_id: AccountId,
    pub email: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClusterSnapshot {
    pub config: ClusterConfig,
    pub workers: Vec<ColabWorker>,
    pub pipelines: Vec<Pipeline>,
    pub cron_jobs: Vec<CronJob>,
    pub runs: Vec<PipelineRun>,
    #[serde(default)]
    pub tasks: Vec<ColabTask>,
    pub secrets: Vec<SecretEntry>,
    #[serde(default)]
    pub colab_accounts: Vec<ColabAccount>,
    #[serde(default)]
    pub github_links: Vec<GitHubRepoLink>,
    #[serde(default)]
    pub saved_runner_targets: Vec<SavedRunnerTarget>,
    #[serde(default)]
    pub pending_oauth: Vec<PendingOAuthFlow>,
    #[serde(default)]
    pub completed_oauth: Vec<CompletedOAuthFlow>,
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

/// Summary of a native Google Colab tunnel + runtime-proxy keep-alive pulse for one account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColabSessionPulseOutcome {
    pub sessions_pulsed: usize,
    pub vanished_pruned: usize,
}

impl ColabRuntimeInfo {
    /// Classifies whether this runtime uses a GPU/TPU accelerator (`Some(true)`), CPU (`Some(false)`),
    /// or `None` when the upstream descriptor omitted hardware fields.
    #[must_use]
    pub fn classify_is_gpu(&self) -> Option<bool> {
        if let Some(ref acc) = self.accelerator {
            let trimmed = acc.trim();
            if !trimmed.is_empty() {
                return Some(!GpuType::parse_lossy(trimmed).is_cpu());
            }
        }
        let mt = self.machine_type.trim().to_ascii_uppercase();
        if mt.is_empty() || mt == "UNKNOWN" {
            return None;
        }
        let has_accel = mt.contains("NVIDIA")
            || mt.contains("TESLA")
            || mt.contains("GPU")
            || mt.contains("TPU")
            || mt.contains("A100")
            || mt.contains("V100")
            || mt.contains("L4")
            || mt.contains("T4");
        Some(has_accel)
    }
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

    /// Provisions a Colab session (`colab new`) and executes `python_script` (`colab exec`)
    /// headlessly using `account`'s OAuth credentials.
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` or `DomainError::Unauthorized` if unsupported or execution fails.
    fn execute_script_on_session(
        &self,
        _account: &ColabAccount,
        _session_name: &str,
        _gpu: &GpuType,
        _python_script: &str,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<String, DomainError> {
        Err(DomainError::Dispatch(
            "headless Colab session execution is not configured for this adapter".to_string(),
        ))
    }

    /// Multiplexes an additional isolated CPU runner (`guest_runner_name`) onto the least-loaded
    /// existing live CPU Colab VM of `account` via `colab exec`, returning `Ok(None)` when no
    /// eligible live CPU VM with free runner capacity exists on `account`.
    ///
    /// # Errors
    /// Returns `DomainError` if credential setup fails or `colab exec` times out.
    fn execute_script_on_shared_session(
        &self,
        _account: &ColabAccount,
        _guest_runner_name: &str,
        _gpu: &GpuType,
        _python_script: &str,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<Option<String>, DomainError> {
        Ok(None)
    }

    /// Reclaims untracked `[?]` orphan Colab sessions and (when `prune_offline_named` is true)
    /// named sessions not present in `protected_online_names`, returning
    /// `(orphans_reclaimed, offline_named_reclaimed, endpoint_errors)`.
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` if cleanup fails.
    fn cleanup_trash_sessions(
        &self,
        _account: &ColabAccount,
        _protected_online_names: &[String],
        _prune_offline_named: bool,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<(usize, usize, Vec<String>), DomainError> {
        Ok((0, 0, Vec::new()))
    }

    /// Sends native Google Colab tunnel (`GET /tun/m/<endpoint>/keep-alive/?authuser=0` with
    /// `X-Colab-Tunnel: Google`) and runtime-proxy (`GET <proxy_url>/api/kernels`) heartbeats
    /// for `account`'s active tracked sessions, pruning any locally tracked session whose
    /// assignment vanished server-side on Google Colab.
    ///
    /// # Errors
    /// Returns `DomainError::Dispatch` if credential preparation or the assignments query fails.
    fn pulse_tracked_sessions(
        &self,
        _account: &ColabAccount,
        _oauth_client: Option<(&str, &str)>,
    ) -> Result<ColabSessionPulseOutcome, DomainError> {
        Ok(ColabSessionPulseOutcome::default())
    }

    /// Reads back a refreshed OAuth `access_token` persisted on disk by `colab-cli` or orphan
    /// reclaim when it differs from `account.access_token` (`BUG-5`).
    fn read_refreshed_access_token(&self, _account: &ColabAccount) -> Option<String> {
        None
    }

    /// Reads tracked live Colab session names persisted for `account` (from `.live_sessions.json`
    /// or `sessions.json` fallback).
    fn read_tracked_sessions(&self, _account: &ColabAccount) -> Option<Vec<String>> {
        None
    }

    /// Reads session/runner names booted for `account` within the last `grace_secs` seconds.
    fn read_recently_booted_sessions(
        &self,
        _account: &ColabAccount,
        _grace_secs: u64,
    ) -> Vec<String> {
        Vec::new()
    }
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

    /// Optional directory shared across sibling worker processes for cross-process coordination locks.
    fn lock_dir(&self) -> Option<std::path::PathBuf> {
        None
    }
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

/// Live GitHub Actions self-hosted runner metadata returned by GitHub REST API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubActionsRunnerInfo {
    pub id: u64,
    pub name: String,
    pub os: String,
    pub status: String,
    pub busy: bool,
    pub labels: Vec<String>,
}

/// Short-lived GitHub Actions runner registration token (valid ~1 hour, single-use).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRegistrationToken {
    pub token: String,
    pub expires_at: String,
}

/// Outbound port for managing GitHub Actions self-hosted runners (`api.github.com`).
pub trait GitHubActionsPort: Send + Sync {
    /// Requests a short-lived registration token for `owner/repo` using a GitHub PAT.
    ///
    /// # Errors
    /// Returns `DomainError` if validation, authentication, or the GitHub API call fails.
    fn create_registration_token(
        &self,
        repo_full_name: &str,
        github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError>;

    /// Lists registered GitHub Actions self-hosted runners on `owner/repo` or `org`.
    ///
    /// # Errors
    /// Returns `DomainError` if validation, authentication, or the GitHub API call fails.
    fn list_repo_runners(
        &self,
        repo_full_name: &str,
        github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError>;

    /// Lists non-archived child repositories (`owner/repo`) belonging to a GitHub organization.
    ///
    /// # Errors
    /// Returns `DomainError` if validation, authentication, or the GitHub API call fails.
    fn list_org_repos(&self, _org: &str, _github_pat: &str) -> Result<Vec<String>, DomainError> {
        Ok(Vec::new())
    }

    /// Removes an offline self-hosted runner by numeric `runner_id` from `owner/repo` or `org`.
    ///
    /// # Errors
    /// Returns `DomainError` if validation, authentication, or the GitHub API call fails.
    fn delete_repo_runner(
        &self,
        _repo_full_name: &str,
        _runner_id: u64,
        _github_pat: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct NoopGitHubActionsAdapter;

impl GitHubActionsPort for NoopGitHubActionsAdapter {
    fn create_registration_token(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        Err(DomainError::Dispatch(
            "GitHub Actions adapter is disabled".to_string(),
        ))
    }

    fn list_repo_runners(
        &self,
        _repo_full_name: &str,
        _github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        Ok(Vec::new())
    }
}
