//! Application Layer: Inbound & Outbound Port Traits and DTOs.

use crate::domain::{
    ColabWorker, CronJob, DomainError, Pipeline, PipelineRun, PipelineStep, SecretEntry,
    WorkerHardwareStats, WorkerSelectionStrategy, DEFAULT_COLAB_MAX_SESSION_SECS,
    DEFAULT_HEARTBEAT_TIMEOUT_SECS,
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
    pub total_cron_triggers: u64,
    pub total_failovers: u64,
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
