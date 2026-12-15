//! Domain Core Layer facade re-exports.

pub mod colab_account;
pub mod colab_tier;
pub mod cron;
pub mod cron_calendar;
pub mod error;
pub mod ids;
pub mod pipeline;
pub mod run;
pub mod runner_target;
pub mod task;
pub mod url_guard;
pub mod worker;

pub use colab_account::{
    AccountId, ColabAccount, ColabAccountSummary, ColabAuthMode, GitHubRepoLink, GitHubRepoLinkId,
};
pub use colab_tier::{ColabSessionPolicy, ColabSubscriptionTier, PRO_PLUS_MAX_SESSIONS};

pub use cron::{
    civil_from_days, format_utc_iso8601, weekday_from_days, CronExpression, OverlapPolicy,
};
pub use error::DomainError;
pub use ids::{CronJobId, EmailAddress, PipelineId, RunId, SecretName, TaskId, WorkerId};
pub use pipeline::{
    expand_matrix, validate_dag, Pipeline, PipelineJob, PipelineStep, StepCondition, StepKind,
};
pub use run::{
    redact_secrets, ArtifactRef, ClusterMetrics, CronJob, JobExecution, JobStatus, LogLine,
    PipelineRun, RunStatus, SecretEntry, SecretMetadata, TriggerSource,
};
pub use runner_target::{
    LiveRunnerCounts, SavedRunnerTarget, SavedRunnerTargetSummary,
    DEFAULT_KEEP_ALIVE_INTERVAL_SECS, MAX_KEEP_ALIVE_INTERVAL_SECS, MAX_SAVED_RUNNER_TARGETS,
    MAX_TARGET_RUNNERS, MIN_KEEP_ALIVE_INTERVAL_SECS, REGISTRATION_TOKEN_FRESH_TTL_SECS,
};
pub use task::{
    sync_tasks_with_runs, validate_task_metadata_json, ColabTask, CreateTaskInput, TaskStatus,
    UpdateTaskInput, MODULE_ID, PHYSICAL_TABLE_TASK, TABLE_TASK,
};
pub use url_guard::{
    extract_url_host_port, is_private_ip, is_private_ipv4, is_private_ipv6, validate_commit_sha,
    validate_external_url, validate_git_branch, validate_relative_subpath, validate_repo_url,
};
pub use worker::{
    select_worker, ColabWorker, GpuType, RegisterWorkerInput, TransportMode, WorkerHardwareStats,
    WorkerSelectionStrategy, WorkerStatus, DEFAULT_COLAB_MAX_SESSION_SECS,
    DEFAULT_HEARTBEAT_TIMEOUT_SECS,
};
