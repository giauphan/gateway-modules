//! `CronJob`, `PipelineRun`, `JobExecution`, Secret Redaction (`Cow`), and Cluster Metrics.

use crate::domain::cron::{CronExpression, OverlapPolicy};
use crate::domain::ids::{CronJobId, PipelineId, RunId, SecretName, WorkerId};
use crate::domain::pipeline::{PipelineStep, StepCondition};
use crate::domain::worker::GpuType;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronJob {
    pub id: CronJobId,
    pub name: String,
    pub pipeline_id: PipelineId,
    pub schedule: CronExpression,
    pub enabled: bool,
    #[serde(default)]
    pub overlap_policy: OverlapPolicy,
    #[serde(default)]
    pub branch_override: Option<String>,
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    pub last_triggered_at: Option<u64>,
    pub next_run_at: u64,
    pub run_count: u64,
    pub failure_count: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerSource {
    Cron { cron_id: CronJobId },
    Webhook { provider: String, event: String },
    Manual { actor: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    #[default]
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    PartiallyFailed,
}

impl RunStatus {
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::PartiallyFailed
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// Waiting on upstream DAG `needs` dependencies.
    WaitingDeps,
    /// Ready to be picked up by an eligible Colab worker.
    #[default]
    Queued,
    /// Dispatched to a worker and awaiting execution start / poll completion.
    Dispatched,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Skipped,
}

impl JobStatus {
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Skipped
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    pub ts: u64,
    pub stream: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub path: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobExecution {
    pub exec_id: String,
    pub job_id: String,
    pub job_name: String,
    pub matrix_label: String,
    pub needs_exec_ids: Vec<String>,
    pub runs_on: Vec<String>,
    pub required_gpu: Option<GpuType>,
    pub status: JobStatus,
    pub assigned_worker_id: Option<WorkerId>,
    pub attempt: u32,
    pub max_retries: u32,
    pub timeout_secs: u64,
    pub allow_failure: bool,
    pub condition: StepCondition,
    pub working_dir: Option<String>,
    pub env: BTreeMap<String, String>,
    pub steps: Vec<PipelineStep>,
    pub logs: Vec<LogLine>,
    pub artifacts: Vec<ArtifactRef>,
    pub dispatched_at: Option<u64>,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub exit_code: Option<i32>,
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineRun {
    pub id: RunId,
    pub pipeline_id: PipelineId,
    pub pipeline_name: String,
    pub trigger: TriggerSource,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub inputs: BTreeMap<String, String>,
    pub status: RunStatus,
    pub job_executions: Vec<JobExecution>,
    pub created_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
}

impl PipelineRun {
    /// Recomputes overall `PipelineRun` status from its `JobExecution` nodes.
    pub fn recompute_status(&mut self, now_secs: u64) {
        if self.status == RunStatus::Cancelled {
            return;
        }
        let any_active = self.job_executions.iter().any(|j| !j.status.is_terminal());
        if any_active {
            let any_started = self.job_executions.iter().any(|j| {
                matches!(
                    j.status,
                    JobStatus::Dispatched
                        | JobStatus::Running
                        | JobStatus::Succeeded
                        | JobStatus::Failed
                )
            });
            self.status = if any_started {
                RunStatus::Running
            } else {
                RunStatus::Pending
            };
            if any_started && self.started_at.is_none() {
                self.started_at = Some(now_secs);
            }
            return;
        }

        let hard_failed = self
            .job_executions
            .iter()
            .any(|j| j.status == JobStatus::Failed && !j.allow_failure);
        let soft_failed = self
            .job_executions
            .iter()
            .any(|j| j.status == JobStatus::Failed && j.allow_failure);
        let any_cancelled = self
            .job_executions
            .iter()
            .any(|j| j.status == JobStatus::Cancelled);

        self.status = if hard_failed {
            RunStatus::Failed
        } else if any_cancelled {
            RunStatus::Cancelled
        } else if soft_failed {
            RunStatus::PartiallyFailed
        } else {
            RunStatus::Succeeded
        };
        self.finished_at = Some(now_secs);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEntry {
    pub name: SecretName,
    pub encrypted_or_stored_value: String,
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub name: SecretName,
    pub updated_at: u64,
    pub value_length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ClusterMetrics {
    pub total_workers: usize,
    pub online_workers: usize,
    pub busy_workers: usize,
    pub cooldown_workers: usize,
    pub offline_workers: usize,
    pub total_slots: u32,
    pub used_slots: u32,
    pub total_pipelines: usize,
    pub total_cron_jobs: usize,
    pub enabled_cron_jobs: usize,
    pub total_runs: usize,
    pub active_runs: usize,
    pub succeeded_runs: usize,
    pub failed_runs: usize,
    pub queued_jobs: usize,
    pub running_jobs: usize,
    #[serde(default)]
    pub total_tasks: usize,
    #[serde(default)]
    pub pending_tasks: usize,
    #[serde(default)]
    pub running_tasks: usize,
    #[serde(default)]
    pub completed_tasks: usize,
    #[serde(default)]
    pub failed_tasks: usize,
    pub total_cron_triggers: u64,
    pub total_failovers: u64,
}

/// Zero-copy fast-path secret redactor using `Cow<'a, str>`.
///
/// Only allocates a new `String` when at least one non-empty secret value (`len >= 4`) appears in `text`.
#[must_use]
pub fn redact_secrets<'a>(text: &'a str, secret_values: &[&str]) -> Cow<'a, str> {
    let mut needs_redaction = false;
    for val in secret_values {
        if val.len() >= 4 && text.contains(val) {
            needs_redaction = true;
            break;
        }
    }
    if !needs_redaction {
        return Cow::Borrowed(text);
    }
    let mut redacted = String::from(text);
    for val in secret_values {
        if val.len() >= 4 && redacted.contains(val) {
            redacted = redacted.replace(val, "***REDACTED***");
        }
    }
    Cow::Owned(redacted)
}
