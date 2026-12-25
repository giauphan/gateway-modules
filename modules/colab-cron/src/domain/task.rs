//! Colab Task Entity (`mod_colab_cron__task`) & Live `PipelineRun` Synchronization Rules.

use crate::domain::cron::format_utc_iso8601;
use crate::domain::error::DomainError;
use crate::domain::ids::{PipelineId, RunId, TaskId, WorkerId};
use crate::domain::run::{PipelineRun, RunStatus};
use crate::domain::worker::GpuType;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MODULE_ID: &str = "colab-cron";
pub const TABLE_TASK: &str = "task";
pub const PHYSICAL_TABLE_TASK: &str = "mod_colab_cron__task";

/// Canonical lifecycle status of a task persisted in `mod_colab_cron__task`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    #[default]
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    /// Parses a task status string case-insensitively.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` when `raw` is not a recognized task status.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" | "queued" => Ok(Self::Pending),
            "running" | "dispatched" => Ok(Self::Running),
            "completed" | "succeeded" => Ok(Self::Completed),
            "failed" | "partially_failed" => Ok(Self::Failed),
            "cancelled" | "canceled" => Ok(Self::Cancelled),
            other => Err(DomainError::Validation(format!(
                "invalid task status '{other}': expected pending, running, completed, failed, or cancelled"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

fn default_metadata_obj() -> String {
    "{}".to_string()
}

/// Domain entity persisted in `mod_colab_cron__task` (`gateway.db`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColabTask {
    pub id: TaskId,
    pub title: String,
    pub command: String,
    #[serde(default)]
    pub pipeline_id: Option<PipelineId>,
    #[serde(default)]
    pub required_gpu: Option<GpuType>,
    pub status: TaskStatus,
    #[serde(default)]
    pub run_id: Option<RunId>,
    #[serde(default)]
    pub worker_id: Option<WorkerId>,
    #[serde(default)]
    pub result_text: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default = "default_metadata_obj")]
    pub metadata_json: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Validated input DTO for creating a new `ColabTask`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CreateTaskInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default, alias = "prompt")]
    pub command: Option<String>,
    #[serde(default)]
    pub pipeline_id: Option<String>,
    #[serde(default, alias = "gpu_type")]
    pub required_gpu: Option<String>,
    #[serde(default)]
    pub metadata_json: Option<String>,
}

/// Partial update DTO for mutating an existing `ColabTask`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateTaskInput {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default, alias = "prompt")]
    pub command: Option<String>,
    #[serde(default)]
    pub pipeline_id: Option<String>,
    #[serde(default, alias = "gpu_type")]
    pub required_gpu: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub worker_id: Option<String>,
    #[serde(default)]
    pub result_text: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub metadata_json: Option<String>,
}

fn normalize_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Validates that `metadata_json` is a valid JSON object string (defaulting to `"{}"`).
///
/// # Errors
/// Returns `DomainError::Validation` if `raw` is invalid JSON or not a JSON object.
pub fn validate_task_metadata_json(raw: Option<&str>) -> Result<String, DomainError> {
    let Some(trimmed) = normalize_opt(raw) else {
        return Ok("{}".to_string());
    };
    let val: Value = serde_json::from_str(&trimmed)
        .map_err(|e| DomainError::Validation(format!("invalid metadata_json: {e}")))?;
    if !val.is_object() {
        return Err(DomainError::Validation(
            "metadata_json must be a JSON object".to_string(),
        ));
    }
    Ok(trimmed)
}

fn derive_task_title(command: &str, pipeline_id: Option<&PipelineId>) -> String {
    if let Some(pid) = pipeline_id {
        if command.starts_with("pipeline:") {
            return format!("Run pipeline {pid}");
        }
    }
    let first_line = command.lines().next().unwrap_or("").trim();
    let mut out = String::with_capacity(64);
    for (idx, ch) in first_line.chars().enumerate() {
        if idx >= 60 {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "Colab Task".to_string()
    } else {
        out
    }
}

impl ColabTask {
    /// Constructs a validated `Pending` `ColabTask` from `CreateTaskInput`.
    ///
    /// # Errors
    /// Returns `DomainError` when neither `command`/`prompt` nor `pipeline_id` is supplied,
    /// or when identifiers / `metadata_json` fail validation.
    pub fn from_create_input(input: &CreateTaskInput, now_secs: u64) -> Result<Self, DomainError> {
        let pipeline_id = match normalize_opt(input.pipeline_id.as_deref()) {
            Some(raw_pid) => Some(PipelineId::parse(raw_pid)?),
            None => None,
        };
        let command = match normalize_opt(input.command.as_deref()) {
            Some(cmd) => cmd,
            None => {
                if let Some(ref pid) = pipeline_id {
                    format!("pipeline:{pid}")
                } else {
                    return Err(DomainError::Validation(
                        "task requires a non-empty 'command' (or 'prompt') or 'pipeline_id'"
                            .to_string(),
                    ));
                }
            }
        };
        let task_id = if let Some(explicit) = normalize_opt(input.id.as_deref()) {
            TaskId::parse(explicit)?
        } else {
            let raw = format!("task_{}", uuid::Uuid::new_v4().simple());
            TaskId::parse(raw)?
        };
        let required_gpu = normalize_opt(input.required_gpu.as_deref()).and_then(|g| {
            if g.eq_ignore_ascii_case("any") || g.eq_ignore_ascii_case("auto") {
                None
            } else {
                Some(GpuType::parse_lossy(&g))
            }
        });
        let metadata_json = validate_task_metadata_json(input.metadata_json.as_deref())?;
        let title = normalize_opt(input.title.as_deref())
            .unwrap_or_else(|| derive_task_title(&command, pipeline_id.as_ref()));
        let ts = format_utc_iso8601(now_secs);

        Ok(Self {
            id: task_id,
            title,
            command,
            pipeline_id,
            required_gpu,
            status: TaskStatus::Pending,
            run_id: None,
            worker_id: None,
            result_text: None,
            error_message: None,
            metadata_json,
            created_at: ts.clone(),
            updated_at: ts,
        })
    }

    /// Applies a partial update to this task and bumps `updated_at`.
    ///
    /// # Errors
    /// Returns `DomainError` on invalid status, identifier, empty command, or malformed `metadata_json`.
    pub fn apply_patch(
        &mut self,
        patch: &UpdateTaskInput,
        now_secs: u64,
    ) -> Result<(), DomainError> {
        if let Some(ref st) = patch.status {
            self.status = TaskStatus::parse(st)?;
        }
        if let Some(title) = normalize_opt(patch.title.as_deref()) {
            self.title = title;
        }
        if let Some(ref raw_cmd) = patch.command {
            let trimmed = raw_cmd.trim();
            if trimmed.is_empty() {
                return Err(DomainError::Validation(
                    "task command cannot be empty".to_string(),
                ));
            }
            self.command = trimmed.to_string();
        }
        if let Some(ref raw_pid) = patch.pipeline_id {
            let trimmed = raw_pid.trim();
            self.pipeline_id = if trimmed.is_empty() {
                None
            } else {
                Some(PipelineId::parse(trimmed)?)
            };
        }
        if let Some(ref raw_gpu) = patch.required_gpu {
            let trimmed = raw_gpu.trim();
            self.required_gpu = if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("any")
                || trimmed.eq_ignore_ascii_case("auto")
            {
                None
            } else {
                Some(GpuType::parse_lossy(trimmed))
            };
        }
        if let Some(ref raw_rid) = patch.run_id {
            let trimmed = raw_rid.trim();
            self.run_id = if trimmed.is_empty() {
                None
            } else {
                Some(RunId::parse(trimmed)?)
            };
        }
        if let Some(ref raw_wid) = patch.worker_id {
            let trimmed = raw_wid.trim();
            self.worker_id = if trimmed.is_empty() {
                None
            } else {
                Some(WorkerId::parse(trimmed)?)
            };
        }
        if let Some(ref res) = patch.result_text {
            self.result_text = (!res.is_empty()).then(|| res.clone());
        }
        if let Some(ref err) = patch.error_message {
            self.error_message = (!err.is_empty()).then(|| err.clone());
        }
        if let Some(ref meta) = patch.metadata_json {
            self.metadata_json = validate_task_metadata_json(Some(meta.as_str()))?;
        }
        self.updated_at = format_utc_iso8601(now_secs);
        Ok(())
    }
}

/// Synchronizes all active (`Running`) tasks bound to a `PipelineRun` with the latest worker,
/// log output, and completion/failure/cancellation state of that run.
pub fn sync_tasks_with_runs(tasks: &mut [ColabTask], runs: &[PipelineRun], now_secs: u64) -> bool {
    let mut any_changed = false;
    let now_iso = format_utc_iso8601(now_secs);

    for task in tasks {
        if task.status != TaskStatus::Running {
            continue;
        }
        let Some(ref bound_run_id) = task.run_id else {
            continue;
        };
        let Some(run) = runs.iter().find(|r| &r.id == bound_run_id) else {
            continue;
        };

        let next_status = match run.status {
            RunStatus::Pending | RunStatus::Running => TaskStatus::Running,
            RunStatus::Succeeded => TaskStatus::Completed,
            RunStatus::Failed | RunStatus::PartiallyFailed => TaskStatus::Failed,
            RunStatus::Cancelled => TaskStatus::Cancelled,
        };
        let next_worker = run
            .job_executions
            .iter()
            .rev()
            .find_map(|j| j.assigned_worker_id.clone());

        let mut log_lines: Vec<String> = Vec::new();
        let mut err_reasons: Vec<String> = Vec::new();
        for job in &run.job_executions {
            for l in &job.logs {
                log_lines.push(l.message.clone());
            }
            if let Some(ref reason) = job.failure_reason {
                if !reason.trim().is_empty() {
                    err_reasons.push(format!("{}: {}", job.job_id, reason.trim()));
                }
            }
        }
        let next_result = (!log_lines.is_empty()).then(|| log_lines.join("\n"));
        let next_error = if next_status == TaskStatus::Completed {
            None
        } else {
            (!err_reasons.is_empty()).then(|| err_reasons.join("; "))
        };

        if task.status != next_status
            || task.worker_id != next_worker
            || task.result_text != next_result
            || task.error_message != next_error
        {
            task.status = next_status;
            if next_worker.is_some() {
                task.worker_id = next_worker;
            }
            task.result_text = next_result;
            task.error_message = next_error;
            task.updated_at.clone_from(&now_iso);
            any_changed = true;
        }
    }
    any_changed
}
