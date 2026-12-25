//! Colab Task CRUD & Multi-Colab Execution Use Cases (`mod_colab_cron__task`).

use crate::domain::{
    format_utc_iso8601, validate_git_branch, ColabTask, CreateTaskInput, DomainError, JobExecution,
    JobStatus, PipelineId, PipelineRun, PipelineStep, RunId, RunStatus, StepCondition, StepKind,
    TaskId, TaskStatus, TriggerSource, UpdateTaskInput,
};
use crate::service::pipeline_ops::build_job_executions;
use crate::service::runner_completion::cancel_run_and_release_workers;
use crate::service::{ClusterState, ColabCronService, MAX_STORED_RUNS, MAX_STORED_TASKS};
use serde_json::Value;
use std::collections::BTreeMap;

impl ColabCronService {
    /// Creates a new `ColabTask` in `Pending` status and persists it to `mod_colab_cron__task`.
    ///
    /// # Errors
    /// Returns `DomainError` if task inputs fail validation, a duplicate `id` already exists,
    /// a referenced `pipeline_id` is missing, or storage fails.
    pub fn create_task(&self, input: &CreateTaskInput) -> Result<ColabTask, DomainError> {
        let now = self.now();
        let task = ColabTask::from_create_input(input, now)?;
        self.mutate_and_persist(|state| {
            if state.tasks.iter().any(|t| t.id == task.id) {
                return Err(DomainError::Conflict(format!(
                    "task '{}' already exists",
                    task.id
                )));
            }
            if let Some(ref pid) = task.pipeline_id {
                if !state.pipelines.iter().any(|p| &p.id == pid) {
                    return Err(DomainError::NotFound {
                        kind: "pipeline",
                        id: pid.to_string(),
                    });
                }
            }
            state.tasks.insert(0, task.clone());
            prune_stored_tasks(&mut state.tasks);
            Ok((task, true))
        })
    }

    /// Retrieves a single `ColabTask` by ID.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the task does not exist.
    pub fn get_task(&self, raw_id: &str) -> Result<ColabTask, DomainError> {
        let id = TaskId::parse(raw_id)?;
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        guard
            .tasks
            .iter()
            .find(|t| t.id == id)
            .cloned()
            .ok_or_else(|| DomainError::NotFound {
                kind: "task",
                id: id.to_string(),
            })
    }

    /// Lists tasks from `mod_colab_cron__task`, optionally filtered by `status`.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` on invalid `status` filter or `DomainError::Storage` on lock failure.
    pub fn list_tasks(
        &self,
        status_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ColabTask>, DomainError> {
        let parsed_status = match status_filter.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(TaskStatus::parse(s)?),
            None => None,
        };
        let bounded = limit.clamp(1, 500);
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard
            .tasks
            .iter()
            .filter(|t| parsed_status.is_none_or(|st| t.status == st))
            .take(bounded)
            .cloned()
            .collect())
    }

    /// Returns total number of stored tasks.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn count_tasks(&self) -> Result<usize, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard.tasks.len())
    }

    /// Updates an existing `ColabTask`. If `patch.status` transitions an active task to `Cancelled`,
    /// its linked `PipelineRun` is also cancelled and worker capacity released.
    ///
    /// # Errors
    /// Returns `DomainError` if task/pipeline is missing, patch is invalid, or persistence fails.
    pub fn update_task(
        &self,
        raw_id: &str,
        patch: &UpdateTaskInput,
    ) -> Result<ColabTask, DomainError> {
        let id = TaskId::parse(raw_id)?;
        let now = self.now();
        self.mutate_and_persist(|state| {
            let t_idx = state.tasks.iter().position(|t| t.id == id).ok_or_else(|| {
                DomainError::NotFound {
                    kind: "task",
                    id: id.to_string(),
                }
            })?;

            let mut updated = state.tasks[t_idx].clone();
            updated.apply_patch(patch, now)?;
            if let Some(ref pid) = updated.pipeline_id {
                if !state.pipelines.iter().any(|p| &p.id == pid) {
                    return Err(DomainError::NotFound {
                        kind: "pipeline",
                        id: pid.to_string(),
                    });
                }
            }

            if updated.status == TaskStatus::Cancelled {
                if let Some(ref rid) = updated.run_id {
                    if let Some(run) = state.runs.iter_mut().find(|r| &r.id == rid) {
                        cancel_run_and_release_workers(run, &mut state.workers, now);
                    }
                }
            }
            state.tasks[t_idx] = updated.clone();
            Ok((updated, true))
        })
    }

    /// Cancels a task and any active linked `PipelineRun`.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the task does not exist.
    pub fn cancel_task(&self, raw_id: &str) -> Result<ColabTask, DomainError> {
        self.update_task(
            raw_id,
            &UpdateTaskInput {
                status: Some(TaskStatus::Cancelled.as_str().to_string()),
                ..UpdateTaskInput::default()
            },
        )
    }

    /// Deletes a task by ID, cancelling any active linked `PipelineRun` first.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidIdentifier` if `raw_id` is malformed or `DomainError::Storage` on persistence error.
    pub fn delete_task(&self, raw_id: &str) -> Result<bool, DomainError> {
        let id = TaskId::parse(raw_id)?;
        let now = self.now();
        self.mutate_and_persist(|state| {
            let Some(pos) = state.tasks.iter().position(|t| t.id == id) else {
                return Ok((false, false));
            };
            let removed = state.tasks.remove(pos);
            if !removed.status.is_terminal() {
                if let Some(ref rid) = removed.run_id {
                    if let Some(run) = state.runs.iter_mut().find(|r| &r.id == rid) {
                        cancel_run_and_release_workers(run, &mut state.workers, now);
                    }
                }
            }
            Ok((true, true))
        })
    }

    /// Dispatches a `ColabTask` onto the Colab worker fleet by triggering its bound `pipeline_id`
    /// or creating an ad-hoc shell/Python `PipelineRun`, then immediately attempts push-tunnel dispatch.
    ///
    /// # Errors
    /// Returns `DomainError` if task/pipeline is not found or persistence fails.
    pub fn run_task(&self, raw_id: &str) -> Result<ColabTask, DomainError> {
        let id = TaskId::parse(raw_id)?;
        let now = self.now();
        let uuid_short = uuid::Uuid::new_v4().simple().to_string();
        let run_id = RunId::parse(format!("run_{now}_{}", &uuid_short[..10]))?;

        self.mutate_and_persist(|state| {
            let t_idx = state.tasks.iter().position(|t| t.id == id).ok_or_else(|| {
                DomainError::NotFound {
                    kind: "task",
                    id: id.to_string(),
                }
            })?;

            // Cancel any previous non-terminal run linked to this task before starting a fresh run.
            if let Some(prev_rid) = state.tasks[t_idx].run_id.clone() {
                if let Some(prev_run) = state.runs.iter_mut().find(|r| r.id == prev_rid) {
                    if !prev_run.status.is_terminal() {
                        cancel_run_and_release_workers(prev_run, &mut state.workers, now);
                    }
                }
            }

            let task_snapshot = state.tasks[t_idx].clone();
            let run = build_run_for_task(state, &task_snapshot, run_id, now)?;
            let created_run_id = run.id.clone();

            state.runs.insert(0, run);
            evict_overflow_runs(state, now);

            let task_mut = &mut state.tasks[t_idx];
            task_mut.status = TaskStatus::Running;
            task_mut.run_id = Some(created_run_id);
            task_mut.worker_id = None;
            task_mut.result_text = None;
            task_mut.error_message = None;
            task_mut.updated_at = format_utc_iso8601(now);

            Ok((task_mut.clone(), true))
        })?;

        if let Err(e) = self.dispatch_push_tunnel_jobs(now) {
            eprintln!("[colab-cron] Warning: push dispatch after run_task failed: {e}");
        }
        self.get_task(id.as_str())
    }
}

fn build_run_for_task(
    state: &ClusterState,
    task: &ColabTask,
    run_id: RunId,
    now: u64,
) -> Result<PipelineRun, DomainError> {
    let meta: Value = serde_json::from_str(&task.metadata_json).unwrap_or(Value::Null);
    let meta_branch = meta
        .get("branch")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let trigger = TriggerSource::Manual {
        actor: format!("task:{}", task.id),
    };

    if let Some(ref pid) = task.pipeline_id {
        let pipeline = state
            .pipelines
            .iter()
            .find(|p| &p.id == pid)
            .ok_or_else(|| DomainError::NotFound {
                kind: "pipeline",
                id: pid.to_string(),
            })?;
        let branch = match meta_branch {
            Some(b) => validate_git_branch(b)?,
            None => validate_git_branch(&pipeline.default_branch)?,
        };
        let inputs = BTreeMap::new();
        let job_executions = build_job_executions(pipeline, &run_id, &inputs);
        return Ok(PipelineRun {
            id: run_id,
            pipeline_id: pipeline.id.clone(),
            pipeline_name: pipeline.name.clone(),
            trigger,
            branch,
            commit_sha: None,
            inputs,
            status: RunStatus::Pending,
            job_executions,
            created_at: now,
            started_at: None,
            finished_at: None,
        });
    }

    build_adhoc_run_for_task(task, run_id, trigger, &meta, meta_branch, now)
}

fn build_adhoc_run_for_task(
    task: &ColabTask,
    run_id: RunId,
    trigger: TriggerSource,
    meta: &Value,
    meta_branch: Option<&str>,
    now: u64,
) -> Result<PipelineRun, DomainError> {
    let branch = match meta_branch {
        Some(b) => validate_git_branch(b)?,
        None => "main".to_string(),
    };
    let runs_on: Vec<String> =
        meta.get("runs_on")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect()
            });
    let timeout_secs = meta
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(1800)
        .clamp(10, 43_200);

    let adhoc_pid = PipelineId::parse("adhoc-task")?;
    let exec_id = format!("{}__task", run_id.as_str());
    let step = PipelineStep {
        name: task.title.clone(),
        kind: StepKind::Shell,
        command: Some(task.command.clone()),
        params: BTreeMap::new(),
        timeout_secs: Some(timeout_secs),
        continue_on_error: false,
    };
    let job_exec = JobExecution {
        exec_id,
        job_id: "task".to_string(),
        job_name: task.title.clone(),
        matrix_label: "default".to_string(),
        needs_exec_ids: Vec::new(),
        runs_on,
        required_gpu: task.required_gpu.clone(),
        status: JobStatus::Queued,
        assigned_worker_id: None,
        attempt: 0,
        max_retries: 1,
        timeout_secs,
        allow_failure: false,
        condition: StepCondition::OnSuccess,
        working_dir: None,
        env: BTreeMap::new(),
        steps: vec![step],
        logs: Vec::new(),
        artifacts: Vec::new(),
        dispatched_at: None,
        started_at: None,
        finished_at: None,
        exit_code: None,
        failure_reason: None,
    };

    Ok(PipelineRun {
        id: run_id,
        pipeline_id: adhoc_pid,
        pipeline_name: format!("Task: {}", task.title),
        trigger,
        branch,
        commit_sha: None,
        inputs: BTreeMap::new(),
        status: RunStatus::Pending,
        job_executions: vec![job_exec],
        created_at: now,
        started_at: None,
        finished_at: None,
    })
}

fn prune_stored_tasks(tasks: &mut Vec<ColabTask>) {
    while tasks.len() > MAX_STORED_TASKS {
        if let Some(drop_idx) = tasks.iter().rposition(|t| t.status.is_terminal()) {
            tasks.remove(drop_idx);
        } else {
            tasks.pop();
        }
    }
}

fn evict_overflow_runs(state: &mut ClusterState, now: u64) {
    while state.runs.len() > MAX_STORED_RUNS {
        if let Some(drop_idx) = state.runs.iter().rposition(|r| r.status.is_terminal()) {
            state.runs.remove(drop_idx);
        } else if let Some(mut evicted) = state.runs.pop() {
            cancel_run_and_release_workers(&mut evicted, &mut state.workers, now);
        }
    }
}
