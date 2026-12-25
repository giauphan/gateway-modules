//! Job Completion, Stale/Duplicate Rejection, Failover Retry, Run Cancellation, and Artifact Use Cases.

use crate::domain::{
    redact_secrets, ArtifactRef, ColabWorker, DomainError, JobStatus, LogLine, PipelineRun, RunId,
    RunStatus, TriggerSource, WorkerId, WorkerStatus,
};
use crate::service::scheduler_ops::advance_run_dag;
use crate::service::{ColabCronService, MAX_LOGS_PER_JOB};
use crate::storage::validate_artifact_segment;

impl ColabCronService {
    /// Reports job completion or failure from a Colab worker, handling automatic failover retries and DAG advancement.
    ///
    /// Rejects stale, duplicate, or worker-mismatched completions with `DomainError::Conflict` (HTTP 409)
    /// before mutating run state or decrementing worker `active_jobs`.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if run/exec is missing, `DomainError::Conflict` on stale/duplicate completion,
    /// or `DomainError::Storage` on persistence failure.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_job(
        &self,
        raw_run_id: &str,
        exec_id: &str,
        raw_worker_id: Option<&str>,
        succeeded: bool,
        exit_code: Option<i32>,
        lines: &[String],
        failure_reason: Option<&str>,
    ) -> Result<PipelineRun, DomainError> {
        let run_id = RunId::parse(raw_run_id)?;
        let caller_worker_id = raw_worker_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Conflict(format!(
                    "missing worker_id on completion for job '{exec_id}'"
                ))
            })?;
        let parsed_worker_id = WorkerId::parse(caller_worker_id)?;
        let now = self.now();

        let (updated_run, notify_url) = self.mutate_and_persist(|state| {
            let secret_values: Vec<String> = state
                .secrets
                .iter()
                .map(|s| s.encrypted_or_stored_value.clone())
                .collect();
            let secret_refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();

            let mut failed_cron_id: Option<crate::domain::CronJobId> = None;

            let (updated_run, did_failover) = {
                let run = state
                    .runs
                    .iter_mut()
                    .find(|r| r.id == run_id)
                    .ok_or_else(|| DomainError::NotFound {
                        kind: "run",
                        id: run_id.to_string(),
                    })?;

                let did_failover = apply_job_completion_to_run(
                    run,
                    exec_id,
                    caller_worker_id,
                    succeeded,
                    exit_code,
                    lines,
                    failure_reason,
                    &secret_refs,
                    now,
                )?;
                advance_run_dag(run, now);
                run.recompute_status(now);
                if matches!(run.status, RunStatus::Failed) {
                    if let TriggerSource::Cron { ref cron_id } = run.trigger {
                        failed_cron_id = Some(cron_id.clone());
                    }
                }
                (run.clone(), did_failover)
            };

            if let Some(w) = state.workers.iter_mut().find(|w| w.id == parsed_worker_id) {
                w.record_completion(succeeded, now);
                w.last_heartbeat_at = now;
            }

            if did_failover {
                state.total_failovers = state.total_failovers.saturating_add(1);
            }
            if let Some(cid) = failed_cron_id {
                if let Some(cron) = state.cron_jobs.iter_mut().find(|c| c.id == cid) {
                    cron.failure_count = cron.failure_count.saturating_add(1);
                }
            }

            let notify_url = if updated_run.status.is_terminal() {
                state
                    .pipelines
                    .iter()
                    .find(|p| p.id == updated_run.pipeline_id)
                    .and_then(|p| p.notify_webhook_url.clone())
            } else {
                None
            };

            Ok(((updated_run, notify_url), true))
        })?;

        if let Some(url) = notify_url {
            let payload = serde_json::json!({
                "event": "pipeline_run_completed",
                "run_id": updated_run.id,
                "pipeline_id": updated_run.pipeline_id,
                "status": updated_run.status,
                "branch": updated_run.branch,
                "finished_at": updated_run.finished_at
            });
            if let Err(e) = self.notifier.send_webhook(&url, &payload.to_string()) {
                eprintln!("[colab-cron] Warning: failed to send completion webhook: {e}");
            }
        }
        Ok(updated_run)
    }

    /// Cancels an active or pending pipeline run and releases assigned worker slots.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if `run_id` doesn't exist.
    pub fn cancel_run(&self, raw_run_id: &str) -> Result<PipelineRun, DomainError> {
        let run_id = RunId::parse(raw_run_id)?;
        let now = self.now();
        self.mutate_and_persist(|state| {
            let run_idx = state
                .runs
                .iter()
                .position(|r| r.id == run_id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "run",
                    id: run_id.to_string(),
                })?;

            cancel_run_and_release_workers(&mut state.runs[run_idx], &mut state.workers, now);
            Ok((state.runs[run_idx].clone(), true))
        })
    }

    /// Registers and stores a build artifact produced by an active, assigned Colab job.
    ///
    /// Verifies run existence, job execution existence, active job status (`Dispatched | Running`),
    /// and worker assignment **before** writing artifact bytes to disk.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` on unsafe path, `DomainError::NotFound` if run/job is missing,
    /// `DomainError::Conflict` if job is inactive or worker mismatches, or `DomainError::Storage` on I/O failure.
    pub fn register_artifact(
        &self,
        raw_run_id: &str,
        exec_id: &str,
        raw_worker_id: Option<&str>,
        name: &str,
        bytes: &[u8],
    ) -> Result<ArtifactRef, DomainError> {
        let run_id = RunId::parse(raw_run_id)?;
        let safe_name = validate_artifact_segment(name)?.to_string();
        let caller_worker_id = raw_worker_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Conflict(format!(
                    "missing worker_id on artifact upload for job '{exec_id}'"
                ))
            })?;
        let _ = WorkerId::parse(caller_worker_id)?;
        let now = self.now();

        self.mutate_and_persist(|state| {
            let run = state
                .runs
                .iter_mut()
                .find(|r| r.id == run_id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "run",
                    id: run_id.to_string(),
                })?;
            let job = run
                .job_executions
                .iter_mut()
                .find(|j| j.exec_id == exec_id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "job_execution",
                    id: exec_id.to_string(),
                })?;

            if !matches!(job.status, JobStatus::Dispatched | JobStatus::Running) {
                return Err(DomainError::Conflict(format!(
                    "cannot upload artifact for inactive job '{exec_id}' in status '{:?}'",
                    job.status
                )));
            }
            if job.assigned_worker_id.as_ref().map(WorkerId::as_str) != Some(caller_worker_id) {
                return Err(DomainError::Conflict(format!(
                    "worker '{caller_worker_id}' is not assigned to active job '{exec_id}'"
                )));
            }

            let (sha256, rel_path) =
                self.storage
                    .save_artifact(run_id.as_str(), &safe_name, bytes)?;
            let artifact = ArtifactRef {
                name: safe_name,
                sha256,
                size_bytes: u64::try_from(bytes.len()).unwrap_or(0),
                path: rel_path,
                created_at: now,
            };
            job.artifacts.push(artifact.clone());
            Ok((artifact, true))
        })
    }

    /// Reads an artifact's raw bytes.
    ///
    /// # Errors
    /// Returns `DomainError` if not found or invalid path.
    pub fn read_artifact(&self, raw_run_id: &str, name: &str) -> Result<Vec<u8>, DomainError> {
        let run_id = RunId::parse(raw_run_id)?;
        self.storage.read_artifact(run_id.as_str(), name)
    }
}

pub(crate) fn cancel_run_and_release_workers(
    run: &mut PipelineRun,
    workers: &mut [ColabWorker],
    now: u64,
) {
    if run.status.is_terminal() {
        return;
    }
    let mut workers_to_release: Vec<WorkerId> = Vec::new();
    run.status = RunStatus::Cancelled;
    run.finished_at = Some(now);
    for job in &mut run.job_executions {
        if !job.status.is_terminal() {
            if matches!(job.status, JobStatus::Dispatched | JobStatus::Running) {
                if let Some(wid) = job.assigned_worker_id.take() {
                    workers_to_release.push(wid);
                }
            }
            job.status = JobStatus::Cancelled;
            job.finished_at = Some(now);
        }
    }
    for wid in workers_to_release {
        if let Some(w) = workers.iter_mut().find(|w| w.id == wid) {
            w.active_jobs = w.active_jobs.saturating_sub(1);
            if w.status == WorkerStatus::Busy && w.active_jobs < w.max_concurrent_jobs {
                w.status = WorkerStatus::Online;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_job_completion_to_run(
    run: &mut PipelineRun,
    exec_id: &str,
    caller_worker_id: &str,
    succeeded: bool,
    exit_code: Option<i32>,
    lines: &[String],
    failure_reason: Option<&str>,
    secret_refs: &[&str],
    now: u64,
) -> Result<bool, DomainError> {
    let job = run
        .job_executions
        .iter_mut()
        .find(|j| j.exec_id == exec_id)
        .ok_or_else(|| DomainError::NotFound {
            kind: "job_execution",
            id: exec_id.to_string(),
        })?;

    if !matches!(job.status, JobStatus::Dispatched | JobStatus::Running) {
        return Err(DomainError::Conflict(format!(
            "stale or duplicate completion for job '{exec_id}' in status '{:?}'",
            job.status
        )));
    }

    if job.assigned_worker_id.as_ref().map(WorkerId::as_str) != Some(caller_worker_id) {
        return Err(DomainError::Conflict(format!(
            "worker '{caller_worker_id}' is not assigned to active job '{exec_id}'"
        )));
    }

    for line in lines {
        if job.logs.len() >= MAX_LOGS_PER_JOB {
            break;
        }
        let clean = redact_secrets(line, secret_refs);
        job.logs.push(LogLine {
            ts: now,
            stream: if succeeded { "stdout" } else { "stderr" }.to_string(),
            message: clean.into_owned(),
        });
    }

    if succeeded {
        job.status = JobStatus::Succeeded;
        job.exit_code = exit_code.or(Some(0));
        job.finished_at = Some(now);
        job.failure_reason = None;
        return Ok(false);
    }

    if job.attempt <= job.max_retries {
        job.status = JobStatus::Queued;
        job.assigned_worker_id = None;
        job.dispatched_at = None;
        job.started_at = None;
        job.exit_code = exit_code;
        job.failure_reason = Some(failure_reason.map_or_else(
            || "job execution failed; re-queued for failover".to_string(),
            |r| redact_secrets(r, secret_refs).into_owned(),
        ));
        return Ok(true);
    }

    job.status = JobStatus::Failed;
    job.exit_code = exit_code.or(Some(1));
    job.finished_at = Some(now);
    job.failure_reason = failure_reason.map(|r| redact_secrets(r, secret_refs).into_owned());
    Ok(false)
}
