//! Worker Pull-Polling, Secret-Redacted Log Ingestion, and Run Query Use Cases.

use crate::domain::{
    redact_secrets, DomainError, JobStatus, LogLine, PipelineRun, RunId, WorkerHardwareStats,
    WorkerId, WorkerStatus,
};
use crate::ports::DispatchPayload;
use crate::service::{ColabCronService, MAX_LOGS_PER_JOB};

impl ColabCronService {
    /// Called by a `PullAgent` Google Colab worker to claim the next eligible `Queued` job.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if worker isn't registered, or storage errors.
    pub fn poll_next_job(
        &self,
        raw_worker_id: &str,
        hardware: Option<WorkerHardwareStats>,
    ) -> Result<Option<DispatchPayload>, DomainError> {
        let worker_id = WorkerId::parse(raw_worker_id)?;
        let now = self.now();

        self.mutate_and_persist(|state| {
            let w_idx = state
                .workers
                .iter()
                .position(|w| w.id == worker_id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "worker",
                    id: worker_id.to_string(),
                })?;

            state.workers[w_idx].apply_heartbeat(now, hardware, false);
            let eligible_base = matches!(
                state.workers[w_idx].status,
                WorkerStatus::Online | WorkerStatus::Busy
            ) && state.workers[w_idx].has_capacity()
                && !state.workers[w_idx].should_drain_for_ttl(now)
                && state.workers[w_idx]
                    .cooldown_until
                    .is_none_or(|until| now >= until);

            if !eligible_base {
                return Ok((None, true));
            }

            let worker_clone = state.workers[w_idx].clone();
            let secrets_map = state.secrets_map();

            // Search oldest-first (runs are stored newest-first, so iterate in reverse)
            let mut matched_indices: Option<(usize, usize)> = None;
            for (r_idx, run) in state.runs.iter().enumerate().rev() {
                if run.status.is_terminal() {
                    continue;
                }
                for (j_idx, job) in run.job_executions.iter().enumerate() {
                    if job.status == JobStatus::Queued
                        && worker_clone
                            .matches_requirements(&job.runs_on, job.required_gpu.as_ref())
                    {
                        matched_indices = Some((r_idx, j_idx));
                        break;
                    }
                }
                if matched_indices.is_some() {
                    break;
                }
            }

            let Some((r_idx, j_idx)) = matched_indices else {
                return Ok((None, true));
            };

            state.workers[w_idx].active_jobs = state.workers[w_idx].active_jobs.saturating_add(1);
            if state.workers[w_idx].active_jobs >= state.workers[w_idx].max_concurrent_jobs {
                state.workers[w_idx].status = WorkerStatus::Busy;
            }

            let pid = state.runs[r_idx].pipeline_id.clone();
            let repo_url = state
                .pipelines
                .iter()
                .find(|p| p.id == pid)
                .and_then(|p| p.repo_url.clone());

            let run = &mut state.runs[r_idx];
            let branch = run.branch.clone();
            let commit_sha = run.commit_sha.clone();
            let run_id_str = run.id.as_str().to_string();

            let job = &mut run.job_executions[j_idx];
            job.status = JobStatus::Running;
            job.assigned_worker_id = Some(worker_id);
            job.attempt = job.attempt.saturating_add(1);
            job.dispatched_at = Some(now);
            job.started_at = Some(now);

            let payload = DispatchPayload {
                run_id: run_id_str,
                exec_id: job.exec_id.clone(),
                pipeline_id: pid.as_str().to_string(),
                job_id: job.job_id.clone(),
                matrix_label: job.matrix_label.clone(),
                repo_url,
                branch,
                commit_sha,
                working_dir: job.working_dir.clone(),
                env: job.env.clone(),
                secrets: secrets_map,
                steps: job.steps.clone(),
                timeout_secs: job.timeout_secs,
            };

            run.recompute_status(now);
            Ok((Some(payload), true))
        })
    }

    /// Appends log lines to an active job after verifying worker ownership and redacting all stored CI/CD secrets.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if run or job execution doesn't exist, or `DomainError::Conflict`
    /// if the job is not `Dispatched | Running` or is not assigned to `raw_worker_id`.
    pub fn ingest_job_logs(
        &self,
        raw_run_id: &str,
        exec_id: &str,
        raw_worker_id: Option<&str>,
        stream: &str,
        lines: &[String],
    ) -> Result<usize, DomainError> {
        let run_id = RunId::parse(raw_run_id)?;
        let caller_worker_id = raw_worker_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Conflict(format!(
                    "missing worker_id on log ingestion for job '{exec_id}'"
                ))
            })?;
        let _ = WorkerId::parse(caller_worker_id)?;
        let now = self.now();

        self.mutate_and_persist(|state| {
            let secret_values: Vec<String> = state
                .secrets
                .iter()
                .map(|s| s.encrypted_or_stored_value.clone())
                .collect();
            let secret_refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();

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
                    "cannot ingest logs for inactive job '{exec_id}' in status '{:?}'",
                    job.status
                )));
            }
            if job.assigned_worker_id.as_ref().map(WorkerId::as_str) != Some(caller_worker_id) {
                return Err(DomainError::Conflict(format!(
                    "worker '{caller_worker_id}' is not assigned to active job '{exec_id}'"
                )));
            }

            let mut count = 0_usize;
            for line in lines {
                if job.logs.len() >= MAX_LOGS_PER_JOB {
                    break;
                }
                let clean = redact_secrets(line, &secret_refs);
                job.logs.push(LogLine {
                    ts: now,
                    stream: stream.to_string(),
                    message: clean.into_owned(),
                });
                count += 1;
            }
            Ok((count, count > 0))
        })
    }

    /// Lists pipeline runs filtered optionally by `pipeline_id` and `status`.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_runs(
        &self,
        pipeline_filter: Option<&str>,
        status_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PipelineRun>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        let bounded = limit.clamp(1, 100);
        let status_lower = status_filter.map(str::to_ascii_lowercase);
        let out = guard
            .runs
            .iter()
            .filter(|r| pipeline_filter.is_none_or(|pid| r.pipeline_id.as_str() == pid))
            .filter(|r| {
                status_lower.as_ref().is_none_or(|st| {
                    serde_json::to_string(&r.status)
                        .is_ok_and(|s| s.trim_matches('"').eq_ignore_ascii_case(st))
                })
            })
            .take(bounded)
            .cloned()
            .collect();
        Ok(out)
    }

    /// Retrieves a single pipeline run by ID.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the run does not exist.
    pub fn get_run(&self, raw_run_id: &str) -> Result<PipelineRun, DomainError> {
        let run_id = RunId::parse(raw_run_id)?;
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        guard
            .runs
            .iter()
            .find(|r| r.id == run_id)
            .cloned()
            .ok_or_else(|| DomainError::NotFound {
                kind: "run",
                id: run_id.to_string(),
            })
    }
}
