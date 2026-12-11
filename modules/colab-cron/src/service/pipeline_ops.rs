//! CI/CD Pipeline Management, DAG Expansion, and Run Triggering Use Cases.

use crate::domain::{
    expand_matrix, validate_commit_sha, validate_git_branch, DomainError, JobExecution, JobStatus,
    Pipeline, PipelineId, PipelineRun, RunId, RunStatus, TriggerSource, WorkerStatus,
};
use crate::service::{ColabCronService, MAX_STORED_RUNS};
use std::collections::{BTreeMap, HashMap};

impl ColabCronService {
    /// Creates or updates a CI/CD pipeline after validating repo URL, steps, and DAG acyclicity.
    ///
    /// # Errors
    /// Returns `DomainError` if DAG validation fails, URL is unsafe, or storage fails.
    pub fn upsert_pipeline(&self, mut pipeline: Pipeline) -> Result<Pipeline, DomainError> {
        let now = self.now();
        self.mutate_and_persist(|guard| {
            pipeline.validate(guard.config.allow_private_endpoints)?;
            pipeline.updated_at = now;

            if let Some(existing) = guard.pipelines.iter_mut().find(|p| p.id == pipeline.id) {
                pipeline.created_at = existing.created_at;
                *existing = pipeline.clone();
            } else {
                if pipeline.created_at == 0 {
                    pipeline.created_at = now;
                }
                guard.pipelines.push(pipeline.clone());
            }

            Ok(pipeline)
        })
    }

    /// Lists all configured pipelines.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_pipelines(&self) -> Result<Vec<Pipeline>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard.pipelines.clone())
    }

    /// Fetches a single pipeline by ID.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the pipeline does not exist.
    pub fn get_pipeline(&self, raw_id: &str) -> Result<Pipeline, DomainError> {
        let id = PipelineId::parse(raw_id)?;
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        guard
            .pipelines
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| DomainError::NotFound {
                kind: "pipeline",
                id: id.to_string(),
            })
    }

    /// Deletes a pipeline and any cronjobs bound to it.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the pipeline does not exist.
    pub fn delete_pipeline(&self, raw_id: &str) -> Result<(), DomainError> {
        let id = PipelineId::parse(raw_id)?;
        self.mutate_and_persist(|guard| {
            let before = guard.pipelines.len();
            guard.pipelines.retain(|p| p.id != id);
            if guard.pipelines.len() == before {
                return Err(DomainError::NotFound {
                    kind: "pipeline",
                    id: id.to_string(),
                });
            }
            guard.cron_jobs.retain(|c| c.pipeline_id != id);
            Ok(())
        })
    }

    /// Triggers a new `PipelineRun` by validating Git refs, expanding job matrices, and wiring DAG dependencies.
    ///
    /// # Errors
    /// Returns `DomainError` if pipeline doesn't exist, `branch` or `commit_sha` is unsafe, or storage fails.
    pub fn trigger_pipeline(
        &self,
        raw_pipeline_id: &str,
        trigger: TriggerSource,
        branch_override: Option<String>,
        commit_sha: Option<String>,
        inputs: BTreeMap<String, String>,
    ) -> Result<PipelineRun, DomainError> {
        let pipeline_id = PipelineId::parse(raw_pipeline_id)?;
        let validated_override = match branch_override {
            Some(b) if !b.is_empty() => {
                let checked = validate_git_branch(&b)?;
                Some(if b == checked { b } else { checked })
            }
            _ => None,
        };
        let validated_sha = match commit_sha {
            Some(s) if !s.is_empty() => {
                let checked = validate_commit_sha(&s)?;
                Some(if s == checked { s } else { checked })
            }
            _ => None,
        };

        let now = self.now();
        let uuid_short = uuid::Uuid::new_v4().simple().to_string();
        let run_id = RunId::parse(format!("run_{now}_{}", &uuid_short[..10]))?;

        self.mutate_and_persist(|guard| {
            let pipeline = guard
                .pipelines
                .iter()
                .find(|p| p.id == pipeline_id)
                .cloned()
                .ok_or_else(|| DomainError::NotFound {
                    kind: "pipeline",
                    id: pipeline_id.to_string(),
                })?;

            let branch = match validated_override {
                Some(b) => b,
                None => validate_git_branch(&pipeline.default_branch)?,
            };

            let job_executions = build_job_executions(&pipeline, &run_id, &inputs);
            let run = PipelineRun {
                id: run_id,
                pipeline_id: pipeline.id,
                pipeline_name: pipeline.name,
                trigger,
                branch,
                commit_sha: validated_sha,
                inputs,
                status: RunStatus::Pending,
                job_executions,
                created_at: now,
                started_at: None,
                finished_at: None,
            };

            guard.runs.insert(0, run.clone());
            if guard.runs.len() > MAX_STORED_RUNS {
                if let Some(drop_idx) = guard.runs.iter().rposition(|r| r.status.is_terminal()) {
                    guard.runs.remove(drop_idx);
                } else if let Some(evicted) = guard.runs.pop() {
                    for job in &evicted.job_executions {
                        if matches!(job.status, JobStatus::Dispatched | JobStatus::Running) {
                            if let Some(ref wid) = job.assigned_worker_id {
                                if let Some(w) = guard.workers.iter_mut().find(|w| &w.id == wid) {
                                    w.active_jobs = w.active_jobs.saturating_sub(1);
                                    if w.status == WorkerStatus::Busy
                                        && w.active_jobs < w.max_concurrent_jobs
                                    {
                                        w.status = WorkerStatus::Online;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Ok(run)
        })
    }
}

pub(crate) fn build_job_executions(
    pipeline: &Pipeline,
    run_id: &RunId,
    inputs: &BTreeMap<String, String>,
) -> Vec<JobExecution> {
    let mut job_to_exec_ids: HashMap<&str, Vec<String>> =
        HashMap::with_capacity(pipeline.jobs.len());
    let mut expanded_specs = Vec::new();

    for job in &pipeline.jobs {
        let matrix_combos = expand_matrix(&job.matrix);
        let mut exec_ids = Vec::with_capacity(matrix_combos.len());
        for (idx, (label, matrix_env)) in matrix_combos.into_iter().enumerate() {
            let exec_id = if label == "default" {
                format!("{}__{}", run_id.as_str(), job.id)
            } else {
                format!("{}__{}__m{idx}", run_id.as_str(), job.id)
            };
            exec_ids.push(exec_id.clone());
            expanded_specs.push((job, exec_id, label, matrix_env));
        }
        job_to_exec_ids.insert(job.id.as_str(), exec_ids);
    }

    let mut executions = Vec::with_capacity(expanded_specs.len());
    for (job, exec_id, matrix_label, matrix_env) in expanded_specs {
        let mut needs_exec_ids = Vec::new();
        for dep_job_id in &job.needs {
            if let Some(dep_execs) = job_to_exec_ids.get(dep_job_id.as_str()) {
                needs_exec_ids.extend(dep_execs.iter().cloned());
            }
        }

        let initial_status = if needs_exec_ids.is_empty() {
            JobStatus::Queued
        } else {
            JobStatus::WaitingDeps
        };

        let mut env = pipeline.env.clone();
        for (k, v) in &job.env {
            env.insert(k.clone(), v.clone());
        }
        for (k, v) in inputs {
            env.insert(format!("INPUT_{}", k.to_ascii_uppercase()), v.clone());
        }
        for (k, v) in matrix_env {
            env.insert(format!("MATRIX_{}", k.to_ascii_uppercase()), v);
        }

        executions.push(JobExecution {
            exec_id,
            job_id: job.id.clone(),
            job_name: job.name.clone(),
            matrix_label,
            needs_exec_ids,
            runs_on: job.runs_on.clone(),
            required_gpu: job.required_gpu.clone(),
            status: initial_status,
            assigned_worker_id: None,
            attempt: 0,
            max_retries: job.max_retries,
            timeout_secs: job.timeout_secs,
            allow_failure: job.allow_failure,
            condition: job.condition,
            working_dir: job.working_dir.clone(),
            env,
            steps: job.steps.clone(),
            logs: Vec::new(),
            artifacts: Vec::new(),
            dispatched_at: None,
            started_at: None,
            finished_at: None,
            exit_code: None,
            failure_reason: None,
        });
    }

    executions
}
