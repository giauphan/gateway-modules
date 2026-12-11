//! Cronjob Scheduling, DAG Advancement, and Multi-Colab Push Dispatch Use Cases.

use crate::domain::{
    CronExpression, CronJob, CronJobId, DomainError, JobStatus, OverlapPolicy, PipelineId,
    PipelineRun, RunStatus, StepCondition, TriggerSource,
};
use crate::service::ColabCronService;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

type PendingCronTrigger = (
    CronJobId,
    PipelineId,
    Option<String>,
    BTreeMap<String, String>,
);

#[derive(Debug, Clone, Serialize)]
pub struct TickReport {
    pub tick_at: u64,
    pub cron_triggered: usize,
    pub jobs_promoted: usize,
    pub push_dispatched: usize,
    pub push_failed_over: usize,
    pub stale_failovers: u64,
}

#[derive(Debug, Clone)]
pub struct UpsertCronInput {
    pub id: CronJobId,
    pub name: String,
    pub pipeline_id: PipelineId,
    pub schedule: CronExpression,
    pub enabled: bool,
    pub overlap_policy: OverlapPolicy,
    pub branch_override: Option<String>,
    pub inputs: BTreeMap<String, String>,
}

impl ColabCronService {
    /// Creates or updates a cronjob schedule bound to an existing pipeline.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if `pipeline_id` does not exist, or storage failure.
    pub fn upsert_cron_job(&self, input: UpsertCronInput) -> Result<CronJob, DomainError> {
        if input.name.trim().is_empty() {
            return Err(DomainError::Validation(
                "cron job name cannot be empty".to_string(),
            ));
        }
        let now = self.now();
        let next_run_at = input.schedule.next_fire_after(now)?;

        let (saved, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;

            if !guard.pipelines.iter().any(|p| p.id == input.pipeline_id) {
                return Err(DomainError::NotFound {
                    kind: "pipeline",
                    id: input.pipeline_id.to_string(),
                });
            }

            let job = if let Some(existing) = guard.cron_jobs.iter_mut().find(|c| c.id == input.id)
            {
                existing.name = input.name.trim().to_string();
                existing.pipeline_id = input.pipeline_id;
                existing.schedule = input.schedule;
                existing.enabled = input.enabled;
                existing.overlap_policy = input.overlap_policy;
                existing.branch_override = input.branch_override.filter(|b| !b.trim().is_empty());
                existing.inputs = input.inputs;
                existing.next_run_at = next_run_at;
                existing.updated_at = now;
                existing.clone()
            } else {
                let created = CronJob {
                    id: input.id,
                    name: input.name.trim().to_string(),
                    pipeline_id: input.pipeline_id,
                    schedule: input.schedule,
                    enabled: input.enabled,
                    overlap_policy: input.overlap_policy,
                    branch_override: input.branch_override.filter(|b| !b.trim().is_empty()),
                    inputs: input.inputs,
                    last_triggered_at: None,
                    next_run_at,
                    run_count: 0,
                    failure_count: 0,
                    created_at: now,
                    updated_at: now,
                };
                guard.cron_jobs.push(created.clone());
                created
            };

            (job, guard.to_snapshot())
        };

        self.persist_snapshot(&snapshot)?;
        Ok(saved)
    }

    /// Lists all configured cronjobs.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_cron_jobs(&self) -> Result<Vec<CronJob>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard.cron_jobs.clone())
    }

    /// Enables or pauses a cronjob schedule.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the cronjob does not exist.
    pub fn toggle_cron_job(&self, raw_id: &str, enabled: bool) -> Result<CronJob, DomainError> {
        let id = CronJobId::parse(raw_id)?;
        let now = self.now();
        let (updated, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let job = guard
                .cron_jobs
                .iter_mut()
                .find(|c| c.id == id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "cron_job",
                    id: id.to_string(),
                })?;
            job.enabled = enabled;
            job.updated_at = now;
            if enabled && job.next_run_at <= now {
                job.next_run_at = job.schedule.next_fire_after(now)?;
            }
            (job.clone(), guard.to_snapshot())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(updated)
    }

    /// Deletes a cronjob schedule.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the cronjob does not exist.
    pub fn delete_cron_job(&self, raw_id: &str) -> Result<(), DomainError> {
        let id = CronJobId::parse(raw_id)?;
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let before = guard.cron_jobs.len();
            guard.cron_jobs.retain(|c| c.id != id);
            if guard.cron_jobs.len() == before {
                return Err(DomainError::NotFound {
                    kind: "cron_job",
                    id: id.to_string(),
                });
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)
    }

    /// Executes one full orchestrator tick:
    /// 1. Reaps stale Colab workers and fails over interrupted jobs.
    /// 2. Evaluates due cronjobs according to overlap policies.
    /// 3. Advances DAG job dependencies across active runs.
    /// 4. Dispatches queued jobs to eligible `PushTunnel` Colab workers (with lock-free I/O).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on lock or persistence failure.
    pub fn tick(&self) -> Result<TickReport, DomainError> {
        let now = self.now();
        let stale_failovers = self.reap_stale_workers()?;

        let mut cron_triggers_to_fire: Vec<PendingCronTrigger> = Vec::new();
        let mut jobs_promoted = 0_usize;

        // Phase 1: evaluate due cronjobs and advance DAGs
        let snap_after_cron = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let state = &mut *guard;
            let mut changed = false;

            for cron in &mut state.cron_jobs {
                if !cron.enabled || cron.next_run_at > now {
                    continue;
                }
                let has_active_run = state
                    .runs
                    .iter()
                    .any(|r| r.pipeline_id == cron.pipeline_id && !r.status.is_terminal());

                let should_trigger = match cron.overlap_policy {
                    OverlapPolicy::SkipIfRunning => !has_active_run,
                    OverlapPolicy::Allow | OverlapPolicy::Queue => true,
                    OverlapPolicy::CancelPrevious => {
                        for r in &mut state.runs {
                            if r.pipeline_id == cron.pipeline_id && !r.status.is_terminal() {
                                r.status = RunStatus::Cancelled;
                                r.finished_at = Some(now);
                                for j in &mut r.job_executions {
                                    if !j.status.is_terminal() {
                                        j.status = JobStatus::Cancelled;
                                        j.finished_at = Some(now);
                                    }
                                }
                            }
                        }
                        true
                    }
                };

                cron.next_run_at = cron.schedule.next_fire_after(now)?;
                cron.updated_at = now;
                changed = true;

                if should_trigger {
                    cron.last_triggered_at = Some(now);
                    cron.run_count = cron.run_count.saturating_add(1);
                    cron_triggers_to_fire.push((
                        cron.id.clone(),
                        cron.pipeline_id.clone(),
                        cron.branch_override.clone(),
                        cron.inputs.clone(),
                    ));
                }
            }

            if !cron_triggers_to_fire.is_empty() {
                guard.total_cron_triggers = guard
                    .total_cron_triggers
                    .saturating_add(u64::try_from(cron_triggers_to_fire.len()).unwrap_or(0));
            }

            for run in &mut guard.runs {
                if !run.status.is_terminal() {
                    let promoted = advance_run_dag(run, now);
                    if promoted > 0 {
                        jobs_promoted += promoted;
                        changed = true;
                    }
                }
            }

            changed.then(|| guard.to_snapshot())
        };

        if let Some(snap) = snap_after_cron {
            self.persist_snapshot(&snap)?;
        }

        let cron_triggered = cron_triggers_to_fire.len();
        for (cron_id, pipeline_id, branch_override, inputs) in cron_triggers_to_fire {
            if let Err(e) = self.trigger_pipeline(
                pipeline_id.as_str(),
                TriggerSource::Cron { cron_id },
                branch_override,
                None,
                inputs,
            ) {
                eprintln!(
                    "[colab-cron] Warning: failed to trigger cron pipeline '{pipeline_id}': {e}"
                );
            }
        }

        // Phase 2: dispatch queued jobs to eligible PushTunnel workers (lock dropped before HTTP I/O)
        let (push_dispatched, push_failed_over) = self.dispatch_push_tunnel_jobs(now)?;

        Ok(TickReport {
            tick_at: now,
            cron_triggered,
            jobs_promoted,
            push_dispatched,
            push_failed_over,
            stale_failovers,
        })
    }
}

pub(crate) fn advance_run_dag(run: &mut PipelineRun, now: u64) -> usize {
    let status_map: HashMap<String, (JobStatus, bool)> = run
        .job_executions
        .iter()
        .map(|j| (j.exec_id.clone(), (j.status, j.allow_failure)))
        .collect();

    let mut promoted = 0_usize;
    for job in &mut run.job_executions {
        if job.status != JobStatus::WaitingDeps {
            continue;
        }
        let mut all_done = true;
        let mut any_hard_failed = false;
        let mut any_failed = false;

        for dep_id in &job.needs_exec_ids {
            match status_map.get(dep_id) {
                Some(&(st, allow_fail)) => {
                    if !st.is_terminal() {
                        all_done = false;
                        break;
                    }
                    if st == JobStatus::Failed
                        || st == JobStatus::Cancelled
                        || st == JobStatus::Skipped
                    {
                        any_failed = true;
                        if !allow_fail {
                            any_hard_failed = true;
                        }
                    }
                }
                None => {
                    any_hard_failed = true;
                }
            }
        }

        if !all_done {
            continue;
        }

        let should_run = match job.condition {
            StepCondition::OnSuccess => !any_hard_failed,
            StepCondition::OnFailure => any_failed,
            StepCondition::Always => true,
        };

        job.status = if should_run {
            JobStatus::Queued
        } else {
            job.finished_at = Some(now);
            JobStatus::Skipped
        };
        promoted += 1;
    }

    if promoted > 0 {
        run.recompute_status(now);
    }
    promoted
}
