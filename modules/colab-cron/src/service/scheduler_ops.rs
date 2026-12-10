//! Cronjob Scheduling, DAG Advancement, and Multi-Colab Push Dispatch Use Cases.

use crate::domain::{
    validate_git_branch, ColabWorker, CronExpression, CronJob, CronJobId, DomainError, JobStatus,
    OverlapPolicy, PipelineId, PipelineRun, StepCondition, TriggerSource,
};
use crate::service::runner_completion::cancel_run_and_release_workers;
use crate::service::{ClusterState, ColabCronService};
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
    /// Returns `DomainError::NotFound` if `pipeline_id` does not exist, or validation/storage failure.
    pub fn upsert_cron_job(&self, input: UpsertCronInput) -> Result<CronJob, DomainError> {
        if input.name.trim().is_empty() {
            return Err(DomainError::Validation(
                "cron job name cannot be empty".to_string(),
            ));
        }
        let validated_branch = match input.branch_override {
            Some(ref b) if !b.is_empty() => Some(validate_git_branch(b)?),
            _ => None,
        };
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
                existing.branch_override = validated_branch;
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
                    branch_override: validated_branch,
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
    /// 1. Probes active `PushTunnel` workers so healthy tunnels refresh their heartbeat timestamps.
    /// 2. Reaps stale Colab workers AND timed-out jobs, failing over interrupted tasks.
    /// 3. Evaluates due cronjobs according to overlap policies and advances DAG job dependencies.
    /// 4. Dispatches queued jobs to eligible `PushTunnel` Colab workers (with lock-free I/O).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on lock or persistence failure.
    pub fn tick(&self) -> Result<TickReport, DomainError> {
        let now = self.now();
        let _probed = self.probe_push_tunnel_workers(now)?;
        let stale_workers = self.reap_stale_workers()?;
        let timed_out_jobs = self.reap_timed_out_jobs()?;
        let stale_failovers = stale_workers.saturating_add(timed_out_jobs);

        let (cron_triggers_to_fire, jobs_promoted) = self.evaluate_due_crons_and_dags(now)?;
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

    fn evaluate_due_crons_and_dags(
        &self,
        now: u64,
    ) -> Result<(Vec<PendingCronTrigger>, usize), DomainError> {
        let (triggers, promoted, snap_opt) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let (triggers, promoted, changed) = evaluate_crons_and_dags_in_state(&mut guard, now)?;
            (triggers, promoted, changed.then(|| guard.to_snapshot()))
        };

        if let Some(snap) = snap_opt {
            self.persist_snapshot(&snap)?;
        }
        Ok((triggers, promoted))
    }
}

fn evaluate_crons_and_dags_in_state(
    state: &mut ClusterState,
    now: u64,
) -> Result<(Vec<PendingCronTrigger>, usize, bool), DomainError> {
    let mut triggers: Vec<PendingCronTrigger> = Vec::new();
    let mut changed = false;

    for cron in &mut state.cron_jobs {
        if !cron.enabled || cron.next_run_at > now {
            continue;
        }
        if let Some(pending) =
            evaluate_single_due_cron(cron, &mut state.runs, &mut state.workers, now)?
        {
            triggers.push(pending);
        }
        changed = true;
    }

    if !triggers.is_empty() {
        state.total_cron_triggers = state
            .total_cron_triggers
            .saturating_add(u64::try_from(triggers.len()).unwrap_or(0));
    }

    let mut jobs_promoted = 0_usize;
    for run in &mut state.runs {
        if !run.status.is_terminal() {
            let promoted = advance_run_dag(run, now);
            if promoted > 0 {
                jobs_promoted += promoted;
                changed = true;
            }
        }
    }

    Ok((triggers, jobs_promoted, changed))
}

fn evaluate_single_due_cron(
    cron: &mut CronJob,
    runs: &mut [PipelineRun],
    workers: &mut [ColabWorker],
    now: u64,
) -> Result<Option<PendingCronTrigger>, DomainError> {
    let has_active_run = runs
        .iter()
        .any(|r| r.pipeline_id == cron.pipeline_id && !r.status.is_terminal());

    let should_trigger = match cron.overlap_policy {
        OverlapPolicy::SkipIfRunning => !has_active_run,
        OverlapPolicy::Allow | OverlapPolicy::Queue => true,
        OverlapPolicy::CancelPrevious => {
            for r in runs.iter_mut() {
                if r.pipeline_id == cron.pipeline_id && !r.status.is_terminal() {
                    cancel_run_and_release_workers(r, workers, now);
                }
            }
            true
        }
    };

    cron.next_run_at = cron.schedule.next_fire_after(now)?;
    cron.updated_at = now;

    if !should_trigger {
        return Ok(None);
    }

    cron.last_triggered_at = Some(now);
    cron.run_count = cron.run_count.saturating_add(1);
    Ok(Some((
        cron.id.clone(),
        cron.pipeline_id.clone(),
        cron.branch_override.clone(),
        cron.inputs.clone(),
    )))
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
        let Some((any_failed, any_hard_failed)) = evaluate_job_dependencies(job, &status_map)
        else {
            continue;
        };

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

fn evaluate_job_dependencies(
    job: &crate::domain::JobExecution,
    status_map: &HashMap<String, (JobStatus, bool)>,
) -> Option<(bool, bool)> {
    let mut any_hard_failed = false;
    let mut any_failed = false;

    for dep_id in &job.needs_exec_ids {
        match status_map.get(dep_id) {
            Some(&(st, allow_fail)) => {
                if !st.is_terminal() {
                    return None;
                }
                if matches!(
                    st,
                    JobStatus::Failed | JobStatus::Cancelled | JobStatus::Skipped
                ) {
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
    Some((any_failed, any_hard_failed))
}
