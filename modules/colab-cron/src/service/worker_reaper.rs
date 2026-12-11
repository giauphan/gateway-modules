//! Stale Worker & Timed-Out Job Reaper Use Cases.

use crate::domain::{
    ColabWorker, CronJobId, DomainError, JobExecution, JobStatus, PipelineRun, RunStatus,
    TriggerSource, WorkerId, WorkerStatus,
};
use crate::service::scheduler_ops::advance_run_dag;
use crate::service::{ClusterState, ColabCronService};

const DEFAULT_FALLBACK_JOB_TIMEOUT_SECS: u64 = 1800;

impl ColabCronService {
    /// Marks stale Colab workers offline / draining and re-queues interrupted jobs for failover.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on lock or persistence failure.
    pub fn reap_stale_workers(&self) -> Result<u64, DomainError> {
        let now = self.now();
        self.mutate_and_persist(|state| {
            let hb_timeout = state.config.heartbeat_timeout_secs;
            let (dead_ids, mut changed) =
                sweep_worker_liveness(&mut state.workers, now, hb_timeout);
            let mut failover_count = 0_u64;

            if !dead_ids.is_empty() {
                let (fo, touched) =
                    failover_jobs_for_workers(state, &dead_ids, "heartbeat timed out", now);
                failover_count = fo;
                changed = changed || touched;
            }
            Ok((failover_count, changed))
        })
    }

    /// Reaps `Dispatched`/`Running` jobs whose runtime exceeds `started_at + timeout_secs`,
    /// releasing worker capacity slots and failing over or failing the timed-out job.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on lock or persistence failure.
    pub fn reap_timed_out_jobs(&self) -> Result<u64, DomainError> {
        let now = self.now();
        self.mutate_and_persist(|state| {
            let (count, changed) = reap_timed_out_jobs_in_state(state, now);
            Ok((count, changed))
        })
    }
}

fn sweep_worker_liveness(
    workers: &mut [ColabWorker],
    now: u64,
    hb_timeout: u64,
) -> (Vec<WorkerId>, bool) {
    let mut dead_ids = Vec::new();
    let mut changed = false;

    for w in workers {
        let hb_dead = now.saturating_sub(w.last_heartbeat_at) > hb_timeout;

        // 1. Any non-Offline worker (including Draining and Cooldown) whose heartbeat died goes Offline
        //    and has all orphaned active jobs reaped.
        if w.status != WorkerStatus::Offline && hb_dead {
            w.status = WorkerStatus::Offline;
            w.active_jobs = 0;
            w.cooldown_until = None;
            dead_ids.push(w.id.clone());
            changed = true;
            continue;
        }

        // 2. Offline workers must NEVER be resurrected by cooldown expiry, and any lingering active_jobs
        //    slots are cleared and reaped defensively.
        if w.status == WorkerStatus::Offline {
            if w.active_jobs > 0 {
                w.active_jobs = 0;
                dead_ids.push(w.id.clone());
                changed = true;
            }
            if let Some(until) = w.cooldown_until {
                if now >= until {
                    w.cooldown_until = None;
                    changed = true;
                }
            }
            continue;
        }

        // 3. Worker is alive and non-Offline: expire elapsed cooldowns without resurrecting dead nodes.
        if let Some(until) = w.cooldown_until {
            if now >= until {
                w.cooldown_until = None;
                w.consecutive_failures = 0;
                if w.status == WorkerStatus::Cooldown {
                    w.status = if w.should_drain_for_ttl(now) {
                        WorkerStatus::Draining
                    } else if w.active_jobs >= w.max_concurrent_jobs {
                        WorkerStatus::Busy
                    } else {
                        WorkerStatus::Online
                    };
                }
                changed = true;
            }
        }

        if matches!(w.status, WorkerStatus::Online | WorkerStatus::Busy)
            && w.should_drain_for_ttl(now)
        {
            w.status = WorkerStatus::Draining;
            changed = true;
        }
    }
    (dead_ids, changed)
}

fn transition_interrupted_job(
    job: &mut JobExecution,
    retry_reason: String,
    fatal_reason: String,
    exit_code: Option<i32>,
    now: u64,
) -> bool {
    job.assigned_worker_id = None;
    if let Some(code) = exit_code {
        job.exit_code = Some(code);
    }
    if job.attempt <= job.max_retries {
        job.status = JobStatus::Queued;
        job.dispatched_at = None;
        job.started_at = None;
        job.failure_reason = Some(retry_reason);
        return true;
    }
    job.status = JobStatus::Failed;
    job.finished_at = Some(now);
    job.failure_reason = Some(fatal_reason);
    false
}

pub(crate) fn failover_jobs_for_workers(
    state: &mut ClusterState,
    dead_ids: &[WorkerId],
    reason_detail: &str,
    now: u64,
) -> (u64, bool) {
    let mut failovers = 0_u64;
    let mut changed = false;
    let mut failed_crons: Vec<CronJobId> = Vec::new();

    for run in &mut state.runs {
        if run.status.is_terminal() {
            continue;
        }
        if reap_dead_workers_in_run(run, dead_ids, reason_detail, now, &mut failovers) {
            finalize_reaped_run(run, now, &mut failed_crons);
            changed = true;
        }
    }

    state.total_failovers = state.total_failovers.saturating_add(failovers);
    record_cron_failures(state, &failed_crons);
    (failovers, changed)
}

fn reap_dead_workers_in_run(
    run: &mut PipelineRun,
    dead_ids: &[WorkerId],
    reason_detail: &str,
    now: u64,
    failovers: &mut u64,
) -> bool {
    let mut touched = false;
    for job in &mut run.job_executions {
        if !matches!(job.status, JobStatus::Dispatched | JobStatus::Running) {
            continue;
        }
        let Some(wid) = job
            .assigned_worker_id
            .as_ref()
            .filter(|id| dead_ids.contains(id))
            .cloned()
        else {
            continue;
        };
        let did_retry = transition_interrupted_job(
            job,
            format!("Colab worker '{wid}' {reason_detail}; re-queued for failover"),
            format!("Colab worker '{wid}' {reason_detail} and max_retries exceeded"),
            None,
            now,
        );
        if did_retry {
            *failovers = failovers.saturating_add(1);
        }
        touched = true;
    }
    touched
}

fn reap_timed_out_jobs_in_state(state: &mut ClusterState, now: u64) -> (u64, bool) {
    let mut reaped_count = 0_u64;
    let mut failovers = 0_u64;
    let mut workers_failed: Vec<WorkerId> = Vec::new();
    let mut failed_crons: Vec<CronJobId> = Vec::new();

    for run in &mut state.runs {
        if run.status.is_terminal() {
            continue;
        }
        if reap_timed_out_jobs_in_run(
            run,
            now,
            &mut workers_failed,
            &mut reaped_count,
            &mut failovers,
        ) {
            finalize_reaped_run(run, now, &mut failed_crons);
        }
    }

    if reaped_count == 0 {
        return (0, false);
    }

    for wid in workers_failed {
        if let Some(w) = state.workers.iter_mut().find(|w| w.id == wid) {
            w.record_completion(false, now);
        }
    }
    state.total_failovers = state.total_failovers.saturating_add(failovers);
    record_cron_failures(state, &failed_crons);
    (reaped_count, true)
}

fn reap_timed_out_jobs_in_run(
    run: &mut PipelineRun,
    now: u64,
    workers_failed: &mut Vec<WorkerId>,
    reaped_count: &mut u64,
    failovers: &mut u64,
) -> bool {
    let mut touched = false;
    for job in &mut run.job_executions {
        if !matches!(job.status, JobStatus::Dispatched | JobStatus::Running) {
            continue;
        }
        let started = job
            .started_at
            .or(job.dispatched_at)
            .unwrap_or(run.created_at);
        let timeout = if job.timeout_secs == 0 {
            DEFAULT_FALLBACK_JOB_TIMEOUT_SECS
        } else {
            job.timeout_secs
        };
        if now.saturating_sub(started) <= timeout {
            continue;
        }
        if let Some(ref wid) = job.assigned_worker_id {
            workers_failed.push(wid.clone());
        }
        let did_retry = transition_interrupted_job(
            job,
            format!("Job timed out after {timeout}s; re-queued for failover"),
            format!("Job timed out after {timeout}s and max_retries exceeded"),
            Some(124),
            now,
        );
        *reaped_count = reaped_count.saturating_add(1);
        if did_retry {
            *failovers = failovers.saturating_add(1);
        }
        touched = true;
    }
    touched
}

fn finalize_reaped_run(run: &mut PipelineRun, now: u64, failed_crons: &mut Vec<CronJobId>) {
    advance_run_dag(run, now);
    run.recompute_status(now);
    if run.status == RunStatus::Failed {
        if let TriggerSource::Cron { ref cron_id } = run.trigger {
            failed_crons.push(cron_id.clone());
        }
    }
}

fn record_cron_failures(state: &mut ClusterState, failed_crons: &[CronJobId]) {
    for cid in failed_crons {
        if let Some(cron) = state.cron_jobs.iter_mut().find(|c| &c.id == cid) {
            cron.failure_count = cron.failure_count.saturating_add(1);
        }
    }
}
