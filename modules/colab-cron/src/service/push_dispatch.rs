//! Push-Tunnel Multi-Colab Dispatch & Failover Submodule.

use crate::domain::{
    select_worker, ColabWorker, DomainError, JobStatus, TransportMode, WorkerStatus,
};
use crate::ports::DispatchPayload;
use crate::service::scheduler_ops::advance_run_dag;
use crate::service::ColabCronService;
use std::collections::HashMap;

impl ColabCronService {
    pub(crate) fn collect_push_dispatches(
        &self,
        now: u64,
    ) -> Result<Vec<(ColabWorker, DispatchPayload)>, DomainError> {
        self.mutate_and_persist(|state| {
            let flushed_failures = flush_pending_push_failures(state);
            let has_push_workers = state
                .workers
                .iter()
                .any(|w| w.transport_mode == TransportMode::PushTunnel);
            if !has_push_workers {
                return Ok((Vec::new(), flushed_failures));
            }

            let strategy = state.config.worker_selection_strategy;
            let secrets_map = state.secrets_map();
            let mut rr_cursor = state.rr_cursor;
            let mut candidates: Vec<(usize, usize)> = Vec::new();

            for (r_idx, run) in state.runs.iter().enumerate() {
                if run.status.is_terminal() {
                    continue;
                }
                for (j_idx, job) in run.job_executions.iter().enumerate() {
                    if job.status == JobStatus::Queued {
                        candidates.push((r_idx, j_idx));
                    }
                }
            }

            let mut dispatches: Vec<(ColabWorker, DispatchPayload)> = Vec::new();
            let pipeline_repos: HashMap<String, Option<String>> = state
                .pipelines
                .iter()
                .map(|p| (p.id.as_str().to_string(), p.repo_url.clone()))
                .collect();

            for (r_idx, j_idx) in candidates {
                let (req_labels, req_gpu) = {
                    let job = &state.runs[r_idx].job_executions[j_idx];
                    (job.runs_on.clone(), job.required_gpu.clone())
                };
                let selected_id = select_worker(
                    &state.workers,
                    &req_labels,
                    req_gpu.as_ref(),
                    strategy,
                    &mut rr_cursor,
                    now,
                    Some(TransportMode::PushTunnel),
                )
                .map(|w| w.id.clone());

                let Some(worker_id) = selected_id else {
                    continue;
                };

                let Some(w) = state.workers.iter_mut().find(|w| w.id == worker_id) else {
                    continue;
                };
                w.active_jobs = w.active_jobs.saturating_add(1);
                if w.active_jobs >= w.max_concurrent_jobs {
                    w.status = WorkerStatus::Busy;
                }
                let worker_snapshot = w.clone();

                let run = &mut state.runs[r_idx];
                let repo_url = pipeline_repos
                    .get(run.pipeline_id.as_str())
                    .cloned()
                    .flatten();
                let job = &mut run.job_executions[j_idx];
                job.status = JobStatus::Dispatched;
                job.assigned_worker_id = Some(worker_snapshot.id.clone());
                job.attempt = job.attempt.saturating_add(1);
                job.dispatched_at = Some(now);

                let payload = DispatchPayload {
                    run_id: run.id.as_str().to_string(),
                    exec_id: job.exec_id.clone(),
                    pipeline_id: run.pipeline_id.as_str().to_string(),
                    job_id: job.job_id.clone(),
                    matrix_label: job.matrix_label.clone(),
                    repo_url,
                    branch: run.branch.clone(),
                    commit_sha: run.commit_sha.clone(),
                    working_dir: job.working_dir.clone(),
                    env: job.env.clone(),
                    secrets: secrets_map.clone(),
                    steps: job.steps.clone(),
                    timeout_secs: job.timeout_secs,
                };
                run.recompute_status(now);
                dispatches.push((worker_snapshot, payload));
            }

            state.rr_cursor = rr_cursor;
            let changed = !dispatches.is_empty() || flushed_failures;
            Ok((dispatches, changed))
        })
    }

    pub(crate) fn dispatch_push_tunnel_jobs(
        &self,
        now: u64,
    ) -> Result<(usize, usize), DomainError> {
        let pending_pushes = self.collect_push_dispatches(now)?;
        let mut succeeded = 0_usize;
        let mut failed_over = 0_usize;

        for (worker, payload) in pending_pushes {
            match self.dispatcher.push_job(&worker, &payload) {
                Ok(()) => {
                    succeeded += 1;
                }
                Err(err) => {
                    failed_over += 1;
                    self.record_push_failure(&worker, &payload, &err.to_string(), now)?;
                }
            }
        }

        Ok((succeeded, failed_over))
    }

    pub(crate) fn record_push_failure(
        &self,
        worker: &ColabWorker,
        payload: &DispatchPayload,
        err_msg: &str,
        now: u64,
    ) -> Result<(), DomainError> {
        if let Err(err) = self.mutate_and_persist(|state| {
            apply_push_failure_to_state(
                state,
                &worker.id,
                &payload.run_id,
                &payload.exec_id,
                err_msg,
                now,
            );
            Ok(((), true))
        }) {
            if let Ok(mut state) = self.state.write() {
                state
                    .pending_push_failures
                    .push(crate::service::PendingPushFailure {
                        worker_id: worker.id.clone(),
                        run_id: payload.run_id.clone(),
                        exec_id: payload.exec_id.clone(),
                        err_msg: err_msg.to_string(),
                        failed_at: now,
                    });
            }
            return Err(err);
        }
        Ok(())
    }
}

fn flush_pending_push_failures(state: &mut crate::service::ClusterState) -> bool {
    if state.pending_push_failures.is_empty() {
        return false;
    }
    let pending = std::mem::take(&mut state.pending_push_failures);
    for f in pending {
        apply_push_failure_to_state(
            state,
            &f.worker_id,
            &f.run_id,
            &f.exec_id,
            &f.err_msg,
            f.failed_at,
        );
    }
    true
}

fn apply_push_failure_to_state(
    state: &mut crate::service::ClusterState,
    worker_id: &crate::domain::WorkerId,
    run_id: &str,
    exec_id: &str,
    err_msg: &str,
    now: u64,
) {
    if let Some(w) = state.workers.iter_mut().find(|w| &w.id == worker_id) {
        w.record_completion(false, now);
    }
    for run in &mut state.runs {
        if run.id.as_str() == run_id {
            if let Some(job) = run.job_executions.iter_mut().find(|j| j.exec_id == exec_id) {
                if job.attempt <= job.max_retries {
                    job.status = JobStatus::Queued;
                    job.assigned_worker_id = None;
                    job.dispatched_at = None;
                    job.failure_reason = Some(format!(
                        "Push to '{worker_id}' failed ({err_msg}); re-queued for failover"
                    ));
                } else {
                    job.status = JobStatus::Failed;
                    job.assigned_worker_id = None;
                    job.finished_at = Some(now);
                    job.failure_reason = Some(err_msg.to_string());
                }
            }
            advance_run_dag(run, now);
            run.recompute_status(now);
        }
    }
    state.total_failovers = state.total_failovers.saturating_add(1);
}
