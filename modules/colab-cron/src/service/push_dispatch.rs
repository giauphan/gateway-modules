//! Push-Tunnel Multi-Colab Dispatch & Failover Submodule.

use crate::domain::{select_worker, ColabWorker, DomainError, JobStatus, TransportMode};
use crate::ports::DispatchPayload;
use crate::service::ColabCronService;
use std::collections::HashMap;

impl ColabCronService {
    pub(crate) fn collect_push_dispatches(
        &self,
        now: u64,
    ) -> Result<Vec<(ColabWorker, DispatchPayload)>, DomainError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;

        let has_push_workers = guard
            .workers
            .iter()
            .any(|w| w.transport_mode == TransportMode::PushTunnel);
        if !has_push_workers {
            return Ok(Vec::new());
        }

        let strategy = guard.config.worker_selection_strategy;
        let secrets_map = guard.secrets_map();
        let mut rr_cursor = guard.rr_cursor;
        let mut candidates: Vec<(usize, usize)> = Vec::new();

        for (r_idx, run) in guard.runs.iter().enumerate() {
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
        let pipeline_repos: HashMap<String, Option<String>> = guard
            .pipelines
            .iter()
            .map(|p| (p.id.as_str().to_string(), p.repo_url.clone()))
            .collect();

        for (r_idx, j_idx) in candidates {
            let (req_labels, req_gpu) = {
                let job = &guard.runs[r_idx].job_executions[j_idx];
                (job.runs_on.clone(), job.required_gpu.clone())
            };
            let selected_id = select_worker(
                &guard.workers,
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

            let Some(w) = guard.workers.iter_mut().find(|w| w.id == worker_id) else {
                continue;
            };
            w.active_jobs = w.active_jobs.saturating_add(1);
            if w.active_jobs >= w.max_concurrent_jobs {
                w.status = crate::domain::WorkerStatus::Busy;
            }
            let worker_snapshot = w.clone();

            let run = &mut guard.runs[r_idx];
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

        guard.rr_cursor = rr_cursor;
        if !dispatches.is_empty() {
            let snap = guard.to_snapshot();
            drop(guard);
            self.persist_snapshot(&snap)?;
        }
        Ok(dispatches)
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
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            if let Some(w) = guard.workers.iter_mut().find(|w| w.id == worker.id) {
                w.record_completion(false, now);
            }
            for run in &mut guard.runs {
                if run.id.as_str() == payload.run_id {
                    if let Some(job) = run
                        .job_executions
                        .iter_mut()
                        .find(|j| j.exec_id == payload.exec_id)
                    {
                        if job.attempt <= job.max_retries {
                            job.status = JobStatus::Queued;
                            job.assigned_worker_id = None;
                            job.dispatched_at = None;
                            job.failure_reason = Some(format!(
                                "Push to '{}' failed ({err_msg}); re-queued for failover",
                                worker.id
                            ));
                        } else {
                            job.status = JobStatus::Failed;
                            job.finished_at = Some(now);
                            job.failure_reason = Some(err_msg.to_string());
                        }
                    }
                    run.recompute_status(now);
                }
            }
            guard.total_failovers = guard.total_failovers.saturating_add(1);
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)
    }
}
