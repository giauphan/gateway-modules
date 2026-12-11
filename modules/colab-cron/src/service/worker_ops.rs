//! Multi-Google-Colab Worker Fleet Use Cases.

use crate::domain::{
    ColabWorker, DomainError, JobStatus, RegisterWorkerInput, WorkerHardwareStats, WorkerId,
    WorkerStatus,
};
use crate::service::ColabCronService;

impl ColabCronService {
    /// Registers a new Google Colab worker or updates an existing worker's metadata.
    ///
    /// # Errors
    /// Returns `DomainError` if validation/SSRF fails or snapshot persistence fails.
    pub fn register_worker(&self, input: RegisterWorkerInput) -> Result<ColabWorker, DomainError> {
        let now = self.now();
        let (worker, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;

            let mut effective = input;
            effective.allow_private_endpoints = guard.config.allow_private_endpoints;
            if effective.max_session_secs == 0 {
                effective.max_session_secs = guard.config.default_max_session_secs;
            }

            let new_worker = ColabWorker::register(effective, now)?;
            let result_worker =
                if let Some(existing) = guard.workers.iter_mut().find(|w| w.id == new_worker.id) {
                    existing.name = new_worker.name;
                    existing.account_label = new_worker.account_label;
                    existing.gpu_type = new_worker.gpu_type;
                    existing.transport_mode = new_worker.transport_mode;
                    existing.endpoint_url = new_worker.endpoint_url;
                    existing.labels = new_worker.labels;
                    existing.priority = new_worker.priority;
                    existing.max_concurrent_jobs = new_worker.max_concurrent_jobs;
                    existing.max_session_secs = new_worker.max_session_secs;
                    existing.last_heartbeat_at = now;
                    existing.session_started_at = now;
                    existing.cooldown_until = None;
                    existing.consecutive_failures = 0;
                    existing.status = match existing.transport_mode {
                        crate::domain::TransportMode::PushTunnel => WorkerStatus::Online,
                        crate::domain::TransportMode::PullAgent => {
                            if existing.active_jobs >= existing.max_concurrent_jobs {
                                WorkerStatus::Busy
                            } else {
                                WorkerStatus::Online
                            }
                        }
                    };
                    existing.clone()
                } else {
                    guard.workers.push(new_worker.clone());
                    new_worker
                };

            (result_worker, guard.to_snapshot())
        };

        self.persist_snapshot(&snapshot)?;
        Ok(worker)
    }

    /// Lists all registered Google Colab workers.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_workers(&self) -> Result<Vec<ColabWorker>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard.workers.clone())
    }

    /// Removes a worker from the fleet.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if worker doesn't exist.
    pub fn remove_worker(&self, raw_id: &str) -> Result<(), DomainError> {
        let id = WorkerId::parse(raw_id)?;
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let before = guard.workers.len();
            guard.workers.retain(|w| w.id != id);
            if guard.workers.len() == before {
                return Err(DomainError::NotFound {
                    kind: "worker",
                    id: id.to_string(),
                });
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)
    }

    /// Records a worker heartbeat, updates GPU/RAM telemetry, and clears expired cooldowns.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the worker is not registered.
    pub fn heartbeat_worker(
        &self,
        raw_id: &str,
        hardware: Option<WorkerHardwareStats>,
        reset_session: bool,
    ) -> Result<ColabWorker, DomainError> {
        let id = WorkerId::parse(raw_id)?;
        let now = self.now();
        let (worker, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let worker = guard
                .workers
                .iter_mut()
                .find(|w| w.id == id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "worker",
                    id: id.to_string(),
                })?;
            worker.apply_heartbeat(now, hardware, reset_session);
            (worker.clone(), guard.to_snapshot())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(worker)
    }

    /// Marks stale Colab workers offline / draining and re-queues interrupted jobs for failover.
    ///
    /// Returns the number of jobs failed over to healthy Colab workers.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on lock or persistence failure.
    pub fn reap_stale_workers(&self) -> Result<u64, DomainError> {
        let now = self.now();
        let (failovers, snapshot_opt) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let hb_timeout = guard.config.heartbeat_timeout_secs;
            let mut dead_worker_ids: Vec<WorkerId> = Vec::new();
            let mut changed = false;

            for w in &mut guard.workers {
                if let Some(until) = w.cooldown_until {
                    if now >= until && w.status == WorkerStatus::Cooldown {
                        w.cooldown_until = None;
                        w.consecutive_failures = 0;
                        w.status = WorkerStatus::Online;
                        changed = true;
                    }
                }

                if matches!(w.status, WorkerStatus::Online | WorkerStatus::Busy) {
                    if now.saturating_sub(w.last_heartbeat_at) > hb_timeout {
                        w.status = WorkerStatus::Offline;
                        w.active_jobs = 0;
                        dead_worker_ids.push(w.id.clone());
                        changed = true;
                    } else if w.should_drain_for_ttl(now) {
                        w.status = WorkerStatus::Draining;
                        changed = true;
                    }
                }
            }

            let mut failover_count = 0_u64;
            if !dead_worker_ids.is_empty() {
                for run in &mut guard.runs {
                    if run.status.is_terminal() {
                        continue;
                    }
                    let mut run_touched = false;
                    for job in &mut run.job_executions {
                        if matches!(job.status, JobStatus::Dispatched | JobStatus::Running) {
                            let dead_match = job
                                .assigned_worker_id
                                .as_ref()
                                .is_some_and(|wid| dead_worker_ids.contains(wid));
                            if dead_match {
                                let wid_label = job
                                    .assigned_worker_id
                                    .as_ref()
                                    .map_or("unknown", WorkerId::as_str);
                                let reason = if job.attempt <= job.max_retries {
                                    format!(
                                        "Colab worker '{wid_label}' heartbeat timed out; re-queued for failover"
                                    )
                                } else {
                                    format!(
                                        "Colab worker '{wid_label}' timed out and max_retries exceeded"
                                    )
                                };
                                if job.attempt <= job.max_retries {
                                    job.status = JobStatus::Queued;
                                    job.assigned_worker_id = None;
                                    job.dispatched_at = None;
                                    job.started_at = None;
                                    job.failure_reason = Some(reason);
                                    failover_count += 1;
                                } else {
                                    job.status = JobStatus::Failed;
                                    job.finished_at = Some(now);
                                    job.failure_reason = Some(reason);
                                }
                                run_touched = true;
                                changed = true;
                            }
                        }
                    }
                    if run_touched {
                        run.recompute_status(now);
                    }
                }
                guard.total_failovers = guard.total_failovers.saturating_add(failover_count);
            }

            let snap = changed.then(|| guard.to_snapshot());
            (failover_count, snap)
        };

        if let Some(snap) = snapshot_opt {
            self.persist_snapshot(&snap)?;
        }
        Ok(failovers)
    }
}
