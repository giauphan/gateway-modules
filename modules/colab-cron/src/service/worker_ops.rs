//! Multi-Google-Colab Worker Fleet Registration, Heartbeat & Push-Tunnel Health Probe Use Cases.

use crate::domain::{
    ColabWorker, DomainError, RegisterWorkerInput, TransportMode, WorkerHardwareStats, WorkerId,
    WorkerStatus,
};
use crate::service::worker_reaper::failover_jobs_for_workers;
use crate::service::ColabCronService;

impl ColabCronService {
    /// Registers a new Google Colab worker or updates an existing worker's metadata.
    ///
    /// On re-registration of an existing `WorkerId`, fails over any orphaned in-flight jobs
    /// previously assigned to that worker and resets `active_jobs = 0` so restarted Colab
    /// runtimes do not stay permanently `Busy`.
    ///
    /// # Errors
    /// Returns `DomainError` if validation/SSRF fails or snapshot persistence fails.
    pub fn register_worker(&self, input: RegisterWorkerInput) -> Result<ColabWorker, DomainError> {
        let now = self.now();
        self.mutate_and_persist(|state| {
            let mut effective = input;
            effective.allow_private_endpoints = state.config.allow_private_endpoints;
            if effective.max_session_secs == 0 {
                effective.max_session_secs = state.config.default_max_session_secs;
            }

            let new_worker = ColabWorker::register(effective, now)?;
            let worker_id = new_worker.id.clone();
            let (result_worker, was_existing) =
                if let Some(existing) = state.workers.iter_mut().find(|w| w.id == worker_id) {
                    let new_session = existing.status == WorkerStatus::Offline
                        || existing.transport_mode == TransportMode::PullAgent
                        || new_worker.transport_mode == TransportMode::PullAgent;
                    apply_re_registration(existing, new_worker, now, new_session);
                    (existing.clone(), true)
                } else {
                    state.workers.push(new_worker.clone());
                    (new_worker, false)
                };

            if was_existing {
                let _ = failover_jobs_for_workers(
                    state,
                    std::slice::from_ref(&worker_id),
                    "restarted and re-registered",
                    now,
                );
            }

            Ok((result_worker, true))
        })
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

    /// Removes a worker from the fleet and fails over any orphaned active jobs assigned to it.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if worker doesn't exist.
    pub fn remove_worker(&self, raw_id: &str) -> Result<(), DomainError> {
        let id = WorkerId::parse(raw_id)?;
        let now = self.now();
        self.mutate_and_persist(|state| {
            let before = state.workers.len();
            state.workers.retain(|w| w.id != id);
            if state.workers.len() == before {
                return Err(DomainError::NotFound {
                    kind: "worker",
                    id: id.to_string(),
                });
            }
            let _ = failover_jobs_for_workers(
                state,
                std::slice::from_ref(&id),
                "was removed from fleet",
                now,
            );
            Ok(((), true))
        })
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
        self.mutate_and_persist(|state| {
            let worker = state
                .workers
                .iter_mut()
                .find(|w| w.id == id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "worker",
                    id: id.to_string(),
                })?;
            worker.apply_heartbeat(now, hardware, reset_session);
            Ok((worker.clone(), true))
        })
    }

    /// Probes active `PushTunnel` workers lock-free and refreshes `last_heartbeat_at` on healthy nodes.
    pub(crate) fn probe_push_tunnel_workers(&self, now: u64) -> Result<usize, DomainError> {
        let candidates: Vec<ColabWorker> = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard
                .workers
                .iter()
                .filter(|w| {
                    w.transport_mode == TransportMode::PushTunnel
                        && w.status != WorkerStatus::Offline
                })
                .cloned()
                .collect()
        };
        if candidates.is_empty() {
            return Ok(0);
        }

        let mut healthy: Vec<(WorkerId, WorkerHardwareStats)> =
            Vec::with_capacity(candidates.len());
        for worker in &candidates {
            if let Ok(hw) = self.dispatcher.probe_health(worker) {
                healthy.push((worker.id.clone(), hw));
            }
        }
        if healthy.is_empty() {
            return Ok(0);
        }

        self.mutate_and_persist(|state| {
            let mut refreshed = 0_usize;
            for (wid, hw) in healthy {
                if let Some(w) = state.workers.iter_mut().find(|w| w.id == wid) {
                    w.apply_heartbeat(now, Some(hw), false);
                    refreshed += 1;
                }
            }
            Ok((refreshed, refreshed > 0))
        })
    }
}

fn apply_re_registration(
    existing: &mut ColabWorker,
    new_worker: ColabWorker,
    now: u64,
    new_session: bool,
) {
    existing.name = new_worker.name;
    existing.account_label = new_worker.account_label;
    existing.gpu_type = new_worker.gpu_type;
    existing.transport_mode = new_worker.transport_mode;
    existing.endpoint_url = new_worker.endpoint_url;
    existing.labels = new_worker.labels;
    existing.priority = new_worker.priority;
    existing.max_concurrent_jobs = new_worker.max_concurrent_jobs;
    existing.max_session_secs = new_worker.max_session_secs;
    if new_session {
        existing.session_started_at = now;
    }
    existing.active_jobs = 0;
    existing.last_heartbeat_at = now;
    existing.cooldown_until = None;
    existing.consecutive_failures = 0;
    existing.status = WorkerStatus::Online;
}
