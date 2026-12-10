//! Multi-Google-Colab Worker Fleet Registration, Heartbeat & Push-Tunnel Health Probe Use Cases.

use crate::domain::{
    ColabWorker, DomainError, RegisterWorkerInput, TransportMode, WorkerHardwareStats, WorkerId,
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
                    apply_re_registration(existing, new_worker, now);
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

        let snap_opt = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let mut refreshed = 0_usize;
            for (wid, hw) in healthy {
                if let Some(w) = guard.workers.iter_mut().find(|w| w.id == wid) {
                    w.apply_heartbeat(now, Some(hw), false);
                    refreshed += 1;
                }
            }
            (refreshed > 0).then(|| (refreshed, guard.to_snapshot()))
        };

        if let Some((count, snap)) = snap_opt {
            self.persist_snapshot(&snap)?;
            return Ok(count);
        }
        Ok(0)
    }
}

fn apply_re_registration(existing: &mut ColabWorker, new_worker: ColabWorker, now: u64) {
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
    existing.status = if existing.transport_mode == TransportMode::PullAgent
        && existing.active_jobs >= existing.max_concurrent_jobs
    {
        WorkerStatus::Busy
    } else {
        WorkerStatus::Online
    };
}
