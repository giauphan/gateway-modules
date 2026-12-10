//! Application Layer: Service Orchestrator (`ColabCronService`).

pub mod colab_account_ops;
pub mod notebook_gen;
pub mod oauth_ops;
pub mod pipeline_ops;
pub mod push_dispatch;
pub mod runner_completion;
pub mod runner_ops;
pub mod scheduler_ops;
pub mod worker_ops;

use crate::domain::{
    ClusterMetrics, ColabAccount, ColabWorker, CronJob, DomainError, GitHubRepoLink, Pipeline,
    PipelineRun, RunStatus, SecretEntry, SecretMetadata, SecretName, WorkerSelectionStrategy,
    WorkerStatus,
};
use crate::ports::{
    ClockPort, ClusterConfig, ClusterSnapshot, ClusterStoragePort, ColabApiPort,
    NoopColabApiAdapter, NoopOAuthAdapter, NotificationPort, OAuthPort, WorkerPushDispatchPort,
};
use oauth_ops::PendingOAuthFlow;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

pub(crate) const MAX_STORED_RUNS: usize = 200;
pub(crate) const MAX_LOGS_PER_JOB: usize = 500;

pub(crate) struct ClusterState {
    pub config: ClusterConfig,
    pub workers: Vec<ColabWorker>,
    pub pipelines: Vec<Pipeline>,
    pub cron_jobs: Vec<CronJob>,
    pub runs: Vec<PipelineRun>,
    pub secrets: Vec<SecretEntry>,
    pub colab_accounts: Vec<ColabAccount>,
    pub github_links: Vec<GitHubRepoLink>,
    pub pending_oauth: Vec<PendingOAuthFlow>,
    pub total_cron_triggers: u64,
    pub total_failovers: u64,
    pub rr_cursor: usize,
}

impl From<ClusterSnapshot> for ClusterState {
    fn from(snap: ClusterSnapshot) -> Self {
        Self {
            config: snap.config,
            workers: snap.workers,
            pipelines: snap.pipelines,
            cron_jobs: snap.cron_jobs,
            runs: snap.runs,
            secrets: snap.secrets,
            colab_accounts: snap.colab_accounts,
            github_links: snap.github_links,
            pending_oauth: Vec::new(),
            total_cron_triggers: snap.total_cron_triggers,
            total_failovers: snap.total_failovers,
            rr_cursor: 0,
        }
    }
}

impl ClusterState {
    pub(crate) fn to_snapshot(&self) -> ClusterSnapshot {
        ClusterSnapshot {
            config: self.config.clone(),
            workers: self.workers.clone(),
            pipelines: self.pipelines.clone(),
            cron_jobs: self.cron_jobs.clone(),
            runs: self.runs.clone(),
            secrets: self.secrets.clone(),
            colab_accounts: self.colab_accounts.clone(),
            github_links: self.github_links.clone(),
            total_cron_triggers: self.total_cron_triggers,
            total_failovers: self.total_failovers,
        }
    }

    pub(crate) fn secrets_map(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for s in &self.secrets {
            map.insert(
                s.name.as_str().to_string(),
                s.encrypted_or_stored_value.clone(),
            );
        }
        map
    }
}

pub struct ColabCronService {
    pub(crate) state: RwLock<ClusterState>,
    pub(crate) storage: Arc<dyn ClusterStoragePort>,
    pub(crate) dispatcher: Arc<dyn WorkerPushDispatchPort>,
    pub(crate) notifier: Arc<dyn NotificationPort>,
    pub(crate) colab_api: Arc<dyn ColabApiPort>,
    pub(crate) oauth: Arc<dyn OAuthPort>,
    pub(crate) clock: Arc<dyn ClockPort>,
}

impl ColabCronService {
    /// Initializes `ColabCronService` by loading persisted state from `storage`.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if initial snapshot loading fails.
    pub fn new(
        storage: Arc<dyn ClusterStoragePort>,
        dispatcher: Arc<dyn WorkerPushDispatchPort>,
        notifier: Arc<dyn NotificationPort>,
        clock: Arc<dyn ClockPort>,
    ) -> Result<Self, DomainError> {
        let snapshot = storage.load_snapshot()?;
        Ok(Self {
            state: RwLock::new(ClusterState::from(snapshot)),
            storage,
            dispatcher,
            notifier,
            colab_api: Arc::new(NoopColabApiAdapter),
            oauth: Arc::new(NoopOAuthAdapter),
            clock,
        })
    }

    #[must_use]
    pub fn with_colab_api(mut self, colab_api: Arc<dyn ColabApiPort>) -> Self {
        self.colab_api = colab_api;
        self
    }

    #[must_use]
    pub fn with_oauth(mut self, oauth: Arc<dyn OAuthPort>) -> Self {
        self.oauth = oauth;
        self
    }

    pub(crate) fn now(&self) -> u64 {
        self.clock.now_secs()
    }

    pub(crate) fn persist_snapshot(&self, snapshot: &ClusterSnapshot) -> Result<(), DomainError> {
        self.storage.save_snapshot(snapshot)
    }

    /// Returns a copy of the active cluster configuration.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if internal state lock is poisoned.
    pub fn get_config(&self) -> Result<ClusterConfig, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard.config.clone())
    }

    /// Updates cluster configuration fields and persists the snapshot.
    ///
    /// # Errors
    /// Returns `DomainError` if configuration values are invalid or persistence fails.
    pub fn update_config(&self, patch: &serde_json::Value) -> Result<ClusterConfig, DomainError> {
        let (updated, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;

            if let Some(port) = patch.get("http_port").and_then(serde_json::Value::as_u64) {
                let p = u16::try_from(port).map_err(|_| {
                    DomainError::Validation("http_port must be 0..=65535".to_string())
                })?;
                guard.config.http_port = p;
            }
            if let Some(tick) = patch
                .get("tick_interval_secs")
                .and_then(serde_json::Value::as_u64)
            {
                guard.config.tick_interval_secs = tick.clamp(1, 3600);
            }
            if let Some(hb) = patch
                .get("heartbeat_timeout_secs")
                .and_then(serde_json::Value::as_u64)
            {
                guard.config.heartbeat_timeout_secs = hb.clamp(15, 3600);
            }
            if let Some(ttl) = patch
                .get("default_max_session_secs")
                .and_then(serde_json::Value::as_u64)
            {
                guard.config.default_max_session_secs = ttl.clamp(300, 86_400);
            }
            if let Some(strat_raw) = patch
                .get("worker_selection_strategy")
                .and_then(serde_json::Value::as_str)
            {
                let strat = WorkerSelectionStrategy::parse(strat_raw).ok_or_else(|| {
                    DomainError::Validation(format!(
                        "invalid worker_selection_strategy '{strat_raw}'"
                    ))
                })?;
                guard.config.worker_selection_strategy = strat;
            }
            if let Some(pub_url) = patch
                .get("public_orchestrator_url")
                .and_then(serde_json::Value::as_str)
            {
                guard.config.public_orchestrator_url = pub_url.trim().to_string();
            }
            if let Some(proxy) = patch.get("proxy_url").and_then(serde_json::Value::as_str) {
                guard.config.proxy_url = proxy.trim().to_string();
            }
            if let Some(allow_priv) = patch
                .get("allow_private_endpoints")
                .and_then(serde_json::Value::as_bool)
            {
                guard.config.allow_private_endpoints = allow_priv;
            }
            if let Some(tok) = patch
                .get("worker_registration_token")
                .and_then(serde_json::Value::as_str)
            {
                let clean = tok.trim();
                guard.config.worker_registration_token =
                    (!clean.is_empty()).then(|| clean.to_string());
            }
            if let Some(cid) = patch
                .get("oauth_client_id")
                .and_then(serde_json::Value::as_str)
            {
                let clean = cid.trim();
                guard.config.oauth_client_id = (!clean.is_empty()).then(|| clean.to_string());
            }
            if let Some(csec) = patch
                .get("oauth_client_secret")
                .and_then(serde_json::Value::as_str)
            {
                let clean = csec.trim();
                guard.config.oauth_client_secret = (!clean.is_empty()).then(|| clean.to_string());
            }

            (guard.config.clone(), guard.to_snapshot())
        };

        self.persist_snapshot(&snapshot)?;
        Ok(updated)
    }

    /// Stores or updates a write-only CI/CD secret.
    ///
    /// # Errors
    /// Returns `DomainError` if secret name/value is invalid or storage fails.
    pub fn set_secret(&self, raw_name: &str, value: &str) -> Result<SecretMetadata, DomainError> {
        let name = SecretName::parse(raw_name)?;
        if value.is_empty() {
            return Err(DomainError::Validation(
                "secret value cannot be empty".to_string(),
            ));
        }
        let now = self.now();
        let (meta, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;

            if let Some(existing) = guard.secrets.iter_mut().find(|s| s.name == name) {
                existing.encrypted_or_stored_value = value.to_string();
                existing.updated_at = now;
            } else {
                guard.secrets.push(SecretEntry {
                    name: name.clone(),
                    encrypted_or_stored_value: value.to_string(),
                    updated_at: now,
                });
            }

            let meta = SecretMetadata {
                name,
                updated_at: now,
                value_length: value.len(),
            };
            (meta, guard.to_snapshot())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(meta)
    }

    /// Deletes a stored secret by name.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the secret does not exist.
    pub fn delete_secret(&self, raw_name: &str) -> Result<(), DomainError> {
        let name = SecretName::parse(raw_name)?;
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let before = guard.secrets.len();
            guard.secrets.retain(|s| s.name != name);
            if guard.secrets.len() == before {
                return Err(DomainError::NotFound {
                    kind: "secret",
                    id: name.to_string(),
                });
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)
    }

    /// Lists secret metadata without ever exposing secret values.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_secrets(&self) -> Result<Vec<SecretMetadata>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard
            .secrets
            .iter()
            .map(|s| SecretMetadata {
                name: s.name.clone(),
                updated_at: s.updated_at,
                value_length: s.encrypted_or_stored_value.len(),
            })
            .collect())
    }

    /// Verifies a worker registration/auth token if configured in `ClusterConfig`.
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` if a cluster token is configured and doesn't match.
    pub fn authorize_worker_token(&self, presented: Option<&str>) -> Result<(), DomainError> {
        let expected = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard.config.worker_registration_token.clone()
        };
        let Some(exp) = expected else {
            return Ok(());
        };
        let Some(got) = presented else {
            return Err(DomainError::Unauthorized(
                "missing worker authorization token".to_string(),
            ));
        };
        if !crate::transport::crypto::constant_time_eq(exp.as_bytes(), got.as_bytes()) {
            return Err(DomainError::Unauthorized(
                "invalid worker authorization token".to_string(),
            ));
        }
        Ok(())
    }

    /// Computes live cluster-wide metrics.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn get_metrics(&self) -> Result<ClusterMetrics, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;

        let mut metrics = ClusterMetrics {
            total_workers: guard.workers.len(),
            total_pipelines: guard.pipelines.len(),
            total_cron_jobs: guard.cron_jobs.len(),
            enabled_cron_jobs: guard.cron_jobs.iter().filter(|c| c.enabled).count(),
            total_runs: guard.runs.len(),
            total_cron_triggers: guard.total_cron_triggers,
            total_failovers: guard.total_failovers,
            ..ClusterMetrics::default()
        };

        for w in &guard.workers {
            match w.status {
                WorkerStatus::Online => metrics.online_workers += 1,
                WorkerStatus::Busy => metrics.busy_workers += 1,
                WorkerStatus::Cooldown => metrics.cooldown_workers += 1,
                WorkerStatus::Offline | WorkerStatus::Draining => metrics.offline_workers += 1,
            }
            if matches!(w.status, WorkerStatus::Online | WorkerStatus::Busy) {
                metrics.total_slots = metrics.total_slots.saturating_add(w.max_concurrent_jobs);
            }
            metrics.used_slots = metrics.used_slots.saturating_add(w.active_jobs);
        }

        for r in &guard.runs {
            match r.status {
                RunStatus::Pending | RunStatus::Running => metrics.active_runs += 1,
                RunStatus::Succeeded => metrics.succeeded_runs += 1,
                RunStatus::Failed | RunStatus::PartiallyFailed => metrics.failed_runs += 1,
                RunStatus::Cancelled => {}
            }
            for j in &r.job_executions {
                match j.status {
                    crate::domain::JobStatus::Queued => metrics.queued_jobs += 1,
                    crate::domain::JobStatus::Dispatched | crate::domain::JobStatus::Running => {
                        metrics.running_jobs += 1;
                    }
                    _ => {}
                }
            }
        }

        Ok(metrics)
    }
}
