//! Application Layer: Service Orchestrator (`ColabCronService`).

pub mod auth_config_ops;
pub mod colab_account_ops;
pub mod gh_runner_cleanup;
pub mod gh_runner_keepalive;
pub mod gh_runner_lease;
pub mod gh_runner_liveness;
pub mod gh_runner_multi;
pub mod gh_runner_ops;
pub mod gh_runner_targets;
pub mod gh_runner_templates;
pub mod github_link_ops;
pub mod notebook_gen;
pub mod oauth_ops;
pub mod pipeline_ops;
pub mod push_dispatch;
pub mod runner_completion;
pub mod runner_ops;
pub mod scheduler_ops;
pub mod task_ops;
pub mod worker_ops;
pub mod worker_reaper;

use crate::domain::{
    sync_tasks_with_runs, ClusterMetrics, ColabAccount, ColabTask, ColabWorker, CronJob,
    DomainError, GitHubRepoLink, JobStatus, Pipeline, PipelineRun, RunStatus, SavedRunnerTarget,
    SecretEntry, SecretMetadata, SecretName, TaskStatus, WorkerStatus,
};
use crate::ports::{
    ClockPort, ClusterConfig, ClusterSnapshot, ClusterStoragePort, ColabApiPort,
    CompletedOAuthFlow, GitHubActionsPort, NoopColabApiAdapter, NoopGitHubActionsAdapter,
    NoopOAuthAdapter, NotificationPort, OAuthPort, PendingOAuthFlow, WorkerPushDispatchPort,
};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

pub(crate) const MAX_STORED_RUNS: usize = 200;
pub(crate) const MAX_STORED_TASKS: usize = 500;
pub(crate) const MAX_LOGS_PER_JOB: usize = 500;

#[derive(Clone)]
pub(crate) struct PendingPushFailure {
    pub worker_id: crate::domain::WorkerId,
    pub run_id: String,
    pub exec_id: String,
    pub err_msg: String,
    pub failed_at: u64,
}

#[derive(Clone)]
pub(crate) struct ClusterState {
    pub config: ClusterConfig,
    pub workers: Vec<ColabWorker>,
    pub pipelines: Vec<Pipeline>,
    pub cron_jobs: Vec<CronJob>,
    pub runs: Vec<PipelineRun>,
    pub tasks: Vec<ColabTask>,
    pub secrets: Vec<SecretEntry>,
    pub colab_accounts: Vec<ColabAccount>,
    pub github_links: Vec<GitHubRepoLink>,
    pub saved_runner_targets: Vec<SavedRunnerTarget>,
    pub pending_oauth: Vec<PendingOAuthFlow>,
    pub completed_oauth: Vec<CompletedOAuthFlow>,
    pub pending_push_failures: Vec<PendingPushFailure>,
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
            tasks: snap.tasks,
            secrets: snap.secrets,
            colab_accounts: snap.colab_accounts,
            github_links: snap.github_links,
            saved_runner_targets: snap.saved_runner_targets,
            pending_oauth: snap.pending_oauth,
            completed_oauth: snap.completed_oauth,
            pending_push_failures: Vec::new(),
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
            tasks: self.tasks.clone(),
            secrets: self.secrets.clone(),
            colab_accounts: self.colab_accounts.clone(),
            github_links: self.github_links.clone(),
            saved_runner_targets: self.saved_runner_targets.clone(),
            pending_oauth: self.pending_oauth.clone(),
            completed_oauth: self.completed_oauth.clone(),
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
    pub(crate) github_actions: Arc<dyn GitHubActionsPort>,
    pub(crate) clock: Arc<dyn ClockPort>,
    pub(crate) last_session_pulse_at: AtomicU64,
    pub(crate) last_full_cleanup_at: AtomicU64,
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
            github_actions: Arc::new(NoopGitHubActionsAdapter),
            clock,
            last_session_pulse_at: AtomicU64::new(0),
            last_full_cleanup_at: AtomicU64::new(0),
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

    #[must_use]
    pub fn with_github_actions(mut self, github_actions: Arc<dyn GitHubActionsPort>) -> Self {
        self.github_actions = github_actions;
        self
    }

    pub(crate) fn now(&self) -> u64 {
        self.clock.now_secs()
    }

    /// Atomically mutates `ClusterState`, synchronizes any linked `ColabTask` rows with `PipelineRun`
    /// transitions, and persists the resulting snapshot while holding the write lock.
    pub(crate) fn mutate_and_persist<T, F>(&self, f: F) -> Result<T, DomainError>
    where
        F: FnOnce(&mut ClusterState) -> Result<(T, bool), DomainError>,
    {
        self.mutate_with_sync_opt(false, f)
    }

    /// Reloads the freshest persisted snapshot while holding `self.state.write()`, applies `f`,
    /// and persists atomically so multi-process `stdio-stream` worker pools never overwrite
    /// concurrent `Save Target`, `cooldown_until`, or `active_runtime_names` updates.
    pub(crate) fn sync_mutate_and_persist<T, F>(&self, f: F) -> Result<T, DomainError>
    where
        F: FnOnce(&mut ClusterState) -> Result<(T, bool), DomainError>,
    {
        self.mutate_with_sync_opt(true, f)
    }

    fn mutate_with_sync_opt<T, F>(&self, reload_storage_first: bool, f: F) -> Result<T, DomainError>
    where
        F: FnOnce(&mut ClusterState) -> Result<(T, bool), DomainError>,
    {
        let now = self.now();
        let mut guard = self
            .state
            .write()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        if reload_storage_first {
            if let Ok(fresh) = self.storage.load_snapshot() {
                Self::restore_state(&mut guard, fresh);
            }
        }
        let backup = guard.to_snapshot();
        let result = f(&mut guard);
        let (out, should_persist) = match result {
            Ok(v) => v,
            Err(err) => {
                Self::restore_state(&mut guard, backup);
                return Err(err);
            }
        };
        let state_ref: &mut ClusterState = &mut guard;
        let tasks_synced = sync_tasks_with_runs(&mut state_ref.tasks, &state_ref.runs, now);
        if should_persist || tasks_synced {
            let next_snapshot = guard.to_snapshot();
            if let Err(err) = self.storage.save_snapshot(&next_snapshot) {
                Self::restore_state(&mut guard, backup);
                return Err(err);
            }
        }
        Ok(out)
    }

    /// Refreshes in-memory `ClusterState` from persistent storage so multi-process
    /// `stdio-stream` worker pools observe OAuth flows and accounts written by sibling workers.
    pub(crate) fn sync_from_storage(&self) {
        if let Ok(mut guard) = self.state.write() {
            if let Ok(snap) = self.storage.load_snapshot() {
                Self::restore_state(&mut guard, snap);
            }
        }
    }

    /// Replaces in-memory state with `backup` while preserving ephemeral, non-persisted fields.
    fn restore_state(guard: &mut ClusterState, backup: ClusterSnapshot) {
        let pending_push_failures = std::mem::take(&mut guard.pending_push_failures);
        let rr_cursor = guard.rr_cursor;
        *guard = ClusterState::from(backup);
        guard.pending_push_failures = pending_push_failures;
        guard.rr_cursor = rr_cursor;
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
        self.mutate_and_persist(|state| {
            if let Some(existing) = state.secrets.iter_mut().find(|s| s.name == name) {
                existing.encrypted_or_stored_value = value.to_string();
                existing.updated_at = now;
            } else {
                state.secrets.push(SecretEntry {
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
            Ok((meta, true))
        })
    }

    /// Deletes a stored secret by name.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the secret does not exist.
    pub fn delete_secret(&self, raw_name: &str) -> Result<(), DomainError> {
        let name = SecretName::parse(raw_name)?;
        self.mutate_and_persist(|state| {
            let before = state.secrets.len();
            state.secrets.retain(|s| s.name != name);
            if state.secrets.len() == before {
                return Err(DomainError::NotFound {
                    kind: "secret",
                    id: name.to_string(),
                });
            }
            Ok(((), true))
        })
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
            total_tasks: guard.tasks.len(),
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
                    JobStatus::Queued => metrics.queued_jobs += 1,
                    JobStatus::Dispatched | JobStatus::Running => metrics.running_jobs += 1,
                    _ => {}
                }
            }
        }

        for t in &guard.tasks {
            match t.status {
                TaskStatus::Pending => metrics.pending_tasks += 1,
                TaskStatus::Running => metrics.running_tasks += 1,
                TaskStatus::Completed => metrics.completed_tasks += 1,
                TaskStatus::Failed => metrics.failed_tasks += 1,
                TaskStatus::Cancelled => {}
            }
        }

        Ok(metrics)
    }
}
