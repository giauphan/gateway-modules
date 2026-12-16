//! Application Layer: Persisted GitHub Actions Self-Hosted Runner Targets (SQLite CRUD & Launch).

use crate::domain::{
    DomainError, GpuType, SavedRunnerTarget, SavedRunnerTargetSummary,
    DEFAULT_KEEP_ALIVE_INTERVAL_SECS, MAX_KEEP_ALIVE_INTERVAL_SECS, MAX_SAVED_RUNNER_TARGETS,
    MAX_TARGET_RUNNERS, MIN_KEEP_ALIVE_INTERVAL_SECS, REGISTRATION_TOKEN_FRESH_TTL_SECS,
};
use crate::service::gh_runner_keepalive::is_target_slot_name;
use crate::service::gh_runner_multi::MultiRepoRunnerEntry;
use crate::service::gh_runner_ops::{GitHubRunnerBatchResult, GitHubRunnerSpec};
use crate::service::ColabCronService;
use crate::transport::github_actions::validate_owner_repo;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct SaveRunnerTargetInput {
    pub id: Option<String>,
    pub repo_full_name: String,
    pub runner_name: String,
    pub labels: Vec<String>,
    pub gpu: GpuType,
    pub count: usize,
    pub account_id: Option<String>,
    pub ephemeral: bool,
    pub github_secret_name: String,
    pub registration_token: Option<String>,
    pub keep_alive: Option<bool>,
    pub check_interval_secs: Option<u64>,
}

fn default_runner_name_for(repo: &str) -> String {
    let tail = repo.rsplit('/').next().unwrap_or(repo);
    let mut slug = String::from("colab-");
    for ch in tail.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_end_matches('-').to_string();
    if slug == "colab" {
        "colab-runner".to_string()
    } else {
        slug
    }
}

impl ColabCronService {
    /// Lists all saved GitHub runner targets from persistent storage (tokens redacted).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_saved_runner_targets(&self) -> Result<Vec<SavedRunnerTargetSummary>, DomainError> {
        self.sync_from_storage();
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard
            .saved_runner_targets
            .iter()
            .map(SavedRunnerTarget::to_summary)
            .collect())
    }

    /// Lists all saved GitHub runner targets enriched with real-time live runner counts
    /// (`Active` / `Idle` / `Offline`) queried directly from the GitHub Actions API.
    /// Falls back gracefully to cached SQLite counts if a target has no PAT or GitHub API fails.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_saved_runner_targets_live(
        &self,
    ) -> Result<Vec<SavedRunnerTargetSummary>, DomainError> {
        let mut targets = self.list_saved_runner_targets()?;
        let account_runtimes: Vec<(String, Vec<String>)> = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard
                .colab_accounts
                .iter()
                .map(|a| {
                    (
                        a.id.as_str().to_string(),
                        self.effective_account_runtime_names(a),
                    )
                })
                .collect()
        };
        for t in &mut targets {
            let desired = t.count.max(1);
            for (acct_id, runtimes) in &account_runtimes {
                for rt_name in runtimes {
                    if is_target_slot_name(rt_name, &t.runner_name, desired) {
                        t.slot_accounts
                            .entry(rt_name.clone())
                            .or_insert_with(|| acct_id.clone());
                    }
                }
            }
            if let Ok(runners) =
                self.list_github_repo_runners(&t.repo_full_name, &t.github_secret_name)
            {
                let mut active = 0usize;
                let mut idle = 0usize;
                let mut offline = 0usize;
                let mut online_slot_names: Vec<String> = Vec::new();
                for r in &runners {
                    if !is_target_slot_name(&r.name, &t.runner_name, desired) {
                        continue;
                    }
                    if r.status.eq_ignore_ascii_case("online") {
                        online_slot_names.push(r.name.clone());
                        if r.busy {
                            active += 1;
                        } else {
                            idle += 1;
                        }
                    } else if r.status.eq_ignore_ascii_case("offline") {
                        offline += 1;
                    }
                }
                t.slot_accounts.retain(|slot, owner| {
                    online_slot_names
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(slot))
                        || account_runtimes.iter().any(|(aid, rts)| {
                            aid == owner && rts.iter().any(|r| r.eq_ignore_ascii_case(slot))
                        })
                });
                let live_online = active + idle;
                t.last_online_count = Some(live_online);
                t.live_counts = Some(crate::domain::LiveRunnerCounts {
                    active,
                    idle,
                    offline,
                });
                if live_online < desired
                    && t.last_heal_message
                        .as_deref()
                        .is_some_and(|m| m.starts_with("Healthy"))
                {
                    t.last_heal_message = Some(format!(
                        "Live: {live_online}/{desired} online ({active} active, {idle} idle, {offline} offline)"
                    ));
                }
            }
        }
        Ok(targets)
    }

    /// Saves or updates a GitHub Actions runner target in SQLite (`ClusterSnapshot`).
    ///
    /// # Errors
    /// Returns `DomainError` if repo/count is invalid or target limit (64) is exceeded.
    pub fn upsert_saved_runner_target(
        &self,
        input: &SaveRunnerTargetInput,
    ) -> Result<SavedRunnerTargetSummary, DomainError> {
        self.sync_from_storage();
        let repo = validate_owner_repo(&input.repo_full_name)?;
        if input.count == 0 || input.count > MAX_TARGET_RUNNERS {
            return Err(DomainError::Validation(format!(
                "runner count must be between 1 and {MAX_TARGET_RUNNERS}"
            )));
        }
        let id = SavedRunnerTarget::derive_id(input.id.as_deref(), &repo)?;
        let runner_name = if input.runner_name.trim().is_empty() {
            default_runner_name_for(&repo)
        } else {
            input.runner_name.trim().to_string()
        };
        let labels = if input.labels.is_empty() {
            vec![
                "self-hosted".to_string(),
                "linux".to_string(),
                "colab".to_string(),
            ]
        } else {
            input.labels.clone()
        };
        let secret_name = if input.github_secret_name.trim().is_empty() {
            "GITHUB_TOKEN".to_string()
        } else {
            input.github_secret_name.trim().to_string()
        };
        let account_id = input
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let clean_token = input
            .registration_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let now = self.now();

        self.mutate_and_persist(|state| {
            if let Some(existing) = state
                .saved_runner_targets
                .iter_mut()
                .find(|t| t.id == id || t.repo_full_name.eq_ignore_ascii_case(&repo))
            {
                existing.repo_full_name = repo;
                existing.runner_name = runner_name;
                existing.labels = labels;
                existing.gpu = input.gpu.clone();
                existing.count = input.count;
                existing.account_id = account_id;
                existing.ephemeral = input.ephemeral;
                existing.github_secret_name = secret_name;
                if clean_token.is_some() {
                    existing.registration_token = clean_token;
                }
                if let Some(ka) = input.keep_alive {
                    existing.keep_alive = ka;
                }
                if let Some(interval) = input.check_interval_secs {
                    existing.check_interval_secs =
                        interval.clamp(MIN_KEEP_ALIVE_INTERVAL_SECS, MAX_KEEP_ALIVE_INTERVAL_SECS);
                }
                existing.updated_at = now;
                return Ok((existing.to_summary(), true));
            }
            if state.saved_runner_targets.len() >= MAX_SAVED_RUNNER_TARGETS {
                return Err(DomainError::Validation(format!(
                    "maximum {MAX_SAVED_RUNNER_TARGETS} saved runner targets reached"
                )));
            }
            let target = SavedRunnerTarget {
                id,
                repo_full_name: repo,
                runner_name,
                labels,
                gpu: input.gpu.clone(),
                count: input.count,
                account_id,
                ephemeral: input.ephemeral,
                github_secret_name: secret_name,
                registration_token: clean_token,
                keep_alive: input.keep_alive.unwrap_or(true),
                check_interval_secs: input
                    .check_interval_secs
                    .unwrap_or(DEFAULT_KEEP_ALIVE_INTERVAL_SECS)
                    .clamp(MIN_KEEP_ALIVE_INTERVAL_SECS, MAX_KEEP_ALIVE_INTERVAL_SECS),
                last_checked_at: None,
                last_online_count: None,
                last_heal_message: None,
                slot_accounts: BTreeMap::new(),
                updated_at: now,
            };
            let summary = target.to_summary();
            state.saved_runner_targets.push(target);
            Ok((summary, true))
        })
    }

    /// Saves multiple parsed repo/org entries into SQLite in one operation.
    ///
    /// # Errors
    /// Returns `DomainError` if any entry is invalid or storage fails.
    pub fn bulk_upsert_saved_runner_targets(
        &self,
        entries: &[MultiRepoRunnerEntry],
        base_spec: &GitHubRunnerSpec,
    ) -> Result<Vec<SavedRunnerTargetSummary>, DomainError> {
        if entries.is_empty() {
            return Err(DomainError::Validation(
                "at least one repo/org entry is required".to_string(),
            ));
        }
        let mut saved = Vec::with_capacity(entries.len());
        for entry in entries {
            let input = SaveRunnerTargetInput {
                id: None,
                repo_full_name: entry.repo_full_name.clone(),
                runner_name: entry.runner_name.clone().unwrap_or_default(),
                labels: base_spec.labels.clone(),
                gpu: base_spec.gpu.clone(),
                count: entry.count.clamp(1, MAX_TARGET_RUNNERS),
                account_id: base_spec.account_id.clone(),
                ephemeral: base_spec.ephemeral,
                github_secret_name: base_spec.github_secret_name.clone(),
                registration_token: entry.registration_token.clone(),
                keep_alive: None,
                check_interval_secs: None,
            };
            saved.push(self.upsert_saved_runner_target(&input)?);
        }
        Ok(saved)
    }

    /// Deletes a saved GitHub runner target by ID (or repo full name).
    ///
    /// # Errors
    /// Returns `DomainError` if ID is empty or storage fails.
    pub fn delete_saved_runner_target(&self, raw_id: &str) -> Result<bool, DomainError> {
        let needle = raw_id.trim();
        if needle.is_empty() {
            return Err(DomainError::Validation("target id is required".to_string()));
        }
        self.sync_from_storage();
        self.mutate_and_persist(|state| {
            let before = state.saved_runner_targets.len();
            state
                .saved_runner_targets
                .retain(|t| t.id != needle && !t.repo_full_name.eq_ignore_ascii_case(needle));
            let removed = state.saved_runner_targets.len() != before;
            Ok((removed, removed))
        })
    }

    fn resolve_saved_target_registration_token(
        &self,
        target: &SavedRunnerTarget,
        override_token: Option<&str>,
    ) -> Option<String> {
        if let Some(tok) = override_token.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(tok.to_string());
        }
        if let Ok(fresh) =
            self.create_github_runner_token(&target.repo_full_name, &target.github_secret_name)
        {
            if target.registration_token.is_some()
                && self.now().saturating_sub(target.updated_at) >= REGISTRATION_TOKEN_FRESH_TTL_SECS
            {
                let target_id = target.id.clone();
                if let Err(e) = self.mutate_and_persist(|state| {
                    if let Some(existing) = state
                        .saved_runner_targets
                        .iter_mut()
                        .find(|t| t.id == target_id)
                    {
                        existing.registration_token = None;
                        return Ok(((), true));
                    }
                    Ok(((), false))
                }) {
                    eprintln!(
                        "colab-cron: warning: failed to clear stale registration_token for '{}': {e}",
                        target.id
                    );
                }
            }
            return Some(fresh.token);
        }
        target.registration_token.clone()
    }

    /// Launches a single saved runner target (all `count` workers) using its persisted config.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if target does not exist or launch fails.
    pub fn launch_saved_runner_target(
        &self,
        target_id: &str,
        override_token: Option<&str>,
        auto_provision: bool,
    ) -> Result<GitHubRunnerBatchResult, DomainError> {
        self.sync_from_storage();
        let target = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard
                .saved_runner_targets
                .iter()
                .find(|t| t.id == target_id || t.repo_full_name.eq_ignore_ascii_case(target_id))
                .cloned()
        }
        .ok_or_else(|| DomainError::NotFound {
            kind: "saved_runner_target",
            id: target_id.to_string(),
        })?;

        let token = self.resolve_saved_target_registration_token(&target, override_token);

        let spec = GitHubRunnerSpec {
            repo_full_name: target.repo_full_name,
            runner_name: target.runner_name,
            labels: target.labels,
            ephemeral: target.ephemeral,
            gpu: target.gpu,
            account_id: target.account_id,
            github_secret_name: target.github_secret_name,
            registration_token: token,
        };
        self.launch_github_runner_batch(&spec, target.count.max(1), auto_provision)
    }

    /// Launches ALL saved runner targets in SQLite in one click, round-robining across accounts.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if no saved targets exist or launch fails.
    pub fn launch_all_saved_runner_targets(
        &self,
        auto_provision: bool,
    ) -> Result<GitHubRunnerBatchResult, DomainError> {
        self.sync_from_storage();
        let targets = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard.saved_runner_targets.clone()
        };
        if targets.is_empty() {
            return Err(DomainError::Validation(
                "no saved runner targets in database — save at least one repo/org first"
                    .to_string(),
            ));
        }

        let account_pool: Vec<String> = self
            .list_colab_accounts()?
            .into_iter()
            .filter(|a| a.enabled)
            .map(|a| a.id.as_str().to_string())
            .collect();

        let total: usize = targets.iter().map(|t| t.count.max(1)).sum();
        let mut launched = Vec::with_capacity(total);
        let mut global_idx = 0usize;
        for target in &targets {
            let count = target.count.max(1);
            let target_token = self.resolve_saved_target_registration_token(target, None);
            for local_idx in 0..count {
                let assigned_acct = target.account_id.clone().or_else(|| {
                    account_pool
                        .get(global_idx % account_pool.len().max(1))
                        .cloned()
                });
                let spec = GitHubRunnerSpec {
                    repo_full_name: target.repo_full_name.clone(),
                    runner_name: format!("{}-{}", target.runner_name, local_idx + 1),
                    labels: target.labels.clone(),
                    ephemeral: target.ephemeral,
                    gpu: target.gpu.clone(),
                    account_id: assigned_acct,
                    github_secret_name: target.github_secret_name.clone(),
                    registration_token: target_token.clone(),
                };
                launched.push(self.launch_github_runner_on_colab(&spec, auto_provision)?);
                global_idx += 1;
            }
        }
        let dispatched = launched
            .iter()
            .filter(|l| l.dispatched_task_id.is_some())
            .count();
        let summary_message = format!(
            "Launched {} runner(s) across {} saved target(s) ({dispatched} auto-dispatched).",
            launched.len(),
            targets.len()
        );
        Ok(GitHubRunnerBatchResult {
            repo_full_name: format!("{} saved targets", targets.len()),
            count: launched.len(),
            launched,
            summary_message,
        })
    }
}
