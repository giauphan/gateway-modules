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
use std::collections::{BTreeMap, HashSet};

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

struct NormalizedUpsertTarget {
    id: String,
    repo: String,
    requested_runner_name: String,
    labels: Vec<String>,
    labels_were_empty: bool,
    gpu: GpuType,
    count: usize,
    account_id: Option<String>,
    ephemeral: bool,
    secret_name: String,
    clean_token: Option<String>,
    keep_alive: Option<bool>,
    check_interval_secs: Option<u64>,
    allow_runner_rename: bool,
    existing_live_online: usize,
    now: u64,
}

fn sanitize_repo_tail_slug(repo: &str) -> String {
    let tail = repo.rsplit('/').next().unwrap_or(repo);
    let mut slug = String::with_capacity(tail.len().min(24));
    for ch in tail.chars() {
        if slug.len() >= 24 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let cleaned = slug.trim_matches('-').to_string();
    if cleaned.is_empty() {
        "repo".to_string()
    } else {
        cleaned
    }
}

fn default_runner_name_for(repo: &str) -> String {
    let tail = sanitize_repo_tail_slug(repo);
    let slug = format!("colab-{tail}");
    if slug == "colab" {
        "colab-runner".to_string()
    } else {
        slug
    }
}

fn deduplicate_runner_name_across_targets(
    targets: &[SavedRunnerTarget],
    target_id: &str,
    repo: &str,
    requested_name: &str,
) -> String {
    let collides = |cand: &str| {
        targets.iter().any(|t| {
            t.id != target_id
                && !t.repo_full_name.eq_ignore_ascii_case(repo)
                && t.runner_name.eq_ignore_ascii_case(cand)
        })
    };
    if !collides(requested_name) {
        return requested_name.to_string();
    }
    let tail = sanitize_repo_tail_slug(repo);
    let max_base = 44usize.saturating_sub(tail.len() + 1).max(8);
    let base_prefix = requested_name
        .get(..requested_name.len().min(max_base))
        .unwrap_or(requested_name)
        .trim_end_matches('-');
    let scoped = format!("{base_prefix}-{tail}");
    if !collides(&scoped) {
        return scoped;
    }
    let id_tail = sanitize_repo_tail_slug(target_id);
    format!("{base_prefix}-{id_tail}")
}

fn apply_upsert_to_targets(
    targets: &mut Vec<SavedRunnerTarget>,
    norm: NormalizedUpsertTarget,
) -> Result<SavedRunnerTargetSummary, DomainError> {
    let deduped_name = deduplicate_runner_name_across_targets(
        targets,
        &norm.id,
        &norm.repo,
        &norm.requested_runner_name,
    );
    if let Some(existing) = targets
        .iter_mut()
        .find(|t| t.id == norm.id || t.repo_full_name.eq_ignore_ascii_case(&norm.repo))
    {
        let has_active_runners = !existing.slot_accounts.is_empty()
            || existing.last_online_count.unwrap_or(0) > 0
            || norm.existing_live_online > 0;
        let keep_existing_name = !norm.allow_runner_rename
            && has_active_runners
            && !existing.runner_name.eq_ignore_ascii_case(&deduped_name);
        existing.repo_full_name = norm.repo;
        if !keep_existing_name {
            existing.runner_name = deduped_name;
        }
        if !(keep_existing_name && norm.labels_were_empty) {
            existing.labels = norm.labels;
        }
        existing.gpu = norm.gpu;
        existing.count = norm.count;
        existing.account_id = norm.account_id;
        existing.ephemeral = norm.ephemeral;
        existing.github_secret_name = norm.secret_name;
        if norm.clean_token.is_some() {
            existing.registration_token = norm.clean_token;
        }
        if let Some(ka) = norm.keep_alive {
            existing.keep_alive = ka;
        }
        if let Some(interval) = norm.check_interval_secs {
            existing.check_interval_secs =
                interval.clamp(MIN_KEEP_ALIVE_INTERVAL_SECS, MAX_KEEP_ALIVE_INTERVAL_SECS);
        }
        existing.updated_at = norm.now;
        return Ok(existing.to_summary());
    }
    if targets.len() >= MAX_SAVED_RUNNER_TARGETS {
        return Err(DomainError::Validation(format!(
            "maximum {MAX_SAVED_RUNNER_TARGETS} saved runner targets reached"
        )));
    }
    let target = SavedRunnerTarget {
        id: norm.id,
        repo_full_name: norm.repo,
        runner_name: deduped_name,
        labels: norm.labels,
        gpu: norm.gpu,
        count: norm.count,
        account_id: norm.account_id,
        ephemeral: norm.ephemeral,
        github_secret_name: norm.secret_name,
        registration_token: norm.clean_token,
        keep_alive: norm.keep_alive.unwrap_or(true),
        check_interval_secs: norm
            .check_interval_secs
            .unwrap_or(DEFAULT_KEEP_ALIVE_INTERVAL_SECS)
            .clamp(MIN_KEEP_ALIVE_INTERVAL_SECS, MAX_KEEP_ALIVE_INTERVAL_SECS),
        last_checked_at: None,
        last_online_count: None,
        last_heal_message: None,
        slot_accounts: BTreeMap::new(),
        updated_at: norm.now,
    };
    let sum = target.to_summary();
    targets.push(target);
    Ok(sum)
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

    fn collect_account_runtimes(&self) -> Result<Vec<(String, Vec<String>)>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard
            .colab_accounts
            .iter()
            .map(|a| {
                (
                    a.id.as_str().to_string(),
                    self.effective_account_runtime_names(a),
                )
            })
            .collect())
    }

    fn enrich_target_summary_live(
        &self,
        t: &mut SavedRunnerTargetSummary,
        account_runtimes: &[(String, Vec<String>)],
    ) {
        let desired = t.count.max(1);
        for (acct_id, runtimes) in account_runtimes {
            for rt_name in runtimes {
                if is_target_slot_name(rt_name, &t.runner_name, desired) {
                    t.slot_accounts
                        .entry(rt_name.clone())
                        .or_insert_with(|| acct_id.clone());
                }
            }
        }
        if let Ok(runners) = self.list_github_repo_runners(&t.repo_full_name, &t.github_secret_name)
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
        let account_runtimes = self.collect_account_runtimes()?;
        for t in &mut targets {
            self.enrich_target_summary_live(t, &account_runtimes);
        }
        Ok(targets)
    }

    /// Saves or updates a GitHub Actions runner target in SQLite (`ClusterSnapshot`), allowing
    /// programmatic callers to update `runner_name` directly while deduplicating cross-repo names.
    ///
    /// # Errors
    /// Returns `DomainError` if repo/count is invalid or target limit (64) is exceeded.
    pub fn upsert_saved_runner_target(
        &self,
        input: &SaveRunnerTargetInput,
    ) -> Result<SavedRunnerTargetSummary, DomainError> {
        self.upsert_saved_runner_target_with_opts(input, true)
    }

    /// Saves or updates a GitHub Actions runner target in SQLite (`ClusterSnapshot`).
    /// When `allow_runner_rename` is `false` (default for UI `Save Target` updates), preserves an
    /// existing target's active `runner_name` whenever it already has tracked slots or online
    /// GitHub runners so changing `count` / `gpu` never orphans live workers.
    ///
    /// # Errors
    /// Returns `DomainError` if repo/count is invalid or target limit (64) is exceeded.
    pub fn upsert_saved_runner_target_with_opts(
        &self,
        input: &SaveRunnerTargetInput,
        allow_runner_rename: bool,
    ) -> Result<SavedRunnerTargetSummary, DomainError> {
        self.sync_from_storage();
        let repo = validate_owner_repo(&input.repo_full_name)?;
        if input.count == 0 || input.count > MAX_TARGET_RUNNERS {
            return Err(DomainError::Validation(format!(
                "runner count must be between 1 and {MAX_TARGET_RUNNERS}"
            )));
        }
        let id = SavedRunnerTarget::derive_id(input.id.as_deref(), &repo)?;
        let requested_runner_name = if input.runner_name.trim().is_empty() {
            default_runner_name_for(&repo)
        } else {
            input.runner_name.trim().to_string()
        };
        let secret_name = if input.github_secret_name.trim().is_empty() {
            "GITHUB_TOKEN".to_string()
        } else {
            input.github_secret_name.trim().to_string()
        };
        let existing_live_online = if allow_runner_rename {
            0
        } else {
            self.count_existing_target_live_runners(&id, &repo, &secret_name)
        };
        let labels_were_empty = input.labels.is_empty();
        let labels = if labels_were_empty {
            vec![
                "self-hosted".to_string(),
                "linux".to_string(),
                "colab".to_string(),
            ]
        } else {
            input.labels.clone()
        };
        let norm = NormalizedUpsertTarget {
            id,
            repo,
            requested_runner_name,
            labels,
            labels_were_empty,
            gpu: input.gpu.clone(),
            count: input.count,
            account_id: input
                .account_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            ephemeral: input.ephemeral,
            secret_name,
            clean_token: input
                .registration_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            keep_alive: input.keep_alive,
            check_interval_secs: input.check_interval_secs,
            allow_runner_rename,
            existing_live_online,
            now: self.now(),
        };

        let mut summary = self.sync_mutate_and_persist(|state| {
            let sum = apply_upsert_to_targets(&mut state.saved_runner_targets, norm)?;
            Ok((sum, true))
        })?;

        if let Ok(account_runtimes) = self.collect_account_runtimes() {
            self.enrich_target_summary_live(&mut summary, &account_runtimes);
        }
        Ok(summary)
    }

    fn count_existing_target_live_runners(&self, id: &str, repo: &str, secret_name: &str) -> usize {
        let existing_opt = self.state.read().ok().and_then(|guard| {
            guard
                .saved_runner_targets
                .iter()
                .find(|t| t.id == id || t.repo_full_name.eq_ignore_ascii_case(repo))
                .map(|t| (t.runner_name.clone(), t.count.max(1)))
        });
        let Some((old_name, old_count)) = existing_opt else {
            return 0;
        };
        let Ok(runners) = self.list_github_repo_runners(repo, secret_name) else {
            return 0;
        };
        runners
            .iter()
            .filter(|r| {
                r.status.eq_ignore_ascii_case("online")
                    && is_target_slot_name(&r.name, &old_name, old_count.max(MAX_TARGET_RUNNERS))
            })
            .count()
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
            saved.push(self.upsert_saved_runner_target_with_opts(&input, false)?);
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
        self.sync_mutate_and_persist(|state| {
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
                if let Err(e) = self.sync_mutate_and_persist(|state| {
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

    /// Launches ALL saved runner targets in SQLite in one click, round-robining and automatically
    /// failing over across all enabled logged-in Colab accounts.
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

        let total: usize = targets.iter().map(|t| t.count.max(1)).sum();
        let mut launched = Vec::with_capacity(total);
        let mut exhausted = HashSet::new();
        let mut global_idx = 0usize;
        for target in &targets {
            let count = target.count.max(1);
            let target_token = self.resolve_saved_target_registration_token(target, None);
            let target_pool =
                self.eligible_headless_account_pool(target.account_id.as_deref(), true)?;
            for local_idx in 0..count {
                let start_idx = if target.account_id.is_some() {
                    local_idx
                } else {
                    global_idx
                };
                let assigned_acct = target_pool
                    .get(start_idx % target_pool.len().max(1))
                    .cloned();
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
                let res = if auto_provision && !target_pool.is_empty() {
                    self.launch_batch_slot_with_failover(
                        &spec,
                        &target_pool,
                        &mut exhausted,
                        start_idx,
                    )?
                } else {
                    self.launch_github_runner_for_exact_account(&spec, auto_provision)?
                };
                launched.push(res);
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
