//! Application Layer: Colab & GitHub Actions Expired/Trash Session Cleanup.
//!
//! Scans all enabled logged-in Colab accounts natively in Rust (`v1.18.4+`, zero Python
//! subprocesses) to reclaim untracked `[?]` orphan sessions and offline named Colab sessions,
//! clears stale capacity cooldowns when VMs free up, and deletes stale `offline` Colab-owned
//! GitHub Actions runner registrations (across saved targets, child repositories of saved
//! GitHub organizations, linked repositories, and explicit on-demand repositories) while
//! strictly protecting `online`/`busy` and non-Colab runners.

use crate::domain::{
    ColabAccount, DomainError, GitHubRepoLink, SavedRunnerTarget, SecretName, MAX_TARGET_RUNNERS,
};
use crate::ports::GitHubActionsRunnerInfo;
use crate::service::gh_runner_keepalive::is_target_slot_name;
use crate::service::gh_runner_liveness::strip_recovery_slot_suffix;
use crate::service::ColabCronService;
use crate::transport::github_actions::validate_owner_repo;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_PARALLEL_CLEANUP_WORKERS: usize = 4;
const MAX_PARALLEL_GH_DELETES: usize = 6;
pub(crate) const FULL_CLEANUP_SWEEP_INTERVAL_SECS: u64 = 900;
const FULL_CLEANUP_STAMP_FILE: &str = "colab-cron-full-cleanup.stamp";

type OfflineGitHubRunnerEntry = (String, String, u64);

#[derive(Debug, Clone)]
struct GitHubCleanupTargetScope {
    repo_or_org: String,
    secret_name: String,
    base_names: Vec<String>,
    protect_slots_on_error: Option<(String, usize)>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SessionCleanupReport {
    pub accounts_scanned: usize,
    pub orphans_reclaimed: usize,
    pub offline_named_reclaimed: usize,
    pub github_offline_removed: usize,
    pub errors: Vec<String>,
}

impl ColabCronService {
    pub(crate) fn record_full_cleanup_stamp(&self, now: u64) {
        self.last_full_cleanup_at.store(now, Ordering::SeqCst);
        if let Some(dir) = self.storage.lock_dir() {
            if fs::create_dir_all(&dir).is_ok() {
                let _ = fs::write(dir.join(FULL_CLEANUP_STAMP_FILE), format!("{now}\n"));
            }
        }
    }

    #[must_use]
    pub(crate) fn is_periodic_full_cleanup_due(&self, now: u64) -> bool {
        let last_ts = self
            .storage
            .lock_dir()
            .and_then(|dir| fs::read_to_string(dir.join(FULL_CLEANUP_STAMP_FILE)).ok())
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or_else(|| self.last_full_cleanup_at.load(Ordering::SeqCst));
        last_ts == 0 || now.saturating_sub(last_ts) >= FULL_CLEANUP_SWEEP_INTERVAL_SECS
    }

    #[must_use]
    pub(crate) fn has_cleanup_github_targets_or_links(&self) -> bool {
        self.state
            .read()
            .is_ok_and(|g| !g.saved_runner_targets.is_empty() || !g.github_links.is_empty())
    }

    /// Scans all enabled logged-in Colab accounts and reclaims untracked `[?]` orphan sessions.
    /// When `prune_offline_named` is true AND GitHub PAT queries succeed for saved targets,
    /// also terminates named sessions whose GitHub runner is no longer `online` (never touching
    /// active/busy online runners) and deletes stale `offline` Colab-owned GitHub runners.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn cleanup_all_colab_sessions(
        &self,
        prune_offline_named: bool,
    ) -> Result<SessionCleanupReport, DomainError> {
        self.cleanup_colab_sessions_with_extra_repo(prune_offline_named, None, false)
    }

    /// Prunes stale `offline` (`busy == false`) Colab-owned GitHub Actions runners immediately
    /// across saved targets, organization child repositories, linked repositories, and an optional
    /// explicit `(repo_full_name, secret_name)` without waiting for a full 12-account Colab scan.
    ///
    /// # Errors
    /// Returns `DomainError` if `extra_repo` is invalid or state lock is poisoned.
    pub fn prune_offline_github_runners(
        &self,
        extra_repo: Option<(&str, &str)>,
    ) -> Result<SessionCleanupReport, DomainError> {
        self.cleanup_colab_sessions_with_extra_repo(true, extra_repo, true)
    }

    /// Full or GitHub-only cleanup supporting an optional extra `(repo_full_name, secret_name)`.
    ///
    /// # Errors
    /// Returns `DomainError` if `extra_repo` validation fails or state lock is poisoned.
    pub fn cleanup_colab_sessions_with_extra_repo(
        &self,
        prune_offline_named: bool,
        extra_repo: Option<(&str, &str)>,
        github_only: bool,
    ) -> Result<SessionCleanupReport, DomainError> {
        let normalized_extra = match extra_repo {
            Some((raw_repo, raw_sec)) if !raw_repo.trim().is_empty() => {
                let valid_repo = validate_owner_repo(raw_repo)?;
                let sec = if raw_sec.trim().is_empty() {
                    "GITHUB_TOKEN".to_string()
                } else {
                    raw_sec.trim().to_string()
                };
                Some((valid_repo, sec))
            }
            _ => None,
        };

        self.sync_from_storage();
        let (accounts, targets, links, secrets, oauth_pair) = self.read_cleanup_inputs()?;
        let mut report = SessionCleanupReport::default();

        let scopes =
            self.build_github_cleanup_scopes(&targets, &links, &secrets, normalized_extra.as_ref());
        let (protected_online, offline_gh_runners, can_prune_named) =
            self.collect_github_runner_cleanup_snapshot(&scopes, prune_offline_named);

        // Delete offline GitHub runners immediately in parallel before slow Colab account scans.
        self.delete_offline_colab_github_runners(
            &offline_gh_runners,
            can_prune_named,
            &secrets,
            &mut report,
        );

        if !github_only && !accounts.is_empty() {
            let oauth_ref = oauth_pair
                .as_ref()
                .map(|(cid, csec)| (cid.as_str(), csec.as_str()));
            self.scan_and_reclaim_colab_accounts(
                &accounts,
                &protected_online,
                can_prune_named,
                oauth_ref,
                &mut report,
            );
        }

        if !github_only {
            self.record_full_cleanup_stamp(self.now());
        }
        Ok(report)
    }

    #[allow(clippy::type_complexity)]
    fn read_cleanup_inputs(
        &self,
    ) -> Result<
        (
            Vec<ColabAccount>,
            Vec<SavedRunnerTarget>,
            Vec<GitHubRepoLink>,
            BTreeMap<String, String>,
            Option<(String, String)>,
        ),
        DomainError,
    > {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        let accts = guard
            .colab_accounts
            .iter()
            .filter(|a| {
                a.enabled
                    && a.access_token
                        .as_deref()
                        .is_some_and(|t| !t.trim().is_empty())
            })
            .cloned()
            .collect();
        let tgts = guard.saved_runner_targets.clone();
        let links = guard.github_links.clone();
        let secrets = guard.secrets_map();
        let pair = guard
            .config
            .oauth_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|cid| {
                (
                    cid.to_string(),
                    guard
                        .config
                        .oauth_client_secret
                        .as_deref()
                        .unwrap_or("")
                        .to_string(),
                )
            });
        Ok((accts, tgts, links, secrets, pair))
    }

    fn scan_and_reclaim_colab_accounts(
        &self,
        accounts: &[ColabAccount],
        protected_online: &[String],
        can_prune_named: bool,
        oauth_ref: Option<(&str, &str)>,
        report: &mut SessionCleanupReport,
    ) {
        let next_idx = AtomicUsize::new(0);
        let workers = accounts.len().clamp(1, MAX_PARALLEL_CLEANUP_WORKERS);
        let batches: Vec<Vec<_>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let queue_ref = &next_idx;
                    s.spawn(move || {
                        let mut out = Vec::new();
                        loop {
                            let idx = queue_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= accounts.len() {
                                break;
                            }
                            let acct = &accounts[idx];
                            let res = self.colab_api.cleanup_trash_sessions(
                                acct,
                                protected_online,
                                can_prune_named,
                                oauth_ref,
                            );
                            out.push((acct, res));
                        }
                        out
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        for (acct, res) in batches.into_iter().flatten() {
            report.accounts_scanned += 1;
            let mut freed_any = false;
            match res {
                Ok((orphans, offline, acct_errors)) => {
                    report.orphans_reclaimed += orphans;
                    report.offline_named_reclaimed += offline;
                    report.errors.extend(acct_errors);
                    freed_any = (orphans + offline) > 0;
                }
                Err(e) => report.errors.push(format!("{}: {e}", acct.id)),
            }
            self.sync_refreshed_account_token(acct);
            self.sync_account_tracked_sessions_with_freed(acct, freed_any);
        }
    }

    fn build_github_cleanup_scopes(
        &self,
        targets: &[SavedRunnerTarget],
        links: &[GitHubRepoLink],
        secrets: &BTreeMap<String, String>,
        extra_repo: Option<&(String, String)>,
    ) -> Vec<GitHubCleanupTargetScope> {
        let mut scopes: Vec<GitHubCleanupTargetScope> = Vec::new();
        let mut key_to_idx: HashMap<(String, String), usize> = HashMap::new();
        let mut org_repos_cache: HashMap<(String, String), Vec<String>> = HashMap::new();

        for t in targets {
            upsert_cleanup_scope(
                &mut scopes,
                &mut key_to_idx,
                &t.repo_full_name,
                &t.github_secret_name,
                Some(&t.runner_name),
                Some((t.runner_name.clone(), t.count.max(1))),
            );
            if !t.repo_full_name.contains('/') {
                let org_key = (
                    t.repo_full_name.to_ascii_lowercase(),
                    t.github_secret_name.clone(),
                );
                let child_repos = org_repos_cache
                    .entry(org_key)
                    .or_insert_with(|| {
                        resolve_pat_in_map(secrets, &t.github_secret_name)
                            .and_then(|pat| {
                                self.github_actions
                                    .list_org_repos(&t.repo_full_name, pat)
                                    .ok()
                            })
                            .unwrap_or_default()
                    })
                    .clone();
                for child_repo in child_repos {
                    upsert_cleanup_scope(
                        &mut scopes,
                        &mut key_to_idx,
                        &child_repo,
                        &t.github_secret_name,
                        Some(&t.runner_name),
                        None,
                    );
                }
            }
        }

        if secrets.contains_key("GITHUB_TOKEN") {
            for link in links {
                if link.enabled && validate_owner_repo(&link.repo_full_name).is_ok() {
                    upsert_cleanup_scope(
                        &mut scopes,
                        &mut key_to_idx,
                        &link.repo_full_name,
                        "GITHUB_TOKEN",
                        None,
                        None,
                    );
                }
            }
        }

        if let Some((repo, sec)) = extra_repo {
            upsert_cleanup_scope(&mut scopes, &mut key_to_idx, repo, sec, None, None);
            if !repo.contains('/') {
                if let Some(pat) = resolve_pat_in_map(secrets, sec) {
                    if let Ok(children) = self.github_actions.list_org_repos(repo, pat) {
                        for child in children {
                            upsert_cleanup_scope(
                                &mut scopes,
                                &mut key_to_idx,
                                &child,
                                sec,
                                None,
                                None,
                            );
                        }
                    }
                }
            }
        }

        scopes
    }

    fn delete_offline_colab_github_runners(
        &self,
        offline_gh_runners: &[OfflineGitHubRunnerEntry],
        can_delete_gh: bool,
        secrets: &BTreeMap<String, String>,
        report: &mut SessionCleanupReport,
    ) {
        if !can_delete_gh || offline_gh_runners.is_empty() {
            return;
        }
        let next_idx = AtomicUsize::new(0);
        let workers = offline_gh_runners.len().clamp(1, MAX_PARALLEL_GH_DELETES);
        let batches: Vec<(usize, Vec<String>)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let queue_ref = &next_idx;
                    s.spawn(move || {
                        let mut removed = 0usize;
                        let mut errs = Vec::new();
                        loop {
                            let idx = queue_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= offline_gh_runners.len() {
                                break;
                            }
                            let (repo, secret_name, runner_id) = &offline_gh_runners[idx];
                            if let Some(pat) = resolve_pat_in_map(secrets, secret_name) {
                                match self
                                    .github_actions
                                    .delete_repo_runner(repo, *runner_id, pat)
                                {
                                    Ok(()) => removed += 1,
                                    Err(e) => errs.push(format!("github:{repo}#{runner_id}: {e}")),
                                }
                            }
                        }
                        (removed, errs)
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        for (removed, errs) in batches {
            report.github_offline_removed += removed;
            report.errors.extend(errs);
        }
    }

    pub(crate) fn sync_account_tracked_sessions(&self, account: &ColabAccount) {
        self.sync_account_tracked_sessions_with_freed(account, false);
    }

    pub(crate) fn sync_account_tracked_sessions_with_freed(
        &self,
        account: &ColabAccount,
        freed_vm_during_cleanup: bool,
    ) {
        let live_names_opt = self.colab_api.read_tracked_sessions(account);
        if live_names_opt.is_none() && !freed_vm_during_cleanup {
            return;
        }
        let now = self.now();
        let acct_id = account.id.clone();
        if let Err(e) = self.sync_mutate_and_persist(|state| {
            let mut changed = false;
            if let Some(acc) = state.colab_accounts.iter_mut().find(|a| a.id == acct_id) {
                let before = acc.active_runtime_names.clone();
                if let Some(ref live_names) = live_names_opt {
                    let live_pairs: Vec<(String, Option<bool>)> = live_names
                        .iter()
                        .filter(|n| !n.starts_with("orphan:"))
                        .map(|n| (n.clone(), None))
                        .collect();
                    acc.resync_active_runtimes(&live_pairs);
                }
                let decreased = acc.active_runtime_names.len() < before.len();
                if (freed_vm_during_cleanup || decreased) && acc.cooldown_until.is_some() {
                    acc.cooldown_until = None;
                    acc.updated_at = now;
                    changed = true;
                }
                if acc.active_runtime_names != before {
                    acc.updated_at = now;
                    changed = true;
                }
            }
            if let Some(ref live_names) = live_names_opt {
                let acct_id_str = acct_id.as_str();
                for target in &mut state.saved_runner_targets {
                    let before_len = target.slot_accounts.len();
                    target.slot_accounts.retain(|slot, owner| {
                        owner != acct_id_str
                            || live_names.iter().any(|n| n.eq_ignore_ascii_case(slot))
                    });
                    if target.slot_accounts.len() != before_len {
                        changed = true;
                    }
                    let desired = target.count.max(1);
                    for name in live_names {
                        if is_target_slot_name(name, &target.runner_name, desired)
                            && target.slot_accounts.get(name).map(String::as_str)
                                != Some(acct_id_str)
                        {
                            target
                                .slot_accounts
                                .insert(name.clone(), acct_id_str.to_string());
                            changed = true;
                        }
                    }
                }
            }
            Ok(((), changed))
        }) {
            eprintln!(
                "colab-cron: warning: failed to sync tracked sessions for '{}': {e}",
                account.id
            );
        }
    }

    fn collect_github_runner_cleanup_snapshot(
        &self,
        scopes: &[GitHubCleanupTargetScope],
        prune_offline_named: bool,
    ) -> (Vec<String>, Vec<OfflineGitHubRunnerEntry>, bool) {
        let mut protected_online: Vec<String> = Vec::new();
        let mut offline_gh_runners: Vec<OfflineGitHubRunnerEntry> = Vec::new();
        if !prune_offline_named || scopes.is_empty() {
            return (protected_online, offline_gh_runners, false);
        }
        let mut any_target_readable = false;
        for scope in scopes {
            if let Ok(runners) =
                self.list_github_repo_runners(&scope.repo_or_org, &scope.secret_name)
            {
                any_target_readable = true;
                for r in runners {
                    if r.status.eq_ignore_ascii_case("online") {
                        push_protected_runner_name(&mut protected_online, &r.name);
                    } else if r.status.eq_ignore_ascii_case("offline")
                        && !r.busy
                        && r.id > 0
                        && is_colab_owned_runner_any(&r, &scope.base_names)
                    {
                        let entry = (scope.repo_or_org.clone(), scope.secret_name.clone(), r.id);
                        if !offline_gh_runners.contains(&entry) {
                            offline_gh_runners.push(entry);
                        }
                    }
                }
            } else if let Some((ref base_name, desired)) = scope.protect_slots_on_error {
                push_protected_runner_name(&mut protected_online, base_name);
                for slot in 1..=desired {
                    let candidate = format!("{base_name}-{slot}");
                    push_protected_runner_name(&mut protected_online, &candidate);
                }
            }
        }
        (protected_online, offline_gh_runners, any_target_readable)
    }
}

fn resolve_pat_in_map<'a>(
    secrets: &'a BTreeMap<String, String>,
    raw_secret_name: &str,
) -> Option<&'a str> {
    let trimmed = if raw_secret_name.trim().is_empty() {
        "GITHUB_TOKEN"
    } else {
        raw_secret_name.trim()
    };
    let parsed = SecretName::parse(trimmed).ok()?;
    secrets
        .get(parsed.as_str())
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn upsert_cleanup_scope(
    scopes: &mut Vec<GitHubCleanupTargetScope>,
    key_to_idx: &mut HashMap<(String, String), usize>,
    repo_or_org: &str,
    secret_name: &str,
    base_name: Option<&str>,
    protect_slots: Option<(String, usize)>,
) {
    let norm_sec = if secret_name.trim().is_empty() {
        "GITHUB_TOKEN".to_string()
    } else {
        secret_name.trim().to_string()
    };
    let key = (repo_or_org.to_ascii_lowercase(), norm_sec.clone());
    if let Some(&idx) = key_to_idx.get(&key) {
        if let Some(base) = base_name.map(str::trim).filter(|s| !s.is_empty()) {
            if !scopes[idx]
                .base_names
                .iter()
                .any(|b| b.eq_ignore_ascii_case(base))
            {
                scopes[idx].base_names.push(base.to_string());
            }
        }
        if scopes[idx].protect_slots_on_error.is_none() && protect_slots.is_some() {
            scopes[idx].protect_slots_on_error = protect_slots;
        }
        return;
    }
    let mut base_names = Vec::new();
    if let Some(base) = base_name.map(str::trim).filter(|s| !s.is_empty()) {
        base_names.push(base.to_string());
    }
    let idx = scopes.len();
    scopes.push(GitHubCleanupTargetScope {
        repo_or_org: repo_or_org.to_string(),
        secret_name: norm_sec,
        base_names,
        protect_slots_on_error: protect_slots,
    });
    key_to_idx.insert(key, idx);
}

fn push_protected_runner_name(out: &mut Vec<String>, name: &str) {
    let slug = sanitize_runner_session_slug(name);
    out.push(name.to_string());
    if !slug.is_empty() {
        out.push(slug);
    }
    if let Some(base_slot) = strip_recovery_slot_suffix(name) {
        out.push(base_slot.to_string());
        let base_slug = sanitize_runner_session_slug(base_slot);
        if !base_slug.is_empty() {
            out.push(base_slug);
        }
    }
}

fn sanitize_runner_session_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

#[must_use]
fn has_colab_runner_name_prefix(name: &str) -> bool {
    name.trim()
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("colab-"))
}

#[must_use]
pub(crate) fn is_colab_owned_runner(
    runner: &GitHubActionsRunnerInfo,
    target_base_name: &str,
) -> bool {
    let has_colab_label = runner
        .labels
        .iter()
        .any(|l| l.eq_ignore_ascii_case("colab"));
    has_colab_label
        || has_colab_runner_name_prefix(&runner.name)
        || (!target_base_name.trim().is_empty()
            && is_target_slot_name(&runner.name, target_base_name, MAX_TARGET_RUNNERS))
}

#[must_use]
fn is_colab_owned_runner_any(
    runner: &GitHubActionsRunnerInfo,
    target_base_names: &[String],
) -> bool {
    if is_colab_owned_runner(runner, "") {
        return true;
    }
    target_base_names
        .iter()
        .any(|base| is_target_slot_name(&runner.name, base, MAX_TARGET_RUNNERS))
}
