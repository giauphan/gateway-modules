//! Application Layer: Colab & GitHub Actions Expired/Trash Session Cleanup.
//!
//! Scans all enabled logged-in Colab accounts natively in Rust (`v1.18.4+`, zero Python
//! subprocesses) to reclaim untracked `[?]` orphan sessions and offline named Colab sessions,
//! clears stale capacity cooldowns when VMs free up, and deletes stale `offline` Colab-owned
//! GitHub Actions runner registrations while strictly protecting `online`/`busy` and non-Colab
//! runners.

use crate::domain::{DomainError, MAX_TARGET_RUNNERS};
use crate::service::gh_runner_keepalive::is_target_slot_name;
use crate::service::gh_runner_liveness::strip_recovery_slot_suffix;
use crate::service::ColabCronService;
use serde::Serialize;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_PARALLEL_CLEANUP_WORKERS: usize = 4;
pub(crate) const FULL_CLEANUP_SWEEP_INTERVAL_SECS: u64 = 900;
const FULL_CLEANUP_STAMP_FILE: &str = "colab-cron-full-cleanup.stamp";

type OfflineGitHubRunnerEntry = (String, String, u64);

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
        self.sync_from_storage();
        let (accounts, targets, oauth_pair) = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let accts: Vec<_> = guard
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
            (accts, tgts, pair)
        };

        let oauth_ref = oauth_pair
            .as_ref()
            .map(|(cid, csec)| (cid.as_str(), csec.as_str()));
        let mut report = SessionCleanupReport::default();

        // Snapshot GitHub online + offline Colab-owned runners in a single deduplicated pass.
        let (protected_online, offline_gh_runners, can_prune_named) =
            self.collect_github_runner_cleanup_snapshot(&targets, prune_offline_named);

        if !accounts.is_empty() {
            let next_idx = AtomicUsize::new(0);
            let workers = accounts.len().clamp(1, MAX_PARALLEL_CLEANUP_WORKERS);
            let batches: Vec<Vec<_>> = std::thread::scope(|s| {
                let handles: Vec<_> = (0..workers)
                    .map(|_| {
                        let protected_ref = &protected_online;
                        let queue_ref = &next_idx;
                        let accounts_ref = &accounts;
                        s.spawn(move || {
                            let mut out = Vec::new();
                            loop {
                                let idx = queue_ref.fetch_add(1, Ordering::Relaxed);
                                if idx >= accounts_ref.len() {
                                    break;
                                }
                                let acct = &accounts_ref[idx];
                                let res = self.colab_api.cleanup_trash_sessions(
                                    acct,
                                    protected_ref,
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

        self.delete_offline_colab_github_runners(
            &offline_gh_runners,
            can_prune_named,
            &mut report,
        )?;
        self.record_full_cleanup_stamp(self.now());
        Ok(report)
    }

    fn delete_offline_colab_github_runners(
        &self,
        offline_gh_runners: &[OfflineGitHubRunnerEntry],
        can_delete_gh: bool,
        report: &mut SessionCleanupReport,
    ) -> Result<(), DomainError> {
        if !can_delete_gh || offline_gh_runners.is_empty() {
            return Ok(());
        }
        let secrets = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard.secrets_map()
        };
        for (repo, secret_name, runner_id) in offline_gh_runners {
            if let Some(pat) = secrets.get(secret_name) {
                match self
                    .github_actions
                    .delete_repo_runner(repo, *runner_id, pat)
                {
                    Ok(()) => report.github_offline_removed += 1,
                    Err(e) => report
                        .errors
                        .push(format!("github:{repo}#{runner_id}: {e}")),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn sync_account_tracked_sessions(&self, account: &crate::domain::ColabAccount) {
        self.sync_account_tracked_sessions_with_freed(account, false);
    }

    pub(crate) fn sync_account_tracked_sessions_with_freed(
        &self,
        account: &crate::domain::ColabAccount,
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
        targets: &[crate::domain::SavedRunnerTarget],
        prune_offline_named: bool,
    ) -> (Vec<String>, Vec<OfflineGitHubRunnerEntry>, bool) {
        let mut protected_online: Vec<String> = Vec::new();
        let mut offline_gh_runners: Vec<OfflineGitHubRunnerEntry> = Vec::new();
        if !prune_offline_named || targets.is_empty() {
            return (protected_online, offline_gh_runners, false);
        }
        let mut any_target_readable = false;
        let mut seen_repos = std::collections::HashMap::new();
        for t in targets {
            let repo_key = (
                t.repo_full_name.to_ascii_lowercase(),
                t.github_secret_name.clone(),
            );
            let res = seen_repos
                .entry(repo_key)
                .or_insert_with(|| {
                    self.list_github_repo_runners(&t.repo_full_name, &t.github_secret_name)
                        .map_err(|e| e.to_string())
                })
                .clone();
            if let Ok(runners) = res {
                any_target_readable = true;
                for r in runners {
                    if r.status.eq_ignore_ascii_case("online") {
                        push_protected_runner_name(&mut protected_online, &r.name);
                    } else if r.status.eq_ignore_ascii_case("offline")
                        && !r.busy
                        && r.id > 0
                        && is_colab_owned_runner(&r, &t.runner_name)
                    {
                        let entry = (t.repo_full_name.clone(), t.github_secret_name.clone(), r.id);
                        if !offline_gh_runners.contains(&entry) {
                            offline_gh_runners.push(entry);
                        }
                    }
                }
            } else {
                push_protected_runner_name(&mut protected_online, &t.runner_name);
                for slot in 1..=t.count.max(1) {
                    let candidate = format!("{}-{slot}", t.runner_name);
                    push_protected_runner_name(&mut protected_online, &candidate);
                }
            }
        }
        (protected_online, offline_gh_runners, any_target_readable)
    }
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
pub(crate) fn is_colab_owned_runner(
    runner: &crate::ports::GitHubActionsRunnerInfo,
    target_base_name: &str,
) -> bool {
    let has_colab_label = runner
        .labels
        .iter()
        .any(|l| l.eq_ignore_ascii_case("colab"));
    has_colab_label || is_target_slot_name(&runner.name, target_base_name, MAX_TARGET_RUNNERS)
}
