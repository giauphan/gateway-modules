//! Application Layer: Colab & GitHub Actions Expired/Trash Session Cleanup.
//!
//! Scans all enabled logged-in Colab accounts to reclaim untracked `[?]` orphan sessions
//! and offline named Colab sessions, and deletes stale `offline` Colab-owned GitHub Actions
//! runner registrations while strictly protecting `online`/`busy` and non-Colab runners.

use crate::domain::DomainError;
use crate::service::gh_runner_keepalive::is_target_slot_name;
use crate::service::ColabCronService;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default)]
pub struct SessionCleanupReport {
    pub accounts_scanned: usize,
    pub orphans_reclaimed: usize,
    pub offline_named_reclaimed: usize,
    pub github_offline_removed: usize,
    pub errors: Vec<String>,
}

impl ColabCronService {
    /// Scans all enabled logged-in Colab accounts and reclaims untracked `[?]` orphan sessions.
    /// When `prune_offline_named` is true AND GitHub PAT queries succeed for all saved targets,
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
        if !accounts.is_empty() {
            // Snapshot GitHub online runners once, then scan all Colab accounts concurrently so
            // cleanup completes in ~4s instead of N * 4s (preventing gateway worker timeouts).
            let (protected_online, _, can_prune_named) =
                self.collect_github_runner_cleanup_snapshot(&targets, prune_offline_named);
            let results: Vec<_> = std::thread::scope(|s| {
                let handles: Vec<_> = accounts
                    .iter()
                    .map(|acct| {
                        let protected_ref = &protected_online;
                        s.spawn(move || {
                            let res = self.colab_api.cleanup_trash_sessions(
                                acct,
                                protected_ref,
                                can_prune_named,
                                oauth_ref,
                            );
                            (acct, res)
                        })
                    })
                    .collect();
                handles.into_iter().filter_map(|h| h.join().ok()).collect()
            });
            for (acct, res) in results {
                report.accounts_scanned += 1;
                match res {
                    Ok((orphans, offline, acct_errors)) => {
                        report.orphans_reclaimed += orphans;
                        report.offline_named_reclaimed += offline;
                        report.errors.extend(acct_errors);
                    }
                    Err(e) => report.errors.push(format!("{}: {e}", acct.id)),
                }
                // Persist any OAuth access_token refreshed by `colab sessions` or 401 unassign retry (`BUG-5`).
                self.sync_refreshed_account_token(acct);
                self.sync_account_tracked_sessions(acct);
            }
        }

        self.delete_offline_colab_github_runners(&targets, prune_offline_named, &mut report)?;
        Ok(report)
    }

    fn delete_offline_colab_github_runners(
        &self,
        targets: &[crate::domain::SavedRunnerTarget],
        prune_offline_named: bool,
        report: &mut SessionCleanupReport,
    ) -> Result<(), DomainError> {
        // Revalidate GitHub runner statuses right before deleting offline Colab-owned registrations
        let (_, offline_gh_runners, can_delete_gh) =
            self.collect_github_runner_cleanup_snapshot(targets, prune_offline_named);
        if !can_delete_gh {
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
            if let Some(pat) = secrets.get(&secret_name) {
                match self
                    .github_actions
                    .delete_repo_runner(&repo, runner_id, pat)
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
        let Some(live_names) = self.colab_api.read_tracked_sessions(account) else {
            return;
        };
        let now = self.now();
        let acct_id = account.id.clone();
        let live_pairs: Vec<(String, Option<bool>)> =
            live_names.iter().map(|n| (n.clone(), None)).collect();
        if let Err(e) = self.mutate_and_persist(|state| {
            let mut changed = false;
            if let Some(acc) = state.colab_accounts.iter_mut().find(|a| a.id == acct_id) {
                let before = acc.active_runtime_names.clone();
                acc.resync_active_runtimes(&live_pairs);
                if acc.active_runtime_names != before {
                    acc.updated_at = now;
                    changed = true;
                }
            }
            let acct_id_str = acct_id.as_str();
            for target in &mut state.saved_runner_targets {
                let before_len = target.slot_accounts.len();
                target.slot_accounts.retain(|slot, owner| {
                    owner != acct_id_str || live_names.iter().any(|n| n.eq_ignore_ascii_case(slot))
                });
                if target.slot_accounts.len() != before_len {
                    changed = true;
                }
                let desired = target.count.max(1);
                for name in &live_names {
                    if is_target_slot_name(name, &target.runner_name, desired)
                        && target.slot_accounts.get(name).map(String::as_str) != Some(acct_id_str)
                    {
                        target
                            .slot_accounts
                            .insert(name.clone(), acct_id_str.to_string());
                        changed = true;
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
    ) -> (Vec<String>, Vec<(String, String, u64)>, bool) {
        let mut protected_online: Vec<String> = Vec::new();
        let mut offline_gh_runners: Vec<(String, String, u64)> = Vec::new();
        let mut can_prune_named = prune_offline_named && !targets.is_empty();
        if !can_prune_named {
            return (protected_online, offline_gh_runners, false);
        }
        for t in targets {
            if let Ok(runners) =
                self.list_github_repo_runners(&t.repo_full_name, &t.github_secret_name)
            {
                for r in runners {
                    if r.status.eq_ignore_ascii_case("online") {
                        let slug = sanitize_runner_session_slug(&r.name);
                        protected_online.push(r.name);
                        if !slug.is_empty() {
                            protected_online.push(slug);
                        }
                    } else if r.status.eq_ignore_ascii_case("offline")
                        && !r.busy
                        && r.id > 0
                        && is_colab_owned_runner(&r, &t.runner_name)
                    {
                        offline_gh_runners.push((
                            t.repo_full_name.clone(),
                            t.github_secret_name.clone(),
                            r.id,
                        ));
                    }
                }
            } else {
                // Fail safe: never prune named sessions if GitHub online list is unavailable
                can_prune_named = false;
                break;
            }
        }
        (protected_online, offline_gh_runners, can_prune_named)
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

fn is_colab_owned_runner(
    runner: &crate::ports::GitHubActionsRunnerInfo,
    target_base_name: &str,
) -> bool {
    let has_colab_label = runner
        .labels
        .iter()
        .any(|l| l.eq_ignore_ascii_case("colab"));
    has_colab_label || is_target_slot_name(&runner.name, target_base_name, 16)
}
