//! Application Layer: 24/7 GitHub Actions Runner Keep-Alive Watchdog (`tick()` integration).
//!
//! Periodically queries GitHub Actions runners for saved targets with `keep_alive = true`,
//! detects offline/missing workers, mints fresh registration tokens via the saved GitHub PAT,
//! and auto-boots replacement Colab sessions via `colab-cli` (rotating across logged-in accounts).

use crate::domain::{
    DomainError, SavedRunnerTargetSummary, MAX_KEEP_ALIVE_INTERVAL_SECS,
    MIN_KEEP_ALIVE_INTERVAL_SECS,
};
use crate::service::gh_runner_ops::GitHubRunnerSpec;
use crate::service::ColabCronService;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default)]
pub struct RunnerKeepAliveReport {
    pub checked_targets: usize,
    pub healed_runners: usize,
    pub errors: Vec<String>,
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
    /// Toggles 24/7 `keep_alive` watchdog mode and optional check interval on a saved target.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the target does not exist.
    pub fn toggle_saved_runner_keep_alive(
        &self,
        raw_id: &str,
        keep_alive: bool,
        check_interval_secs: Option<u64>,
    ) -> Result<SavedRunnerTargetSummary, DomainError> {
        let needle = raw_id.trim();
        if needle.is_empty() {
            return Err(DomainError::Validation("target id is required".to_string()));
        }
        self.sync_from_storage();
        let now = self.now();
        self.mutate_and_persist(|state| {
            let target = state
                .saved_runner_targets
                .iter_mut()
                .find(|t| t.id == needle || t.repo_full_name.eq_ignore_ascii_case(needle))
                .ok_or_else(|| DomainError::NotFound {
                    kind: "saved_runner_target",
                    id: needle.to_string(),
                })?;
            target.keep_alive = keep_alive;
            if let Some(interval) = check_interval_secs {
                target.check_interval_secs =
                    interval.clamp(MIN_KEEP_ALIVE_INTERVAL_SECS, MAX_KEEP_ALIVE_INTERVAL_SECS);
            }
            target.updated_at = now;
            Ok((target.to_summary(), true))
        })
    }

    /// Evaluates due `keep_alive` saved runner targets, checks GitHub API for online workers,
    /// and automatically boots missing runners on Colab using the saved GitHub PAT.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn reconcile_saved_runner_targets(
        &self,
        force: bool,
    ) -> Result<RunnerKeepAliveReport, DomainError> {
        self.sync_from_storage();
        let now = self.now();
        let due_targets = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard
                .saved_runner_targets
                .iter()
                .filter(|t| {
                    t.keep_alive
                        && (force
                            || now.saturating_sub(t.last_checked_at.unwrap_or(0))
                                >= t.check_interval_secs.max(MIN_KEEP_ALIVE_INTERVAL_SECS))
                })
                .cloned()
                .collect::<Vec<_>>()
        };

        let mut report = RunnerKeepAliveReport::default();
        if due_targets.is_empty() {
            return Ok(report);
        }

        let account_pool: Vec<String> = self
            .list_colab_accounts()
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.enabled)
            .map(|a| a.id.as_str().to_string())
            .collect();

        let mut rr_idx = 0usize;
        for target in due_targets {
            report.checked_targets += 1;
            let (online_opt, healed_here, heal_msg) =
                self.reconcile_single_target(&target, &account_pool, &mut rr_idx);
            report.healed_runners += healed_here;
            if online_opt.is_none() {
                report.errors.push(format!("{}: {heal_msg}", target.id));
            }
            if let Err(e) = self.record_target_heal_status(&target.id, now, online_opt, heal_msg) {
                eprintln!(
                    "colab-cron: warning: failed to record keep-alive status for '{}': {e}",
                    target.id
                );
            }
        }

        Ok(report)
    }

    fn reconcile_single_target(
        &self,
        target: &crate::domain::SavedRunnerTarget,
        account_pool: &[String],
        rr_idx: &mut usize,
    ) -> (Option<usize>, usize, String) {
        let runners = match self
            .list_github_repo_runners(&target.repo_full_name, &target.github_secret_name)
        {
            Ok(r) => r,
            Err(e) => {
                return (
                    None,
                    0,
                    format!("GitHub check failed (save PAT in Runner Options): {e}"),
                );
            }
        };

        let desired = target.count.max(1);
        let online_names: Vec<String> = runners
            .iter()
            .filter(|r| r.status.eq_ignore_ascii_case("online"))
            .map(|r| r.name.clone())
            .collect();
        let matching_online = online_names
            .iter()
            .filter(|n| is_target_slot_name(n, &target.runner_name, desired))
            .count();

        if matching_online >= desired {
            return (
                Some(matching_online),
                0,
                format!("Healthy ({matching_online}/{desired} online)"),
            );
        }

        let mut healed = 0usize;
        let mut last_err: Option<String> = None;
        for slot in 0..desired {
            if matching_online + healed >= desired {
                break;
            }
            let candidate_name = format!("{}-{}", target.runner_name, slot + 1);
            let slot_already_online = online_names.iter().any(|n| {
                n.eq_ignore_ascii_case(&candidate_name)
                    || (desired == 1 && n.eq_ignore_ascii_case(&target.runner_name))
            });
            if slot_already_online {
                continue;
            }
            let assigned_acct = target.account_id.clone().or_else(|| {
                account_pool
                    .get(*rr_idx % account_pool.len().max(1))
                    .cloned()
            });
            *rr_idx += 1;
            let spec = GitHubRunnerSpec {
                repo_full_name: target.repo_full_name.clone(),
                runner_name: candidate_name,
                labels: target.labels.clone(),
                ephemeral: target.ephemeral,
                gpu: target.gpu.clone(),
                account_id: assigned_acct,
                github_secret_name: target.github_secret_name.clone(),
                // Always mint a fresh 1-hour registration token via saved GitHub PAT
                registration_token: None,
            };
            match self.launch_github_runner_on_colab(&spec, true) {
                Ok(res) if res.dispatched_task_id.is_some() => healed += 1,
                Ok(res) => last_err = Some(res.status_message),
                Err(e) => last_err = Some(e.to_string()),
            }
        }

        let msg = if let Some(err) = last_err {
            format!(
                "Healed {healed} runner(s) ({matching_online}/{desired} online); last error: {err}"
            )
        } else {
            format!(
                "Auto-healed {healed} missing runner(s) ({matching_online}/{desired} were online)"
            )
        };
        (Some(matching_online), healed, msg)
    }

    fn record_target_heal_status(
        &self,
        target_id: &str,
        checked_at: u64,
        online_count: Option<usize>,
        message: String,
    ) -> Result<(), DomainError> {
        self.mutate_and_persist(|state| {
            if let Some(t) = state
                .saved_runner_targets
                .iter_mut()
                .find(|t| t.id == target_id)
            {
                t.last_checked_at = Some(checked_at);
                if let Some(c) = online_count {
                    t.last_online_count = Some(c);
                }
                t.last_heal_message = Some(message);
                return Ok(((), true));
            }
            Ok(((), false))
        })
    }

    /// Scans all enabled logged-in Colab accounts and reclaims untracked `[?]` orphan sessions.
    /// When `prune_offline_named` is true AND GitHub PAT queries succeed for all saved targets,
    /// also terminates named sessions whose GitHub runner is no longer `online` (never touching
    /// active/busy online runners).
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
        for acct in &accounts {
            // Revalidate GitHub online runners immediately before each account's Colab cleanup
            let (protected_online, _, can_prune_named) =
                self.collect_github_runner_cleanup_snapshot(&targets, prune_offline_named);
            report.accounts_scanned += 1;
            match self.colab_api.cleanup_trash_sessions(
                acct,
                &protected_online,
                can_prune_named,
                oauth_ref,
            ) {
                Ok((orphans, offline, acct_errors)) => {
                    report.orphans_reclaimed += orphans;
                    report.offline_named_reclaimed += offline;
                    report.errors.extend(acct_errors);
                }
                Err(e) => report.errors.push(format!("{}: {e}", acct.id)),
            }
        }

        // Revalidate GitHub runner statuses right before deleting offline Colab-owned registrations
        let (_, offline_gh_runners, can_delete_gh) =
            self.collect_github_runner_cleanup_snapshot(&targets, prune_offline_named);
        if can_delete_gh {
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
        }
        Ok(report)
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
                    if r.status.eq_ignore_ascii_case("online") || r.busy {
                        let slug = sanitize_runner_session_slug(&r.name);
                        protected_online.push(r.name);
                        if !slug.is_empty() {
                            protected_online.push(slug);
                        }
                    } else if r.status.eq_ignore_ascii_case("offline")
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

fn is_target_slot_name(online_name: &str, base_name: &str, desired: usize) -> bool {
    if desired == 1 && online_name.eq_ignore_ascii_case(base_name) {
        return true;
    }
    (1..=desired).any(|slot| {
        online_name
            .strip_prefix(base_name)
            .or_else(|| {
                (online_name.len() > base_name.len()
                    && online_name
                        .as_bytes()
                        .get(..base_name.len())
                        .is_some_and(|h| h.eq_ignore_ascii_case(base_name.as_bytes()))
                    && online_name.is_char_boundary(base_name.len()))
                .then(|| &online_name[base_name.len()..])
            })
            .and_then(|rest| rest.strip_prefix('-'))
            .and_then(|num| num.parse::<usize>().ok())
            .is_some_and(|n| n == slot)
    })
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

#[cfg(test)]
mod tests {
    use super::is_target_slot_name;

    #[test]
    fn test_is_target_slot_name_avoids_prefix_collision() {
        assert!(is_target_slot_name("colab-t4-1", "colab-t4", 2));
        assert!(is_target_slot_name("COLAB-T4-2", "colab-t4", 2));
        assert!(!is_target_slot_name("colab-t4-10", "colab-t4", 2));
        assert!(!is_target_slot_name("colab-t4-extra-1", "colab-t4", 2));
        assert!(is_target_slot_name("colab-t4", "colab-t4", 1));
        assert!(!is_target_slot_name("colab-t4", "colab-t4", 2));
    }
}
