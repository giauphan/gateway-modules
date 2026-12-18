//! Application Layer: Colab Session Liveness Heartbeat (`tick()` 60s pulse), Live-VM Runner
//! Multiplexing Fallback, & Runner Slot Helpers.
//!
//! 1. Periodically pulses Google Colab's tunnel keep-alive (`/tun/m/<endpoint>/keep-alive/?authuser=0`)
//!    and runtime-proxy (`/api/kernels`) across active accounts so detached GitHub Actions runner VMs
//!    are not reclaimed after ~10–12 minutes on accounts without Pro+ Background Execution.
//! 2. Multiplexes additional isolated CPU GitHub Actions runners (`<= 4` per live CPU VM, within
//!    each account's `effective_session_policy().max_sessions`) onto the least-loaded live Colab VM
//!    whenever Google Colab refuses allocating a new VM (`HTTP 412`).

use crate::domain::{ColabAccount, DomainError, SavedRunnerTarget};
use crate::ports::GitHubRegistrationToken;
use crate::service::gh_runner_ops::{GitHubRunnerLaunchResult, GitHubRunnerSpec};
use crate::service::gh_runner_templates::{
    build_detached_runner_python, validate_registration_token,
};
use crate::service::ColabCronService;
use crate::transport::github_actions::validate_owner_repo;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const SESSION_PULSE_INTERVAL_SECS: u64 = 60;
const SESSION_PULSE_STAMP_FILE: &str = "colab-cron-session-pulse.stamp";
const SESSION_PULSE_LOCK_FILE: &str = "colab-cron-session-pulse.lock";
const SESSION_PULSE_LOCK_STALE_SECS: u64 = 45;
const MAX_PARALLEL_PULSE_WORKERS: usize = 4;

type OAuthClientPair = Option<(String, String)>;

#[derive(Debug, Clone, Default, Serialize)]
pub struct SessionPulseReport {
    pub accounts_checked: usize,
    pub sessions_pulsed: usize,
    pub vanished_pruned: usize,
    pub errors: Vec<String>,
}

fn try_claim_file_pulse_window(dir: &Path, now: u64) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let stamp_path = dir.join(SESSION_PULSE_STAMP_FILE);
    if let Ok(raw) = fs::read_to_string(&stamp_path) {
        if let Ok(last_ts) = raw.trim().parse::<u64>() {
            if last_ts > 0 && now.saturating_sub(last_ts) < SESSION_PULSE_INTERVAL_SECS {
                return false;
            }
        }
    }
    let lock_path = dir.join(SESSION_PULSE_LOCK_FILE);
    let acquired = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
    {
        Ok(mut f) => {
            let _ = writeln!(f, "{}:{now}", std::process::id());
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let stale = fs::read_to_string(&lock_path)
                .ok()
                .and_then(|s| s.trim().split_once(':')?.1.parse::<u64>().ok())
                .is_none_or(|ts| now.saturating_sub(ts) >= SESSION_PULSE_LOCK_STALE_SECS);
            if stale {
                let _ = fs::remove_file(&lock_path);
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock_path)
                    .map(|mut f| {
                        let _ = writeln!(f, "{}:{now}", std::process::id());
                    })
                    .is_ok()
            } else {
                false
            }
        }
        Err(_) => false,
    };
    if !acquired {
        return false;
    }
    let allowed = fs::read_to_string(&stamp_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .is_none_or(|last_ts| {
            last_ts == 0 || now.saturating_sub(last_ts) >= SESSION_PULSE_INTERVAL_SECS
        });
    if allowed {
        let _ = fs::write(&stamp_path, format!("{now}\n"));
    }
    let _ = fs::remove_file(&lock_path);
    allowed
}

impl ColabCronService {
    fn should_run_session_pulse(&self, now: u64, force: bool) -> bool {
        if force {
            self.last_session_pulse_at.store(now, Ordering::SeqCst);
            if let Some(dir) = self.storage.lock_dir() {
                let _ = fs::create_dir_all(&dir);
                let _ = fs::write(dir.join(SESSION_PULSE_STAMP_FILE), format!("{now}\n"));
            }
            return true;
        }
        if let Some(dir) = self.storage.lock_dir() {
            return try_claim_file_pulse_window(&dir, now);
        }
        let prev = self.last_session_pulse_at.load(Ordering::SeqCst);
        if prev > 0 && now.saturating_sub(prev) < SESSION_PULSE_INTERVAL_SECS {
            return false;
        }
        self.last_session_pulse_at
            .compare_exchange(prev, now, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Pulses Google Colab tunnel + runtime-proxy keep-alive endpoints across enabled logged-in
    /// Colab accounts (at most once every 60s unless `force == true`), immediately pruning any
    /// vanished server-side session and clearing stale capacity cooldowns.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn pulse_active_colab_sessions(
        &self,
        force: bool,
    ) -> Result<SessionPulseReport, DomainError> {
        let now = self.now();
        if !self.should_run_session_pulse(now, force) {
            return Ok(SessionPulseReport::default());
        }
        self.sync_from_storage();
        let (accounts, oauth_pair) = {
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
            (accts, pair)
        };
        if accounts.is_empty() {
            return Ok(SessionPulseReport::default());
        }

        let oauth_ref = oauth_pair
            .as_ref()
            .map(|(cid, csec)| (cid.as_str(), csec.as_str()));
        let next_idx = AtomicUsize::new(0);
        let workers = accounts.len().clamp(1, MAX_PARALLEL_PULSE_WORKERS);
        let batches: Vec<Vec<_>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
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
                            let res = self.colab_api.pulse_tracked_sessions(acct, oauth_ref);
                            out.push((acct, res));
                        }
                        out
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });

        let mut report = SessionPulseReport::default();
        for (acct, res) in batches.into_iter().flatten() {
            report.accounts_checked += 1;
            let mut freed_any = false;
            match res {
                Ok(outcome) => {
                    report.sessions_pulsed += outcome.sessions_pulsed;
                    report.vanished_pruned += outcome.vanished_pruned;
                    freed_any = outcome.vanished_pruned > 0;
                }
                Err(e) => report.errors.push(format!("{}: {e}", acct.id)),
            }
            self.sync_refreshed_account_token(acct);
            if freed_any {
                self.sync_account_tracked_sessions_with_freed(acct, true);
            }
        }
        Ok(report)
    }

    fn candidate_accounts_for_shared_vm(
        &self,
        runner_name: &str,
    ) -> Result<(Vec<ColabAccount>, OAuthClientPair), DomainError> {
        self.sync_from_storage();
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        let mut ranked: Vec<(bool, usize, usize, ColabAccount)> = Vec::new();
        for (idx, a) in guard.colab_accounts.iter().enumerate() {
            if !a.enabled
                || a.access_token
                    .as_deref()
                    .is_none_or(|t| t.trim().is_empty())
            {
                continue;
            }
            let active = self.effective_account_runtime_names(a);
            let already_hosted = active.iter().any(|n| n.eq_ignore_ascii_case(runner_name));
            let max_s = a.effective_session_policy().max_sessions as usize;
            if !already_hosted && active.len() >= max_s {
                continue;
            }
            ranked.push((!already_hosted, active.len(), idx, a.clone()));
        }
        ranked.sort_by_key(|(not_hosted, active_len, idx, _)| (*not_hosted, *active_len, *idx));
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
        Ok((ranked.into_iter().map(|(_, _, _, a)| a).collect(), pair))
    }

    pub(crate) fn try_shared_colab_vm_boot(
        &self,
        spec: &GitHubRunnerSpec,
        runner_name: &str,
        boot_py: &str,
    ) -> Result<Option<(String, String)>, DomainError> {
        if !spec.gpu.is_cpu() {
            return Ok(None);
        }
        let (candidates, oauth_pair) = self.candidate_accounts_for_shared_vm(runner_name)?;
        let oauth_ref = oauth_pair
            .as_ref()
            .map(|(cid, csec)| (cid.as_str(), csec.as_str()));
        for account in candidates {
            let res = self.colab_api.execute_script_on_shared_session(
                &account,
                runner_name,
                &spec.gpu,
                boot_py,
                oauth_ref,
            );
            self.sync_refreshed_account_token(&account);
            match res {
                Ok(Some(exec_out)) => {
                    self.record_headless_session_and_slot(
                        account.id.as_str(),
                        &spec.repo_full_name,
                        runner_name,
                        false,
                    );
                    return Ok(Some((account.id.as_str().to_string(), exec_out)));
                }
                Ok(None) | Err(_) => {
                    self.sync_account_tracked_sessions(&account);
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn try_launch_on_shared_colab_vm(
        &self,
        spec: &GitHubRunnerSpec,
    ) -> Result<Option<GitHubRunnerLaunchResult>, DomainError> {
        if !spec.gpu.is_cpu() {
            return Ok(None);
        }
        let reg = if let Some(raw_tok) = spec
            .registration_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            GitHubRegistrationToken {
                token: validate_registration_token(raw_tok)?,
                expires_at: "direct-token".to_string(),
            }
        } else {
            let repo = validate_owner_repo(&spec.repo_full_name)?;
            self.create_github_runner_token(&repo, &spec.github_secret_name)?
        };
        let mut eff_spec = spec.clone();
        eff_spec.registration_token = Some(reg.token.clone());
        let bundle = self.generate_github_runner_bundle(&eff_spec)?;
        let boot_py =
            build_detached_runner_python(&bundle.runner_name, &bundle.runner_script, &reg.token);
        let Some((acct_id, exec_summary)) =
            self.try_shared_colab_vm_boot(&eff_spec, &bundle.runner_name, &boot_py)?
        else {
            return Ok(None);
        };
        let status_message = format!(
            "Multiplexed runner '{}' onto live Colab VM on '{}' ({exec_summary}) — runner will appear Active/Idle on GitHub in ~15-25s!",
            bundle.runner_name, acct_id
        );
        Ok(Some(GitHubRunnerLaunchResult {
            repo_full_name: bundle.repo_full_name.clone(),
            runner_name: bundle.runner_name.clone(),
            labels: bundle.labels.clone(),
            token_expires_at: reg.expires_at,
            provisioned_runtime: None,
            dispatched_task_id: Some(format!("colab-shared:{}", bundle.runner_name)),
            status_message,
            bundle,
        }))
    }

    pub(crate) fn try_launch_keepalive_slot_on_shared_vm(
        &self,
        target: &SavedRunnerTarget,
        candidate_name: &str,
    ) -> Result<(), String> {
        let spec = GitHubRunnerSpec {
            repo_full_name: target.repo_full_name.clone(),
            runner_name: candidate_name.to_string(),
            labels: target.labels.clone(),
            ephemeral: target.ephemeral,
            gpu: target.gpu.clone(),
            account_id: target.account_id.clone(),
            github_secret_name: target.github_secret_name.clone(),
            registration_token: None,
        };
        match self.try_launch_on_shared_colab_vm(&spec) {
            Ok(Some(res)) if res.dispatched_task_id.is_some() => Ok(()),
            Ok(_) => Err(
                "Colab VM capacity reached across accounts (HTTP 412 Allocation refused)"
                    .to_string(),
            ),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Strips a busy-replace recovery suffix `-r<digits>` (e.g. `colab-video-ci-2-r48192` ->
/// `Some("colab-video-ci-2")`) while leaving normal slot names (`colab-video-ci-2`) untouched.
#[must_use]
pub(crate) fn strip_recovery_slot_suffix(name: &str) -> Option<&str> {
    let (prefix, tail) = name.rsplit_once("-r").or_else(|| name.rsplit_once("-R"))?;
    if prefix.is_empty()
        || tail.is_empty()
        || tail.len() > 10
        || !tail.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(prefix)
}

#[must_use]
pub(crate) fn slot_matches_runner_name(
    online_name: &str,
    base_name: &str,
    slot: usize,
    desired: usize,
) -> bool {
    let normalized = strip_recovery_slot_suffix(online_name).unwrap_or(online_name);
    if desired == 1 && slot == 1 && normalized.eq_ignore_ascii_case(base_name) {
        return true;
    }
    normalized
        .strip_prefix(base_name)
        .or_else(|| {
            (normalized.len() > base_name.len()
                && normalized
                    .as_bytes()
                    .get(..base_name.len())
                    .is_some_and(|h| h.eq_ignore_ascii_case(base_name.as_bytes()))
                && normalized.is_char_boundary(base_name.len()))
            .then(|| &normalized[base_name.len()..])
        })
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|num| num.parse::<usize>().ok())
        .is_some_and(|n| n == slot)
}

#[must_use]
pub(crate) fn is_target_slot_name(online_name: &str, base_name: &str, desired: usize) -> bool {
    (1..=desired).any(|slot| slot_matches_runner_name(online_name, base_name, slot, desired))
}

#[must_use]
pub(crate) fn is_colab_503_or_tos_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    let is_503 = lower.contains("503")
        && (lower.contains("allocating")
            || lower.contains("colab")
            || lower.contains("backend")
            || lower.contains("capacity")
            || lower.contains("unavailable"));
    is_503
        || lower.contains("terms of service")
        || lower.contains("first-time colab account")
        || lower.contains("newly entitled")
        || lower.contains("capacity for this runtime may be temporarily unavailable")
}

#[must_use]
pub(crate) fn is_account_exhausted_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("allocation refused")
        || lower.contains("precondition failed")
        || lower.contains("too many active sessions")
        || lower.contains("412")
        || lower.contains("usage limit")
        || lower.contains("capacity limit")
        || lower.contains("is disabled")
        || is_colab_503_or_tos_error(msg)
}

#[cfg(test)]
mod tests {
    use super::{
        is_account_exhausted_error, is_colab_503_or_tos_error, is_target_slot_name,
        slot_matches_runner_name, strip_recovery_slot_suffix,
    };

    #[test]
    fn test_is_target_slot_name_avoids_prefix_collision_and_accepts_recovery_suffix() {
        assert!(is_target_slot_name("colab-t4-1", "colab-t4", 2));
        assert!(is_target_slot_name("COLAB-T4-2", "colab-t4", 2));
        assert!(is_target_slot_name("colab-t4-2-r84920", "colab-t4", 2));
        assert!(slot_matches_runner_name(
            "colab-t4-2-r84920",
            "colab-t4",
            2,
            2
        ));
        assert_eq!(
            strip_recovery_slot_suffix("colab-t4-2-r84920"),
            Some("colab-t4-2")
        );
        assert_eq!(strip_recovery_slot_suffix("colab-t4-2"), None);
        assert!(!is_target_slot_name("colab-t4-10", "colab-t4", 2));
        assert!(!is_target_slot_name("colab-t4-10-r84920", "colab-t4", 2));
        assert!(!is_target_slot_name("colab-t4-extra-1", "colab-t4", 2));
        assert!(is_target_slot_name("colab-t4", "colab-t4", 1));
        assert!(!is_target_slot_name("colab-t4", "colab-t4", 2));
    }

    #[test]
    fn test_colab_503_and_tos_classified_as_exhausted_for_failover() {
        let err = "colab new -s colab-rust-ci-3 failed: [colab] Backend returned HTTP 503 while allocating CPU. If this is a newly entitled or first-time Colab account, open https://colab.research.google.com/ once in a browser to accept the Colab Terms of Service.";
        assert!(is_colab_503_or_tos_error(err));
        assert!(is_account_exhausted_error(err));
    }
}
