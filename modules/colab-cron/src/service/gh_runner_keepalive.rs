//! Application Layer: 24/7 GitHub Actions Runner Keep-Alive Watchdog (`tick()` integration).
//!
//! Periodically:
//! 1. Automatically cleans expired/orphan Colab sessions and stale `offline` GitHub runners.
//! 2. Queries GitHub Actions runners for saved targets with `keep_alive = true`.
//! 3. Replenishes missing runner slots until `desired` count is reached, failing over across
//!    all enabled logged-in Colab accounts when an account hits quota (HTTP 412 / HTTP 503) or cooldown.

use crate::domain::{
    DomainError, SavedRunnerTarget, SavedRunnerTargetSummary, MAX_KEEP_ALIVE_INTERVAL_SECS,
    MIN_KEEP_ALIVE_INTERVAL_SECS, REGISTRATION_TOKEN_FRESH_TTL_SECS,
};
pub use crate::service::gh_runner_cleanup::SessionCleanupReport;
use crate::service::gh_runner_ops::GitHubRunnerSpec;
use crate::service::ColabCronService;
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const KEEPALIVE_LOCK_FILE: &str = "colab-cron-keepalive.lock";
const KEEPALIVE_LOCK_STALE_SECS: u64 = 300;

struct KeepAliveLease {
    path: Option<PathBuf>,
}

impl KeepAliveLease {
    fn try_acquire(lock_dir: Option<PathBuf>, now: u64) -> Option<Self> {
        let Some(dir) = lock_dir else {
            return Some(Self { path: None });
        };
        if let Err(e) = fs::create_dir_all(&dir) {
            eprintln!("colab-cron: warning: failed to create lock dir: {e}");
            return Some(Self { path: None });
        }
        let path = dir.join(KEEPALIVE_LOCK_FILE);
        for attempt in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    if let Err(e) = writeln!(file, "{}:{}", std::process::id(), now) {
                        eprintln!("colab-cron: warning: failed to write keepalive lock: {e}");
                    }
                    return Some(Self { path: Some(path) });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt == 0 => {
                    if is_lock_stale(&path, now) {
                        if let Err(rm_err) = fs::remove_file(&path) {
                            eprintln!(
                                "colab-cron: warning: failed to remove stale keepalive lock: {rm_err}"
                            );
                        }
                        continue;
                    }
                    return None;
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn refresh(&self, now: u64) {
        if let Some(ref path) = self.path {
            if let Err(e) = fs::write(path, format!("{}:{now}\n", std::process::id())) {
                eprintln!("colab-cron: warning: failed to refresh keepalive lock: {e}");
            }
        }
    }
}

impl Drop for KeepAliveLease {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            if let Err(e) = fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("colab-cron: warning: failed to release keepalive lock: {e}");
                }
            }
        }
    }
}

fn is_lock_stale(path: &Path, now: u64) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Some((pid_str, ts_str)) = raw.trim().split_once(':') else {
        return true;
    };
    let Ok(pid) = pid_str.parse::<u32>() else {
        return true;
    };
    #[cfg(target_os = "linux")]
    if pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
        return true;
    }
    let Ok(ts) = ts_str.parse::<u64>() else {
        return true;
    };
    now.saturating_sub(ts) >= KEEPALIVE_LOCK_STALE_SECS
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RunnerKeepAliveReport {
    pub checked_targets: usize,
    pub healed_runners: usize,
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
        let now = self.now();
        self.sync_mutate_and_persist(|state| {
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

    /// Evaluates due `keep_alive` saved runner targets:
    /// 1. Automatically cleans trash/expired Colab sessions & offline GitHub runner registrations.
    /// 2. Checks GitHub API for online workers on each due target.
    /// 3. Boots missing runners across all enabled logged-in Colab accounts (with automatic
    ///    multi-account failover on HTTP 412 / HTTP 503 / `ToS` / cooldown) until desired count is met.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn reconcile_saved_runner_targets(
        &self,
        force: bool,
    ) -> Result<RunnerKeepAliveReport, DomainError> {
        let now = self.now();
        let Some(lease) = KeepAliveLease::try_acquire(self.storage.lock_dir(), now) else {
            let mut skipped = RunnerKeepAliveReport::default();
            if force {
                skipped.errors.push(
                    "another keep-alive cycle is already in progress; retry in a few seconds"
                        .to_string(),
                );
            }
            return Ok(skipped);
        };

        let mut due_targets = self.collect_due_keepalive_targets(now, force)?;
        let mut report = RunnerKeepAliveReport::default();
        if due_targets.is_empty() {
            return Ok(report);
        }

        due_targets.sort_by_key(|t| {
            let desired = t.count.max(1);
            let online = t.last_online_count.unwrap_or(0);
            (
                t.last_checked_at.is_some(),
                online >= desired,
                online.saturating_mul(100) / desired,
                t.last_checked_at.unwrap_or(0),
            )
        });

        let clean_prefix = self.run_pre_reconcile_cleanup(&mut report);
        let account_pool = self.eligible_keepalive_accounts(now)?;
        let mut exhausted_accounts: HashSet<String> = HashSet::new();
        let mut rr_idx = 0usize;

        for target in due_targets {
            lease.refresh(self.now());
            let fresh_target = self.reload_fresh_target(target);
            if !fresh_target.keep_alive {
                continue;
            }
            report.checked_targets += 1;
            let (online_opt, healed_here, raw_msg) = self.reconcile_single_target(
                &fresh_target,
                &account_pool,
                &mut exhausted_accounts,
                &mut rr_idx,
            );
            report.healed_runners += healed_here;
            let heal_msg = if clean_prefix.is_empty() {
                raw_msg
            } else {
                format!("{clean_prefix}{raw_msg}")
            };
            if online_opt.is_none() {
                report
                    .errors
                    .push(format!("{}: {heal_msg}", fresh_target.id));
            }
            if let Err(e) =
                self.record_target_heal_status(&fresh_target.id, now, online_opt, heal_msg)
            {
                eprintln!(
                    "colab-cron: warning: failed to record keep-alive status for '{}': {e}",
                    fresh_target.id
                );
            }
        }

        Ok(report)
    }

    fn collect_due_keepalive_targets(
        &self,
        now: u64,
        force: bool,
    ) -> Result<Vec<SavedRunnerTarget>, DomainError> {
        self.sync_from_storage();
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard
            .saved_runner_targets
            .iter()
            .filter(|t| {
                t.keep_alive
                    && (force
                        || t.last_checked_at.is_none()
                        || now.saturating_sub(t.last_checked_at.unwrap_or(0))
                            >= t.check_interval_secs.max(MIN_KEEP_ALIVE_INTERVAL_SECS))
            })
            .cloned()
            .collect())
    }

    fn run_pre_reconcile_cleanup(&self, report: &mut RunnerKeepAliveReport) -> String {
        match self.cleanup_all_colab_sessions(true) {
            Ok(clean) => {
                report.orphans_reclaimed = clean.orphans_reclaimed;
                report.offline_named_reclaimed = clean.offline_named_reclaimed;
                report.github_offline_removed = clean.github_offline_removed;
                report.errors.extend(clean.errors);
                let colab_cleaned = clean.orphans_reclaimed + clean.offline_named_reclaimed;
                if colab_cleaned > 0 || clean.github_offline_removed > 0 {
                    return format!(
                        "Cleaned {colab_cleaned} Colab / {} GitHub offline; ",
                        clean.github_offline_removed
                    );
                }
            }
            Err(e) => report.errors.push(format!("auto-cleanup: {e}")),
        }
        String::new()
    }

    fn reload_fresh_target(&self, fallback: SavedRunnerTarget) -> SavedRunnerTarget {
        self.sync_from_storage();
        self.state
            .read()
            .ok()
            .and_then(|g| {
                g.saved_runner_targets
                    .iter()
                    .find(|t| t.id == fallback.id)
                    .cloned()
            })
            .unwrap_or(fallback)
    }

    fn eligible_keepalive_accounts(&self, now: u64) -> Result<Vec<String>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        let mut fresh: Vec<(bool, usize, usize, String)> = Vec::new();
        let mut cooled: Vec<String> = Vec::new();
        for (idx, a) in guard.colab_accounts.iter().enumerate() {
            if !a.enabled
                || a.access_token
                    .as_deref()
                    .is_none_or(|t| t.trim().is_empty())
            {
                continue;
            }
            if a.cooldown_until.is_none_or(|until| until <= now) {
                let is_full = !a.effective_session_policy().can_provision_more;
                fresh.push((
                    is_full,
                    a.active_runtime_names.len(),
                    idx,
                    a.id.as_str().to_string(),
                ));
            } else {
                cooled.push(a.id.as_str().to_string());
            }
        }
        fresh.sort_by_key(|(is_full, active, idx, _)| (*is_full, *active, *idx));
        let mut out: Vec<String> = fresh.into_iter().map(|(_, _, _, id)| id).collect();
        out.extend(cooled);
        Ok(out)
    }

    fn reconcile_single_target(
        &self,
        target: &SavedRunnerTarget,
        account_pool: &[String],
        exhausted_accounts: &mut HashSet<String>,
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

        let mut missing_slots = Vec::with_capacity(desired.saturating_sub(matching_online));
        for slot in 0..desired {
            if matching_online + missing_slots.len() >= desired {
                break;
            }
            let candidate_name = format!("{}-{}", target.runner_name, slot + 1);
            let slot_already_online = online_names.iter().any(|n| {
                n.eq_ignore_ascii_case(&candidate_name)
                    || (desired == 1 && n.eq_ignore_ascii_case(&target.runner_name))
            });
            if !slot_already_online {
                missing_slots.push(candidate_name);
            }
        }

        let (healed, last_err) =
            if missing_slots.len() > 1 && account_pool.len() > 1 && target.account_id.is_none() {
                self.boot_missing_slots_parallel(
                    target,
                    &missing_slots,
                    account_pool,
                    exhausted_accounts,
                    rr_idx,
                )
            } else {
                let mut h = 0usize;
                let mut err_opt: Option<String> = None;
                for candidate_name in &missing_slots {
                    match self.boot_slot_with_failover(
                        target,
                        candidate_name,
                        account_pool,
                        exhausted_accounts,
                        rr_idx,
                    ) {
                        Ok(()) => h += 1,
                        Err(err) => err_opt = Some(err),
                    }
                }
                (h, err_opt)
            };

        let msg = if let Some(err) = last_err {
            let concise = summarize_keepalive_boot_error(&err);
            format!(
                "Healed {healed} runner(s) ({matching_online}/{desired} online); last error: {concise}"
            )
        } else {
            format!(
                "Auto-healed {healed} missing runner(s) ({matching_online}/{desired} were online)"
            )
        };
        (Some(matching_online), healed, msg)
    }

    fn boot_missing_slots_parallel(
        &self,
        target: &SavedRunnerTarget,
        missing_slots: &[String],
        account_pool: &[String],
        exhausted_accounts: &mut HashSet<String>,
        rr_idx: &mut usize,
    ) -> (usize, Option<String>) {
        let shared_exhausted = Mutex::new(exhausted_accounts.clone());
        let base_rr = *rr_idx;
        let outcomes: Vec<Result<(), String>> = std::thread::scope(|s| {
            let handles: Vec<_> = missing_slots
                .iter()
                .enumerate()
                .map(|(offset, candidate_name)| {
                    let start_idx = base_rr.wrapping_add(offset);
                    let exhausted_ref = &shared_exhausted;
                    s.spawn(move || {
                        self.boot_slot_with_shared_failover(
                            target,
                            candidate_name,
                            account_pool,
                            exhausted_ref,
                            start_idx,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("runner boot worker thread panicked".into()))
                })
                .collect()
        });
        *rr_idx = base_rr.wrapping_add(missing_slots.len());
        if let Ok(guard) = shared_exhausted.lock() {
            exhausted_accounts.extend(guard.iter().cloned());
        }
        let mut healed = 0usize;
        let mut last_err: Option<String> = None;
        for outcome in outcomes {
            match outcome {
                Ok(()) => healed += 1,
                Err(err) => last_err = Some(err),
            }
        }
        (healed, last_err)
    }

    fn boot_slot_with_failover(
        &self,
        target: &SavedRunnerTarget,
        candidate_name: &str,
        account_pool: &[String],
        exhausted_accounts: &mut HashSet<String>,
        rr_idx: &mut usize,
    ) -> Result<(), String> {
        let candidates: Vec<Option<String>> = if let Some(ref pinned) = target.account_id {
            vec![Some(pinned.clone())]
        } else if account_pool.is_empty() {
            vec![None]
        } else {
            let len = account_pool.len();
            let start = *rr_idx % len;
            (0..len)
                .map(|offset| &account_pool[(start + offset) % len])
                .filter(|acct| !exhausted_accounts.contains(*acct))
                .map(|acct| Some(acct.clone()))
                .collect()
        };

        if candidates.is_empty() {
            return Err("all enabled Colab accounts are full or in cooldown".to_string());
        }

        let mut last_err = String::from("no eligible Colab account available");
        for assigned_acct in candidates {
            *rr_idx = rr_idx.wrapping_add(1);
            let spec = GitHubRunnerSpec {
                repo_full_name: target.repo_full_name.clone(),
                runner_name: candidate_name.to_string(),
                labels: target.labels.clone(),
                ephemeral: target.ephemeral,
                gpu: target.gpu.clone(),
                account_id: assigned_acct.clone(),
                github_secret_name: target.github_secret_name.clone(),
                registration_token: None,
            };
            match self.launch_github_runner_on_colab(&spec, true) {
                Ok(res) if res.dispatched_task_id.is_some() => return Ok(()),
                Ok(res) => {
                    if is_account_exhausted_error(&res.status_message) {
                        if let Some(acct_id) = assigned_acct {
                            exhausted_accounts.insert(acct_id);
                        }
                    }
                    last_err = res.status_message;
                }
                Err(e) => {
                    let msg = e.to_string();
                    if is_account_exhausted_error(&msg) {
                        if let Some(acct_id) = assigned_acct {
                            exhausted_accounts.insert(acct_id);
                        }
                    }
                    last_err = msg;
                }
            }
        }
        Err(last_err)
    }

    fn boot_slot_with_shared_failover(
        &self,
        target: &SavedRunnerTarget,
        candidate_name: &str,
        account_pool: &[String],
        exhausted_accounts: &Mutex<HashSet<String>>,
        start_idx: usize,
    ) -> Result<(), String> {
        let len = account_pool.len();
        if len == 0 {
            return Err("no eligible Colab account available".to_string());
        }
        let start = start_idx % len;
        let mut last_err = String::from("all enabled Colab accounts are full or in cooldown");
        for offset in 0..len {
            let acct_id = &account_pool[(start + offset) % len];
            let is_exhausted = exhausted_accounts
                .lock()
                .is_ok_and(|guard| guard.contains(acct_id));
            if is_exhausted {
                continue;
            }
            let spec = GitHubRunnerSpec {
                repo_full_name: target.repo_full_name.clone(),
                runner_name: candidate_name.to_string(),
                labels: target.labels.clone(),
                ephemeral: target.ephemeral,
                gpu: target.gpu.clone(),
                account_id: Some(acct_id.clone()),
                github_secret_name: target.github_secret_name.clone(),
                registration_token: None,
            };
            match self.launch_github_runner_on_colab(&spec, true) {
                Ok(res) if res.dispatched_task_id.is_some() => return Ok(()),
                Ok(res) => {
                    if is_account_exhausted_error(&res.status_message) {
                        if let Ok(mut guard) = exhausted_accounts.lock() {
                            guard.insert(acct_id.clone());
                        }
                    }
                    last_err = res.status_message;
                }
                Err(e) => {
                    let msg = e.to_string();
                    if is_account_exhausted_error(&msg) {
                        if let Ok(mut guard) = exhausted_accounts.lock() {
                            guard.insert(acct_id.clone());
                        }
                    }
                    last_err = msg;
                }
            }
        }
        Err(last_err)
    }

    fn record_target_heal_status(
        &self,
        target_id: &str,
        checked_at: u64,
        online_count: Option<usize>,
        message: String,
    ) -> Result<(), DomainError> {
        self.sync_mutate_and_persist(|state| {
            if let Some(t) = state
                .saved_runner_targets
                .iter_mut()
                .find(|t| t.id == target_id)
            {
                t.last_checked_at = Some(checked_at);
                if let Some(c) = online_count {
                    t.last_online_count = Some(c);
                    if t.registration_token.is_some()
                        && checked_at.saturating_sub(t.updated_at)
                            >= REGISTRATION_TOKEN_FRESH_TTL_SECS
                    {
                        t.registration_token = None;
                    }
                }
                t.last_heal_message = Some(message);
                return Ok(((), true));
            }
            Ok(((), false))
        })
    }
}

fn summarize_keepalive_boot_error(raw: &str) -> String {
    if is_colab_503_or_tos_error(raw) {
        return "Colab backend HTTP 503 / Terms of Service check needed across accounts — placed on cooldown & will auto-retry".to_string();
    }
    if is_account_exhausted_error(raw)
        || raw
            .to_ascii_lowercase()
            .contains("all enabled colab accounts are full")
    {
        return "Colab VM capacity reached across accounts (HTTP 412 Allocation refused) — will auto-retry".to_string();
    }
    let unwrapped = raw
        .find("Headless Colab boot skipped (")
        .and_then(|start| {
            let after = &raw[start + "Headless Colab boot skipped (".len()..];
            after
                .find("). Registration token ready")
                .map(|end| &after[..end])
        })
        .unwrap_or(raw);
    let cleaned = crate::transport::colab_cli_auth::clean_colab_cli_error_detail(unwrapped);
    cleaned
        .strip_prefix("Dispatch failure: ")
        .unwrap_or(&cleaned)
        .trim()
        .to_string()
}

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

pub(crate) fn is_target_slot_name(online_name: &str, base_name: &str, desired: usize) -> bool {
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

#[cfg(test)]
mod tests {
    use super::{is_account_exhausted_error, is_colab_503_or_tos_error, is_target_slot_name};

    #[test]
    fn test_is_target_slot_name_avoids_prefix_collision() {
        assert!(is_target_slot_name("colab-t4-1", "colab-t4", 2));
        assert!(is_target_slot_name("COLAB-T4-2", "colab-t4", 2));
        assert!(!is_target_slot_name("colab-t4-10", "colab-t4", 2));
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
