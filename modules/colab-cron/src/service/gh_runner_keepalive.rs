//! Application Layer: 24/7 GitHub Actions Runner Keep-Alive Watchdog (`tick()` integration).
//!
//! Periodically cleans expired/orphan Colab sessions and stale `offline` GitHub runners, queries
//! GitHub Actions runners for saved targets with `keep_alive = true`, and replenishes missing
//! runner slots across all enabled logged-in Colab accounts (failing over past HTTP 412 / 503).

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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const KEEPALIVE_LOCK_FILE: &str = "colab-cron-keepalive.lock";
const KEEPALIVE_LOCK_STALE_SECS: u64 = 300;
const MAX_PARALLEL_RUNNER_BOOTS: usize = 4;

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
                        let _ = fs::remove_file(&path);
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

    /// Evaluates due `keep_alive` saved runner targets, cleaning stale sessions first and
    /// replenishing missing runners across all enabled logged-in Colab accounts.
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
        let (account_pool, has_cooled_accounts) = self.eligible_keepalive_accounts(now, force)?;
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
                has_cooled_accounts,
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

    fn eligible_keepalive_accounts(
        &self,
        now: u64,
        force: bool,
    ) -> Result<(Vec<String>, bool), DomainError> {
        self.sync_from_storage();
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        let mut fresh: Vec<(bool, usize, usize, String)> = Vec::new();
        let mut cooled: Vec<(u64, usize, usize, String)> = Vec::new();
        for (idx, a) in guard.colab_accounts.iter().enumerate() {
            if !a.enabled
                || a.access_token
                    .as_deref()
                    .is_none_or(|t| t.trim().is_empty())
            {
                continue;
            }
            let active_len = self.effective_account_runtime_names(a).len();
            if let Some(until) = a.cooldown_until.filter(|u| *u > now) {
                cooled.push((until, active_len, idx, a.id.as_str().to_string()));
            } else {
                let is_full = active_len >= a.effective_session_policy().max_sessions as usize;
                fresh.push((is_full, active_len, idx, a.id.as_str().to_string()));
            }
        }
        fresh.sort_by_key(|(is_full, active, idx, _)| (*is_full, *active, *idx));
        cooled.sort_by_key(|(until, active, idx, _)| (*until, *active, *idx));
        let has_cooled = !cooled.is_empty();
        if !fresh.is_empty() {
            return Ok((
                fresh.into_iter().map(|(_, _, _, id)| id).collect(),
                has_cooled,
            ));
        }
        if force && has_cooled {
            return Ok((
                cooled.into_iter().map(|(_, _, _, id)| id).collect(),
                has_cooled,
            ));
        }
        Ok((Vec::new(), has_cooled))
    }

    fn build_target_account_pool(
        account_pool: &[String],
        preferred_account_id: Option<&str>,
    ) -> Vec<String> {
        let Some(pref) = preferred_account_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return account_pool.to_vec();
        };
        let mut out = Vec::with_capacity(account_pool.len() + 1);
        if account_pool.iter().any(|id| id == pref) {
            out.push(pref.to_string());
        }
        for id in account_pool {
            if !out.iter().any(|existing| existing == id) {
                out.push(id.clone());
            }
        }
        out
    }

    fn reconcile_single_target(
        &self,
        target: &SavedRunnerTarget,
        account_pool: &[String],
        has_cooled_accounts: bool,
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

        let target_pool =
            Self::build_target_account_pool(account_pool, target.account_id.as_deref());
        if target_pool.is_empty() && has_cooled_accounts {
            return (
                Some(matching_online),
                0,
                format!(
                    "Healed 0 runner(s) ({matching_online}/{desired} online); last error: Colab VM capacity reached across accounts (HTTP 412 Allocation refused) — will auto-retry"
                ),
            );
        }

        let start_at_zero = target
            .account_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|p| target_pool.first().is_some_and(|first| first == p));
        let mut local_rr = if start_at_zero { 0 } else { *rr_idx };

        let (healed, last_err) = if missing_slots.len() > 1 && target_pool.len() > 1 {
            self.boot_missing_slots_parallel(
                target,
                &missing_slots,
                &target_pool,
                exhausted_accounts,
                &mut local_rr,
            )
        } else {
            let mut h = 0usize;
            let mut err_opt: Option<String> = None;
            for candidate_name in &missing_slots {
                match self.boot_slot_with_failover(
                    target,
                    candidate_name,
                    &target_pool,
                    exhausted_accounts,
                    &mut local_rr,
                ) {
                    Ok(()) => h += 1,
                    Err(err) => err_opt = Some(err),
                }
            }
            (h, err_opt)
        };
        if !start_at_zero {
            *rr_idx = local_rr;
        }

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
        let next_slot = AtomicUsize::new(0);
        let worker_count = missing_slots
            .len()
            .min(account_pool.len())
            .clamp(1, MAX_PARALLEL_RUNNER_BOOTS);

        let worker_results: Vec<(usize, Option<String>)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..worker_count)
                .map(|_| {
                    let exhausted_ref = &shared_exhausted;
                    let queue_ref = &next_slot;
                    s.spawn(move || {
                        let mut local_healed = 0usize;
                        let mut local_err: Option<String> = None;
                        loop {
                            let idx = queue_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= missing_slots.len() {
                                break;
                            }
                            match self.boot_slot_with_shared_failover(
                                target,
                                &missing_slots[idx],
                                account_pool,
                                exhausted_ref,
                                base_rr.wrapping_add(idx),
                            ) {
                                Ok(()) => local_healed += 1,
                                Err(err) => local_err = Some(err),
                            }
                        }
                        (local_healed, local_err)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| (0, Some("runner boot worker thread panicked".into())))
                })
                .collect()
        });

        *rr_idx = base_rr.wrapping_add(missing_slots.len());
        if let Ok(guard) = shared_exhausted.lock() {
            exhausted_accounts.extend(guard.iter().cloned());
        }
        let mut healed = 0usize;
        let mut last_err: Option<String> = None;
        for (h, err_opt) in worker_results {
            healed += h;
            if let Some(err) = err_opt {
                last_err = Some(err);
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
        let candidates: Vec<Option<String>> = if account_pool.is_empty() {
            vec![target.account_id.clone()]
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
            match self.try_launch_keepalive_slot(target, candidate_name, assigned_acct.clone()) {
                Ok(()) => return Ok(()),
                Err(msg) => {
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
            if exhausted_accounts
                .lock()
                .is_ok_and(|guard| guard.contains(acct_id))
            {
                continue;
            }
            match self.try_launch_keepalive_slot(target, candidate_name, Some(acct_id.clone())) {
                Ok(()) => return Ok(()),
                Err(msg) => {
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

    fn try_launch_keepalive_slot(
        &self,
        target: &SavedRunnerTarget,
        candidate_name: &str,
        account_id: Option<String>,
    ) -> Result<(), String> {
        let spec = GitHubRunnerSpec {
            repo_full_name: target.repo_full_name.clone(),
            runner_name: candidate_name.to_string(),
            labels: target.labels.clone(),
            ephemeral: target.ephemeral,
            gpu: target.gpu.clone(),
            account_id,
            github_secret_name: target.github_secret_name.clone(),
            registration_token: None,
        };
        match self.launch_github_runner_for_exact_account(&spec, true) {
            Ok(res) if res.dispatched_task_id.is_some() => Ok(()),
            Ok(res) => Err(res.status_message),
            Err(e) => Err(e.to_string()),
        }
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
