//! Multi-Runner Host-VM Multiplexing (`<= 4` isolated CPU GitHub Actions runners per live Colab VM).
//!
//! Google Colab's `/tun/m/assign` enforces a strict physical VM allocation cap per account (`1` VM on
//! Free accounts, `2` VMs on Pay-As-You-Go / Pro accounts), even though each standard CPU VM provides
//! 2 vCPUs, ~12.7 GiB RAM, and ~106 GB free SSD while `ColabSessionPolicy` permits up to 4–5 CPU
//! runner sessions per account. Once all fresh accounts have allocated their physical Colab VMs and
//! hit HTTP `412` on `colab new`, this module multiplexes additional CPU runner slots onto the
//! least-loaded live CPU VM via `colab exec -s <host_session>` (each isolated under
//! `/content/actions-runner/<runner_name>`), tracked in `<home_dir>/.hosted_runners.json`.

use crate::domain::{ColabAccount, DomainError, GpuType};
use crate::transport::colab_cli_auth::{
    ensure_default_colab_cli_base_dir, prepare_account_cli_auth, write_secret_file_0600,
};
use crate::transport::colab_cli_exec::{
    find_colab_cli_bin, is_session_recently_booted, lock_account_cli, prune_session_from_config,
    record_session_boot_marker, run_colab_exec, sanitize_slug, write_live_sessions_snapshot,
};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const MAX_CPU_RUNNERS_PER_COLAB_VM: usize = 4;
const HOSTED_RUNNERS_FILE: &str = ".hosted_runners.json";

pub(crate) fn read_cpu_host_sessions(sessions_file: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(sessions_file) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let Some(map) = val
        .get("sessions")
        .and_then(Value::as_object)
        .or_else(|| val.as_object())
    else {
        return Vec::new();
    };
    let mut hosts = Vec::with_capacity(map.len());
    for (name, entry) in map {
        let has_ep = entry
            .get("endpoint")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !has_ep {
            continue;
        }
        let accel = entry
            .get("accelerator")
            .and_then(Value::as_str)
            .map_or("NONE", str::trim);
        let variant = entry
            .get("variant")
            .and_then(Value::as_str)
            .map_or("DEFAULT", str::trim);
        let is_cpu = (accel.is_empty() || accel.eq_ignore_ascii_case("NONE"))
            && (variant.is_empty() || variant.eq_ignore_ascii_case("DEFAULT") || variant == "0");
        if is_cpu {
            hosts.push(name.clone());
        }
    }
    hosts.sort();
    hosts
}

fn read_all_host_session_keys(sessions_file: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(sessions_file) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let Some(map) = val
        .get("sessions")
        .and_then(Value::as_object)
        .or_else(|| val.as_object())
    else {
        return Vec::new();
    };
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    keys
}

pub(crate) fn load_hosted_runners_map(
    home_dir: &Path,
    live_hosts: &[String],
) -> HashMap<String, Vec<String>> {
    let path = home_dir.join(HOSTED_RUNNERS_FILE);
    let mut raw_map: HashMap<String, Vec<String>> = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let mut normalized = HashMap::with_capacity(live_hosts.len());
    for host in live_hosts {
        let existing = raw_map
            .remove(host)
            .or_else(|| {
                let found_key = raw_map
                    .keys()
                    .find(|k| k.eq_ignore_ascii_case(host))
                    .cloned();
                found_key.and_then(|k| raw_map.remove(&k))
            })
            .unwrap_or_else(|| vec![host.clone()]);
        let mut deduped = Vec::with_capacity(existing.len().max(1));
        for item in existing {
            let trimmed = item.trim();
            if !trimmed.is_empty()
                && !deduped
                    .iter()
                    .any(|cur: &String| cur.eq_ignore_ascii_case(trimmed))
            {
                deduped.push(trimmed.to_string());
            }
        }
        normalized.insert(host.clone(), deduped);
    }
    normalized
}

pub(crate) fn save_hosted_runners_map(home_dir: &Path, map: &HashMap<String, Vec<String>>) {
    let path = home_dir.join(HOSTED_RUNNERS_FILE);
    if let Ok(bytes) = serde_json::to_vec_pretty(map) {
        if let Err(e) = write_secret_file_0600(&path, &bytes) {
            eprintln!(
                "colab-cron: warning: failed to write '{}': {e}",
                path.display()
            );
        }
    }
}

pub(crate) fn prune_host_or_guest_from_hosted_map(home_dir: &Path, session_or_runner: &str) {
    let path = home_dir.join(HOSTED_RUNNERS_FILE);
    let Ok(raw) = fs::read_to_string(&path) else {
        return;
    };
    let Ok(mut map) = serde_json::from_str::<HashMap<String, Vec<String>>>(&raw) else {
        return;
    };
    let mut changed = false;
    let matching_host = map
        .keys()
        .find(|k| k.eq_ignore_ascii_case(session_or_runner))
        .cloned();
    if let Some(host_key) = matching_host {
        if let Some(guests) = map.remove(&host_key) {
            for g in guests {
                let g_slug = sanitize_slug(&g, "");
                if !g_slug.is_empty() {
                    let _ = fs::remove_file(home_dir.join(format!(".booted_{g_slug}")));
                }
            }
            changed = true;
        }
    }
    for list in map.values_mut() {
        let before = list.len();
        list.retain(|g| !g.eq_ignore_ascii_case(session_or_runner));
        if list.len() != before {
            changed = true;
        }
    }
    if changed {
        save_hosted_runners_map(home_dir, &map);
    }
}

pub(crate) fn expand_surviving_with_hosted_runners(
    home_dir: &Path,
    surviving_hosts: &[String],
    extra_orphans: &[String],
) -> Vec<String> {
    let hosted_map = load_hosted_runners_map(home_dir, surviving_hosts);
    save_hosted_runners_map(home_dir, &hosted_map);
    let mut out = Vec::with_capacity(surviving_hosts.len() * 2 + extra_orphans.len());
    let mut push_unique = |label: &str| {
        let trimmed = label.trim();
        if !trimmed.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
    };
    for host in surviving_hosts {
        if let Some(runners) = hosted_map.get(host) {
            if runners.is_empty() {
                push_unique(host);
            } else {
                for r in runners {
                    push_unique(r);
                }
            }
        } else {
            push_unique(host);
        }
    }
    for orph in extra_orphans {
        push_unique(orph);
    }
    out
}

/// Evaluates whether a named Colab VM `host_name` has at least one active (`online` or within boot
/// grace) hosted runner, pruning stale offline guest entries when `prune_offline_named` is true.
pub(crate) fn reconcile_hosted_runners_for_cleanup(
    home_dir: &Path,
    all_live_hosts: &[String],
    host_name: &str,
    protected_online_names: &[String],
    prune_offline_named: bool,
    grace_secs: u64,
) -> (bool, Vec<String>) {
    let mut hosted_map = load_hosted_runners_map(home_dir, all_live_hosts);
    let runners = hosted_map
        .get(host_name)
        .cloned()
        .unwrap_or_else(|| vec![host_name.to_string()]);
    if !prune_offline_named {
        return (true, runners);
    }
    let is_runner_active = |r: &str| {
        protected_online_names
            .iter()
            .any(|p| p.eq_ignore_ascii_case(r))
            || is_session_recently_booted(home_dir, r, grace_secs)
    };
    let active_runners: Vec<String> = runners
        .into_iter()
        .filter(|r| is_runner_active(r))
        .collect();
    if active_runners.is_empty() {
        hosted_map.remove(host_name);
        save_hosted_runners_map(home_dir, &hosted_map);
        (false, Vec::new())
    } else {
        hosted_map.insert(host_name.to_string(), active_runners.clone());
        save_hosted_runners_map(home_dir, &hosted_map);
        (true, active_runners)
    }
}

/// Default-binary wrapper around [`execute_shared_runner_via_colab_cli_with_bin`].
///
/// # Errors
/// Returns `DomainError` if `colab` CLI is missing or credential preparation fails.
pub fn execute_shared_runner_via_colab_cli(
    account: &ColabAccount,
    guest_runner_name: &str,
    gpu: &GpuType,
    python_script: &str,
    oauth_client: Option<(&str, &str)>,
) -> Result<Option<String>, DomainError> {
    if !gpu.is_cpu() {
        return Ok(None);
    }
    let bin = find_colab_cli_bin().ok_or_else(|| {
        DomainError::Dispatch(
            "google-colab-cli ('colab') not found in PATH or ~/.local/bin/colab".to_string(),
        )
    })?;
    let base_dir = ensure_default_colab_cli_base_dir()?;
    execute_shared_runner_via_colab_cli_with_bin(
        &bin,
        &base_dir,
        account,
        guest_runner_name,
        gpu,
        python_script,
        oauth_client,
    )
}

/// Multiplexes `guest_runner_name` onto the least-loaded existing live CPU Colab VM of `account`
/// (`< MAX_CPU_RUNNERS_PER_COLAB_VM` runners) via `colab exec`, returning `Ok(None)` when `account`
/// has no eligible live CPU VM with free runner slots.
///
/// # Errors
/// Returns `DomainError` if credential setup fails or `colab exec` times out.
pub fn execute_shared_runner_via_colab_cli_with_bin(
    bin: &Path,
    base_dir: &Path,
    account: &ColabAccount,
    guest_runner_name: &str,
    gpu: &GpuType,
    python_script: &str,
    oauth_client: Option<(&str, &str)>,
) -> Result<Option<String>, DomainError> {
    if !gpu.is_cpu() {
        return Ok(None);
    }
    let acct_lock = lock_account_cli(account.id.as_str());
    let _acct_guard = acct_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let acct_slug = sanitize_slug(account.id.as_str(), "default");
    let pre_sessions_file = base_dir.join(&acct_slug).join("sessions.json");
    let cpu_hosts = read_cpu_host_sessions(&pre_sessions_file);
    if cpu_hosts.is_empty() {
        return Ok(None);
    }

    let auth = prepare_account_cli_auth(base_dir, account, oauth_client)?;
    let sessions_file = auth.home_dir.join("sessions.json");
    let sessions_arg = sessions_file.to_string_lossy().to_string();
    let all_hosts = read_all_host_session_keys(&sessions_file);
    let mut hosted_map = load_hosted_runners_map(&auth.home_dir, &all_hosts);

    let mut candidates: Vec<(bool, usize, String)> = Vec::new();
    for host in &cpu_hosts {
        let list = hosted_map
            .get(host)
            .cloned()
            .unwrap_or_else(|| vec![host.clone()]);
        let already_here = list
            .iter()
            .any(|r| r.eq_ignore_ascii_case(guest_runner_name));
        if already_here || list.len() < MAX_CPU_RUNNERS_PER_COLAB_VM {
            candidates.push((!already_here, list.len(), host.clone()));
        }
    }
    candidates.sort();
    if candidates.is_empty() {
        return Ok(None);
    }

    let guest_slug = sanitize_slug(guest_runner_name, "gh-runner");
    let boot_path = auth.home_dir.join(format!(
        "boot_{}_{}.py",
        guest_slug,
        uuid::Uuid::new_v4().simple()
    ));
    write_secret_file_0600(&boot_path, python_script.as_bytes())?;
    let boot_arg = boot_path.to_string_lossy().to_string();

    let marker_path = auth.home_dir.join(format!(".booted_{guest_slug}"));
    let prev_marker = fs::read_to_string(&marker_path).ok();
    record_session_boot_marker(&auth.home_dir, &guest_slug);

    let mut exec_outcome: Result<Option<String>, DomainError> = Ok(None);
    for (_, _, host_slug) in candidates {
        match run_colab_exec(bin, &auth, &sessions_arg, &host_slug, &boot_arg) {
            Ok(out) => {
                let entry = hosted_map
                    .entry(host_slug.clone())
                    .or_insert_with(|| vec![host_slug.clone()]);
                if !entry
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(guest_runner_name))
                {
                    entry.push(guest_runner_name.to_string());
                }
                save_hosted_runners_map(&auth.home_dir, &hosted_map);
                record_session_boot_marker(&auth.home_dir, &guest_slug);
                let live_hosts_now = read_all_host_session_keys(&sessions_file);
                let expanded =
                    expand_surviving_with_hosted_runners(&auth.home_dir, &live_hosts_now, &[]);
                write_live_sessions_snapshot(&auth.home_dir, &expanded);
                exec_outcome = Ok(Some(format!("shared:{host_slug}:{out}")));
                break;
            }
            Err(err)
                if matches!(
                    &err,
                    DomainError::Dispatch(msg) if msg.contains("timed out after ")
                ) =>
            {
                exec_outcome = Err(err);
                break;
            }
            Err(_dead_host_err) => {
                prune_session_from_config(&sessions_file, &host_slug);
                hosted_map.remove(&host_slug);
                save_hosted_runners_map(&auth.home_dir, &hosted_map);
                let live_hosts_now = read_all_host_session_keys(&sessions_file);
                let expanded =
                    expand_surviving_with_hosted_runners(&auth.home_dir, &live_hosts_now, &[]);
                write_live_sessions_snapshot(&auth.home_dir, &expanded);
            }
        }
    }

    if !matches!(exec_outcome, Ok(Some(_))) {
        if let Some(prev) = prev_marker {
            let _ = fs::write(&marker_path, prev);
        } else {
            let _ = fs::remove_file(&marker_path);
        }
    }
    let _ = fs::remove_file(&boot_path);
    exec_outcome
}
