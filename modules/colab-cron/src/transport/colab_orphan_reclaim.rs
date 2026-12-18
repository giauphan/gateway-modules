//! Automatic Reclaimer for Untracked (`[?]`) Orphan & Offline Google Colab Sessions (`v1.18.4+`).
//!
//! In `v1.18.4+`, production session discovery & cleanup (`cleanup_account_colab_sessions` /
//! `cleanup_account_colab_sessions_native_in`) queries Google Colab's `/tun/m/assignments?authuser=0`
//! directly in native Rust (`ureq`, **zero** Python `colab sessions` subprocesses!) and correlates
//! remote endpoints against local `sessions.json`, eliminating ~100% CPU spikes on multi-account
//! sweeps while preserving `cleanup_account_colab_sessions_in` for CLI-mock integration tests.

use crate::domain::{ColabAccount, DomainError};
use crate::transport::colab_cli_auth::{
    clean_colab_cli_error_detail, configure_colab_command, prepare_account_cli_auth, AccountCliAuth,
};
use crate::transport::colab_cli_exec::sanitize_slug;
use crate::transport::colab_hosted_runners::{
    expand_surviving_with_hosted_runners, reconcile_hosted_runners_for_cleanup,
};
use crate::transport::colab_session_keepalive::{
    build_keepalive_agent, fetch_assignments_with_refresh, read_local_tracked_sessions,
};
pub use crate::transport::colab_token_refresh::refresh_oauth_token_at;
pub(crate) use crate::transport::colab_token_refresh::{
    read_fresh_access_token, try_refresh_token_json,
};
use crate::transport::process_runner::{run_command_with_timeout, DEFAULT_COLAB_SESSIONS_TIMEOUT};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub(crate) const COLAB_WEB_DOMAIN: &str = "https://colab.research.google.com";
const SESSION_BOOT_GRACE_SECS: u64 = 120;

/// Parsed entry from Colab session discovery: `(session_name_if_named, endpoint_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedColabSession {
    pub name: Option<String>,
    pub endpoint: String,
}

/// Parses all session entries (`[?] <endpoint>` and `[<name>] <endpoint>`) from `colab sessions`.
#[must_use]
pub fn parse_colab_sessions_output(stdout: &str) -> Vec<ParsedColabSession> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('[') else {
            continue;
        };
        let Some((label, after_bracket)) = rest.split_once(']') else {
            continue;
        };
        let Some(ep) = after_bracket.split_whitespace().next() else {
            continue;
        };
        let clean_ep = ep.trim();
        if clean_ep.is_empty()
            || clean_ep.len() > 128
            || !clean_ep
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            continue;
        }
        let clean_label = label.trim();
        let name = if clean_label == "?" || clean_label.is_empty() {
            None
        } else {
            Some(clean_label.to_string())
        };
        out.push(ParsedColabSession {
            name,
            endpoint: clean_ep.to_string(),
        });
    }
    out
}

/// Parses orphan (`[?] <endpoint>`) Colab session endpoint IDs from `colab sessions` output.
/// Named runner sessions (`[colab-cpu-worker-1] ...`) are never included.
#[must_use]
pub fn parse_orphan_endpoints_from_sessions_output(stdout: &str) -> Vec<String> {
    parse_colab_sessions_output(stdout)
        .into_iter()
        .filter(|s| s.name.is_none())
        .map(|s| s.endpoint)
        .collect()
}

/// Calls Google Colab's `/tun/m/unassign/<endpoint>` (`GET` XSRF token -> `POST` unassign)
/// using the account's OAuth bearer token to release an orphan `[?]` VM slot.
///
/// # Errors
/// Returns `DomainError::Dispatch` if either HTTP request fails or the XSRF token is missing.
pub fn unassign_colab_endpoint_at(
    colab_domain: &str,
    access_token: &str,
    endpoint: &str,
) -> Result<(), DomainError> {
    let base = colab_domain.trim_end_matches('/');
    let url = format!("{base}/tun/m/unassign/{endpoint}?authuser=0");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .timeout_connect(Some(Duration::from_secs(5)))
        .build()
        .into();
    let auth_header = format!("Bearer {}", access_token.trim());
    let mut get_resp = agent
        .get(&url)
        .header("authorization", &auth_header)
        .header("accept", "application/json")
        .header("x-colab-client-agent", "colab-cli")
        .call()
        .map_err(|e| DomainError::Dispatch(format!("GET unassign {endpoint} failed: {e}")))?;
    let raw_body = get_resp
        .body_mut()
        .read_to_string()
        .map_err(|e| DomainError::Dispatch(format!("read unassign XSRF body failed: {e}")))?;
    let json_body = raw_body
        .trim_start()
        .strip_prefix(")]}'")
        .unwrap_or(&raw_body)
        .trim();
    let parsed: serde_json::Value = serde_json::from_str(json_body)
        .map_err(|e| DomainError::Dispatch(format!("parse unassign XSRF JSON failed: {e}")))?;
    let xsrf_token = parsed
        .get("token")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DomainError::Dispatch("missing XSRF token in unassign response".into()))?;

    agent
        .post(&url)
        .header("authorization", &auth_header)
        .header("accept", "application/json")
        .header("x-colab-client-agent", "colab-cli")
        .header("x-goog-colab-token", xsrf_token)
        .send_empty()
        .map_err(|e| DomainError::Dispatch(format!("POST unassign {endpoint} failed: {e}")))?;
    Ok(())
}

#[must_use]
pub(crate) fn is_allocation_refused_error(err: &DomainError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("412")
        || msg.contains("precondition failed")
        || msg.contains("allocation refused")
        || msg.contains("too many")
        || (msg.contains("503")
            && (msg.contains("allocating") || msg.contains("temporarily unavailable")))
}

fn is_default_scratch_colab_session(name: Option<&str>, home_dir: &Path) -> bool {
    name.is_some_and(|n| n.eq_ignore_ascii_case("colab"))
        && !crate::transport::colab_cli_exec::is_session_recently_booted(
            home_dir,
            "colab",
            SESSION_BOOT_GRACE_SECS,
        )
}

fn run_colab_sessions_list(
    bin: &Path,
    auth: &AccountCliAuth,
    sessions_arg: &str,
) -> Result<Vec<ParsedColabSession>, DomainError> {
    let mut sessions_cmd = Command::new(bin);
    configure_colab_command(&mut sessions_cmd, auth, sessions_arg);
    sessions_cmd.arg("sessions");
    let out = run_command_with_timeout(
        &mut sessions_cmd,
        DEFAULT_COLAB_SESSIONS_TIMEOUT,
        "colab sessions",
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = clean_colab_cli_error_detail(&stderr);
        return Err(DomainError::Dispatch(format!(
            "colab sessions failed: {detail}"
        )));
    }
    Ok(parse_colab_sessions_output(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

/// Pure native Rust session discovery via `/tun/m/assignments?authuser=0` + local `sessions.json`.
/// Returns `(live_remote_sessions, vanished_local_session_names)`.
fn list_sessions_native_in(
    colab_domain: &str,
    home_dir: &Path,
    token: &mut String,
    refreshed_once: &mut bool,
) -> Result<(Vec<ParsedColabSession>, Vec<String>), DomainError> {
    let sessions_file = home_dir.join("sessions.json");
    let tracked = read_local_tracked_sessions(&sessions_file);
    let agent = build_keepalive_agent();
    let by_endpoint =
        fetch_assignments_with_refresh(&agent, colab_domain, home_dir, token, refreshed_once)?;

    let mut endpoint_to_name = HashMap::with_capacity(tracked.len());
    let mut vanished_local_names = Vec::new();
    for item in tracked {
        if by_endpoint.contains_key(&item.endpoint) {
            endpoint_to_name.entry(item.endpoint).or_insert(item.name);
        } else {
            vanished_local_names.push(item.name);
        }
    }

    let mut remote_eps: Vec<&String> = by_endpoint.keys().collect();
    remote_eps.sort();
    let mut parsed = Vec::with_capacity(remote_eps.len());
    for ep in remote_eps {
        parsed.push(ParsedColabSession {
            name: endpoint_to_name.get(ep.as_str()).cloned(),
            endpoint: (*ep).clone(),
        });
    }
    Ok((parsed, vanished_local_names))
}

#[must_use]
pub(crate) fn reclaim_orphan_sessions(
    bin: &Path,
    auth: &AccountCliAuth,
    sessions_arg: &str,
    account: &ColabAccount,
) -> usize {
    let Some(mut token) = read_fresh_access_token(&auth.home_dir, account) else {
        return 0;
    };
    let mut refreshed_once = false;
    let use_native = bin.file_name().and_then(|n| n.to_str()) == Some("colab");
    let parsed = if use_native {
        match list_sessions_native_in(
            COLAB_WEB_DOMAIN,
            &auth.home_dir,
            &mut token,
            &mut refreshed_once,
        ) {
            Ok((p, _)) => p,
            Err(_) => match run_colab_sessions_list(bin, auth, sessions_arg) {
                Ok(p) => p,
                Err(_) => return 0,
            },
        }
    } else {
        let Ok(p) = run_colab_sessions_list(bin, auth, sessions_arg) else {
            return 0;
        };
        p
    };

    let sessions_file = auth.home_dir.join("sessions.json");
    let local_tracked = read_session_names_from_file(&sessions_file);
    let live_named: HashSet<String> = parsed
        .iter()
        .filter_map(|s| s.name.as_deref())
        .map(str::to_ascii_lowercase)
        .collect();
    let allow_unnamed_orphans = local_tracked
        .iter()
        .all(|tracked| tracked == "colab" || live_named.contains(tracked));
    let mut reclaimed = 0usize;
    let mut surviving_hosts = Vec::with_capacity(parsed.len());
    let mut surviving_orphans = Vec::new();
    for sess in parsed {
        let is_scratch_colab =
            is_default_scratch_colab_session(sess.name.as_deref(), &auth.home_dir);
        let can_reclaim = if sess.name.is_none() {
            allow_unnamed_orphans
        } else {
            is_scratch_colab
        };
        if !can_reclaim {
            if let Some(ref name) = sess.name {
                surviving_hosts.push(name.clone());
            } else {
                surviving_orphans.push(session_label(&sess));
            }
            continue;
        }
        match unassign_with_token_refresh(
            COLAB_WEB_DOMAIN,
            &auth.home_dir,
            &mut token,
            &mut refreshed_once,
            &sess.endpoint,
        ) {
            Ok(()) => {
                reclaimed += 1;
                if is_scratch_colab {
                    crate::transport::colab_cli_exec::prune_session_from_config(
                        &sessions_file,
                        "colab",
                    );
                }
            }
            Err(e) => {
                eprintln!(
                    "colab-cron: warning: failed to reclaim orphan '{}': {e}",
                    sess.endpoint
                );
                if let Some(ref name) = sess.name {
                    surviving_hosts.push(name.clone());
                } else {
                    surviving_orphans.push(session_label(&sess));
                }
            }
        }
    }
    let expanded =
        expand_surviving_with_hosted_runners(&auth.home_dir, &surviving_hosts, &surviving_orphans);
    crate::transport::colab_cli_exec::write_live_sessions_snapshot(&auth.home_dir, &expanded);
    reclaimed
}

/// Scans `account` natively via `/tun/m/assignments?authuser=0` (**zero** Python subprocesses),
/// reclaims all `[?]` orphans, prunes vanished local `sessions.json` entries, and (if
/// `prune_offline_named`) terminates named sessions whose hosted runners are no longer online.
///
/// # Errors
/// Returns `DomainError::Dispatch` if credential setup or `/tun/m/assignments` fails.
pub fn cleanup_account_colab_sessions(
    account: &ColabAccount,
    protected_online_names: &[String],
    prune_offline_named: bool,
    oauth_client: Option<(&str, &str)>,
) -> Result<(usize, usize, Vec<String>), DomainError> {
    let base_dir = crate::transport::colab_cli_exec::ensure_default_colab_cli_base_dir()?;
    cleanup_account_colab_sessions_native_in(
        &base_dir,
        COLAB_WEB_DOMAIN,
        account,
        protected_online_names,
        prune_offline_named,
        oauth_client,
    )
}

fn read_session_names_from_file(path: &Path) -> HashSet<String> {
    let mut names = HashSet::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return names;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return names;
    };
    if let Some(map) = val.get("sessions").and_then(serde_json::Value::as_object) {
        for key in map.keys() {
            names.insert(key.to_ascii_lowercase());
        }
    } else if let Some(map) = val.as_object() {
        for key in map.keys() {
            names.insert(key.to_ascii_lowercase());
        }
    }
    if let Some(home_dir) = path.parent() {
        if let Ok(hosted_raw) = fs::read_to_string(home_dir.join(".hosted_runners.json")) {
            if let Ok(hmap) = serde_json::from_str::<HashMap<String, Vec<String>>>(&hosted_raw) {
                for guests in hmap.values() {
                    for g in guests {
                        names.insert(g.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    names
}

fn collect_all_tracked_session_names(base_dir: &Path) -> HashSet<String> {
    let mut all = HashSet::new();
    let Ok(entries) = fs::read_dir(base_dir) else {
        return all;
    };
    for entry in entries.flatten() {
        let sessions_path = entry.path().join("sessions.json");
        if sessions_path.is_file() {
            all.extend(read_session_names_from_file(&sessions_path));
        }
    }
    all
}

fn can_safely_prune_orphans(
    base_dir: &Path,
    sessions_file: &Path,
    parsed: &[ParsedColabSession],
    protected_online_names: &[String],
) -> bool {
    if protected_online_names.is_empty() {
        return true;
    }
    let all_tracked = collect_all_tracked_session_names(base_dir);
    for online in protected_online_names {
        let lower = online.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        let slug = sanitize_slug(online, "");
        if !all_tracked.contains(&lower) && (slug.is_empty() || !all_tracked.contains(&slug)) {
            return false;
        }
    }
    let mut direct_hosts = HashSet::new();
    if let Ok(raw) = fs::read_to_string(sessions_file) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(map) = val
                .get("sessions")
                .and_then(serde_json::Value::as_object)
                .or_else(|| val.as_object())
            {
                for key in map.keys() {
                    direct_hosts.insert(key.to_ascii_lowercase());
                }
            }
        }
    }
    let live_named: HashSet<String> = parsed
        .iter()
        .filter_map(|s| s.name.as_deref())
        .map(str::to_ascii_lowercase)
        .collect();
    for tracked_host in &direct_hosts {
        let is_protected_online = protected_online_names.iter().any(|p| {
            p.eq_ignore_ascii_case(tracked_host)
                || sanitize_slug(p, "").eq_ignore_ascii_case(tracked_host)
        });
        if is_protected_online && !live_named.contains(tracked_host) {
            return false;
        }
    }
    true
}

fn session_label(sess: &ParsedColabSession) -> String {
    sess.name
        .clone()
        .unwrap_or_else(|| format!("orphan:{}", sess.endpoint))
}

fn unassign_with_token_refresh(
    colab_domain: &str,
    home_dir: &Path,
    token: &mut String,
    refreshed_once: &mut bool,
    endpoint: &str,
) -> Result<(), DomainError> {
    match unassign_colab_endpoint_at(colab_domain, token, endpoint) {
        Ok(()) => Ok(()),
        Err(e) if !*refreshed_once && e.to_string().contains("401") => {
            *refreshed_once = true;
            if let Some(new_tok) = try_refresh_token_json(home_dir) {
                *token = new_tok;
                unassign_colab_endpoint_at(colab_domain, token, endpoint)
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    }
}

struct CleanupReconcileCtx<'a> {
    base_dir: &'a Path,
    colab_domain: &'a str,
    home_dir: &'a Path,
    sessions_file: &'a Path,
    account_id: &'a str,
    protected_online_names: &'a [String],
    prune_offline_named: bool,
}

fn reconcile_parsed_sessions_cleanup(
    ctx: &CleanupReconcileCtx<'_>,
    parsed: Vec<ParsedColabSession>,
    token: &mut String,
    refreshed_once: &mut bool,
) -> (usize, usize, Vec<String>, bool) {
    let all_live_hosts: Vec<String> = parsed.iter().filter_map(|s| s.name.clone()).collect();
    let allow_orphan_prune = can_safely_prune_orphans(
        ctx.base_dir,
        ctx.sessions_file,
        &parsed,
        ctx.protected_online_names,
    );

    let mut orphans_reclaimed = 0usize;
    let mut offline_reclaimed = 0usize;
    let mut errors = Vec::new();
    let mut surviving_sessions = Vec::with_capacity(parsed.len() * 2);
    let mut has_surviving_orphan = false;

    for sess in parsed {
        let is_orphan = sess.name.is_none();
        let (should_prune, active_runners_on_host) = if is_orphan {
            (allow_orphan_prune, Vec::new())
        } else {
            let name = sess.name.as_deref().unwrap_or("");
            let (keep_vm, active_runners) = reconcile_hosted_runners_for_cleanup(
                ctx.home_dir,
                &all_live_hosts,
                name,
                ctx.protected_online_names,
                ctx.prune_offline_named,
                SESSION_BOOT_GRACE_SECS,
            );
            (!keep_vm, active_runners)
        };
        if !should_prune {
            if is_orphan {
                has_surviving_orphan = true;
                surviving_sessions.push(session_label(&sess));
            } else if active_runners_on_host.is_empty() {
                surviving_sessions.push(session_label(&sess));
            } else {
                surviving_sessions.extend(active_runners_on_host);
            }
            continue;
        }
        if let Err(e) = unassign_with_token_refresh(
            ctx.colab_domain,
            ctx.home_dir,
            token,
            refreshed_once,
            &sess.endpoint,
        ) {
            errors.push(format!(
                "{}: unassign '{}' failed: {e}",
                ctx.account_id, sess.endpoint
            ));
            if is_orphan {
                has_surviving_orphan = true;
            }
            surviving_sessions.push(session_label(&sess));
            continue;
        }
        if is_orphan {
            orphans_reclaimed += 1;
        } else {
            offline_reclaimed += 1;
            if let Some(ref name) = sess.name {
                crate::transport::colab_cli_exec::prune_session_from_config(
                    ctx.sessions_file,
                    name,
                );
            }
        }
    }
    crate::transport::colab_cli_exec::write_live_sessions_snapshot(
        ctx.home_dir,
        &surviving_sessions,
    );
    (
        orphans_reclaimed,
        offline_reclaimed,
        errors,
        has_surviving_orphan,
    )
}

/// Zero-Python Native Rust Colab session cleanup (`v1.18.4+`): queries `/tun/m/assignments`
/// directly via `ureq`, reclaims `[?]` orphans and offline named VMs, and prunes dead local
/// `sessions.json` entries whose endpoints vanished server-side on Google Colab.
///
/// # Errors
/// Returns `DomainError` if credentials cannot be prepared or `/tun/m/assignments` fails.
pub fn cleanup_account_colab_sessions_native_in(
    base_dir: &Path,
    colab_domain: &str,
    account: &ColabAccount,
    protected_online_names: &[String],
    prune_offline_named: bool,
    oauth_client: Option<(&str, &str)>,
) -> Result<(usize, usize, Vec<String>), DomainError> {
    let acct_lock = crate::transport::colab_cli_exec::lock_account_cli(account.id.as_str());
    let _acct_guard = acct_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let auth = prepare_account_cli_auth(base_dir, account, oauth_client)?;
    let Some(mut token) = read_fresh_access_token(&auth.home_dir, account) else {
        return Ok((0, 0, Vec::new()));
    };
    let sessions_file = auth.home_dir.join("sessions.json");
    let mut refreshed_once = false;
    let (parsed, vanished_local_names) = list_sessions_native_in(
        colab_domain,
        &auth.home_dir,
        &mut token,
        &mut refreshed_once,
    )?;

    let ctx = CleanupReconcileCtx {
        base_dir,
        colab_domain,
        home_dir: &auth.home_dir,
        sessions_file: &sessions_file,
        account_id: account.id.as_str(),
        protected_online_names,
        prune_offline_named,
    };
    let (orphans_reclaimed, offline_reclaimed, errors, has_surviving_orphan) =
        reconcile_parsed_sessions_cleanup(&ctx, parsed, &mut token, &mut refreshed_once);

    for vanished in vanished_local_names {
        if crate::transport::colab_cli_exec::is_session_recently_booted(
            &auth.home_dir,
            &vanished,
            SESSION_BOOT_GRACE_SECS,
        ) {
            continue;
        }
        let matches_protected = protected_online_names.iter().any(|p| {
            p.eq_ignore_ascii_case(&vanished)
                || sanitize_slug(p, "").eq_ignore_ascii_case(&vanished)
        });
        if has_surviving_orphan && matches_protected {
            continue;
        }
        crate::transport::colab_cli_exec::prune_session_from_config(&sessions_file, &vanished);
    }

    Ok((orphans_reclaimed, offline_reclaimed, errors))
}

/// Testable / DI-friendly CLI entrypoint for Colab session cleanup using an explicit `colab`
/// binary, CLI state base directory, and Colab API domain.
///
/// # Errors
/// Returns `DomainError` if credentials cannot be prepared or `colab sessions` fails.
pub fn cleanup_account_colab_sessions_in(
    bin: &Path,
    base_dir: &Path,
    colab_domain: &str,
    account: &ColabAccount,
    protected_online_names: &[String],
    prune_offline_named: bool,
    oauth_client: Option<(&str, &str)>,
) -> Result<(usize, usize, Vec<String>), DomainError> {
    let acct_lock = crate::transport::colab_cli_exec::lock_account_cli(account.id.as_str());
    let _acct_guard = acct_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let auth = prepare_account_cli_auth(base_dir, account, oauth_client)?;
    let sessions_file = auth.home_dir.join("sessions.json");
    let sessions_arg = sessions_file.to_string_lossy().to_string();

    let parsed = run_colab_sessions_list(bin, &auth, &sessions_arg)?;
    let all_live_hosts: Vec<String> = parsed.iter().filter_map(|s| s.name.clone()).collect();
    let Some(mut token) = read_fresh_access_token(&auth.home_dir, account) else {
        let orphans: Vec<String> = parsed
            .iter()
            .filter(|s| s.name.is_none())
            .map(session_label)
            .collect();
        let surviving =
            expand_surviving_with_hosted_runners(&auth.home_dir, &all_live_hosts, &orphans);
        crate::transport::colab_cli_exec::write_live_sessions_snapshot(&auth.home_dir, &surviving);
        return Ok((0, 0, Vec::new()));
    };

    let ctx = CleanupReconcileCtx {
        base_dir,
        colab_domain,
        home_dir: &auth.home_dir,
        sessions_file: &sessions_file,
        account_id: account.id.as_str(),
        protected_online_names,
        prune_offline_named,
    };
    let mut refreshed_once = false;
    let (orphans_reclaimed, offline_reclaimed, errors, _) =
        reconcile_parsed_sessions_cleanup(&ctx, parsed, &mut token, &mut refreshed_once);
    Ok((orphans_reclaimed, offline_reclaimed, errors))
}
