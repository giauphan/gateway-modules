//! Automatic Reclaimer for Untracked (`[?]`) Orphan Google Colab Sessions on HTTP 412 / 503.
//!
//! Parses `[?] <endpoint>` rows (and idle default `[colab]` scratch sessions) from `colab sessions`
//! (never touching named runner sessions like `[colab-cpu-worker-1]`) and calls Google Colab's
//! `/tun/m/unassign/<endpoint>` (`GET` XSRF token -> `POST` unassign) using the account's logged-in
//! OAuth bearer token.

use crate::domain::{ColabAccount, DomainError};
use crate::transport::colab_cli_auth::{
    clean_colab_cli_error_detail, configure_colab_command, prepare_account_cli_auth, AccountCliAuth,
};
use crate::transport::colab_cli_exec::sanitize_slug;
use crate::transport::colab_hosted_runners::{
    expand_surviving_with_hosted_runners, reconcile_hosted_runners_for_cleanup,
};
use crate::transport::oauth::{discover_colab_cli_oauth_client, url_encode_component};
use crate::transport::process_runner::{run_command_with_timeout, DEFAULT_COLAB_SESSIONS_TIMEOUT};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub(crate) const COLAB_WEB_DOMAIN: &str = "https://colab.research.google.com";
const SESSION_BOOT_GRACE_SECS: u64 = 120;

/// Parsed entry from `colab sessions` output: `(session_name_if_named, endpoint_id)`.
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

/// Exchanges `refresh_token` for a fresh `OAuth2` `access_token` at `token_uri`.
///
/// # Errors
/// Returns `DomainError::Dispatch` if the token refresh request fails or returns no `access_token`.
pub fn refresh_oauth_token_at(
    token_uri: &str,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Result<String, DomainError> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .timeout_connect(Some(Duration::from_secs(5)))
        .build()
        .into();
    let mut form = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        url_encode_component(refresh_token),
        url_encode_component(client_id)
    );
    if !client_secret.trim().is_empty() {
        form.push_str("&client_secret=");
        form.push_str(&url_encode_component(client_secret));
    }
    let mut resp = agent
        .post(token_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .send(form.as_bytes())
        .map_err(|e| DomainError::Dispatch(format!("OAuth token refresh failed: {e}")))?;
    let body: serde_json::Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| DomainError::Dispatch(format!("invalid OAuth refresh JSON: {e}")))?;
    body.get("access_token")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| DomainError::Dispatch("OAuth refresh response missing access_token".into()))
}

pub(crate) fn try_refresh_token_json(home_dir: &Path) -> Option<String> {
    let token_path = home_dir
        .join(".config")
        .join("colab-cli")
        .join("token.json");
    let raw = fs::read_to_string(&token_path).ok()?;
    let mut val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let refresh_token = val
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let disk_client_id = val
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let disk_client_secret = val
        .get("client_secret")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let (client_id, client_secret) = if let Some(cid) = disk_client_id {
        (cid, disk_client_secret.unwrap_or_default())
    } else {
        let discovered = discover_colab_cli_oauth_client()?;
        (
            discovered.client_id,
            discovered.client_secret.unwrap_or_default(),
        )
    };
    let token_uri = val
        .get("token_uri")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://oauth2.googleapis.com/token")
        .to_string();
    let fresh = refresh_oauth_token_at(&token_uri, &client_id, &client_secret, &refresh_token)
        .map_err(|e| eprintln!("colab-cron: warning: orphan reclaimer token refresh failed: {e}"))
        .ok()?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "token".to_string(),
            serde_json::Value::String(fresh.clone()),
        );
        obj.insert(
            "client_id".to_string(),
            serde_json::Value::String(client_id),
        );
        if !client_secret.is_empty() {
            obj.insert(
                "client_secret".to_string(),
                serde_json::Value::String(client_secret),
            );
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&val) {
            if let Err(e) =
                crate::transport::colab_cli_exec::write_secret_file_0600(&token_path, &bytes)
            {
                eprintln!("colab-cron: warning: failed to update token.json after refresh: {e}");
            }
        }
    }
    Some(fresh)
}

pub(crate) fn read_fresh_access_token(home_dir: &Path, account: &ColabAccount) -> Option<String> {
    let token_path = home_dir
        .join(".config")
        .join("colab-cli")
        .join("token.json");
    if let Ok(raw) = fs::read_to_string(&token_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(tok) = val
                .get("token")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(tok.to_string());
            }
        }
    }
    account
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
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

#[must_use]
pub(crate) fn reclaim_orphan_sessions(
    bin: &Path,
    auth: &AccountCliAuth,
    sessions_arg: &str,
    account: &ColabAccount,
) -> usize {
    let Ok(parsed) = run_colab_sessions_list(bin, auth, sessions_arg) else {
        return 0;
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
    let Some(mut token) = read_fresh_access_token(&auth.home_dir, account) else {
        return 0;
    };
    let mut refreshed_once = false;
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

/// Scans `account` via `colab sessions`, reclaims all `[?]` orphans, and (if `prune_offline_named`)
/// also terminates named sessions whose hosted runners are no longer in `protected_online_names`.
///
/// # Errors
/// Returns `DomainError::Dispatch` if `colab` CLI is missing or `colab sessions` fails.
pub fn cleanup_account_colab_sessions(
    account: &ColabAccount,
    protected_online_names: &[String],
    prune_offline_named: bool,
    oauth_client: Option<(&str, &str)>,
) -> Result<(usize, usize, Vec<String>), DomainError> {
    let bin = crate::transport::colab_cli_exec::find_colab_cli_bin().ok_or_else(|| {
        DomainError::Dispatch("google-colab-cli ('colab') not found on host".to_string())
    })?;
    let base_dir = crate::transport::colab_cli_exec::ensure_default_colab_cli_base_dir()?;
    cleanup_account_colab_sessions_in(
        &bin,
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
            if let Ok(hmap) =
                serde_json::from_str::<std::collections::HashMap<String, Vec<String>>>(&hosted_raw)
            {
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

/// Testable / DI-friendly entrypoint for Colab session cleanup using an explicit `colab` binary,
/// CLI state base directory, and Colab API domain.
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
    let allow_orphan_prune =
        can_safely_prune_orphans(base_dir, &sessions_file, &parsed, protected_online_names);

    let mut refreshed_once = false;
    let mut orphans_reclaimed = 0usize;
    let mut offline_reclaimed = 0usize;
    let mut errors = Vec::new();
    let mut surviving_sessions = Vec::with_capacity(parsed.len() * 2);

    for sess in parsed {
        let is_orphan = sess.name.is_none();
        let (should_prune, active_runners_on_host) = if is_orphan {
            (allow_orphan_prune, Vec::new())
        } else {
            let name = sess.name.as_deref().unwrap_or("");
            let (keep_vm, active_runners) = reconcile_hosted_runners_for_cleanup(
                &auth.home_dir,
                &all_live_hosts,
                name,
                protected_online_names,
                prune_offline_named,
                SESSION_BOOT_GRACE_SECS,
            );
            (!keep_vm, active_runners)
        };
        if !should_prune {
            if is_orphan || active_runners_on_host.is_empty() {
                surviving_sessions.push(session_label(&sess));
            } else {
                surviving_sessions.extend(active_runners_on_host);
            }
            continue;
        }
        if let Err(e) = unassign_with_token_refresh(
            colab_domain,
            &auth.home_dir,
            &mut token,
            &mut refreshed_once,
            &sess.endpoint,
        ) {
            errors.push(format!(
                "{}: unassign '{}' failed: {e}",
                account.id, sess.endpoint
            ));
            surviving_sessions.push(session_label(&sess));
            continue;
        }
        if is_orphan {
            orphans_reclaimed += 1;
        } else {
            offline_reclaimed += 1;
            if let Some(ref name) = sess.name {
                crate::transport::colab_cli_exec::prune_session_from_config(&sessions_file, name);
            }
        }
    }
    crate::transport::colab_cli_exec::write_live_sessions_snapshot(
        &auth.home_dir,
        &surviving_sessions,
    );
    Ok((orphans_reclaimed, offline_reclaimed, errors))
}
