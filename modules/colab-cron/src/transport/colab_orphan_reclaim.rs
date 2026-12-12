//! Automatic Reclaimer for Untracked (`[?]`) Orphan Google Colab Sessions on HTTP 412.
//!
//! Parses `[?] <endpoint>` rows from `colab sessions` (never touching named runner sessions
//! like `[colab-cpu-worker-1]`) and calls Google Colab's `/tun/m/unassign/<endpoint>`
//! (`GET` XSRF token -> `POST` unassign) using the account's logged-in OAuth bearer token.

use crate::domain::{ColabAccount, DomainError};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const COLAB_WEB_DOMAIN: &str = "https://colab.research.google.com";

/// Parses orphan (`[?] <endpoint>`) Colab session endpoint IDs from `colab sessions` output.
/// Named runner sessions (`[colab-cpu-worker-1] ...`) are never included.
#[must_use]
pub fn parse_orphan_endpoints_from_sessions_output(stdout: &str) -> Vec<String> {
    let mut orphans = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("[?]") else {
            continue;
        };
        if let Some(ep) = rest.split_whitespace().next() {
            let clean = ep.trim();
            if !clean.is_empty()
                && clean.len() <= 128
                && clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                orphans.push(clean.to_string());
            }
        }
    }
    orphans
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

fn read_fresh_access_token(home_dir: &Path, account: &ColabAccount) -> Option<String> {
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
}

/// Discovers and terminates all untracked `[?]` orphan Colab sessions for `account`,
/// returning the number of freed VM slots.
#[must_use]
pub(crate) fn reclaim_orphan_sessions(
    bin: &Path,
    home_dir: &Path,
    sessions_arg: &str,
    account: &ColabAccount,
) -> usize {
    let Ok(out) = Command::new(bin)
        .env("HOME", home_dir)
        .args(["--auth=oauth2", "--config", sessions_arg, "sessions"])
        .output()
    else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let orphans = parse_orphan_endpoints_from_sessions_output(&stdout);
    if orphans.is_empty() {
        return 0;
    }
    let Some(token) = read_fresh_access_token(home_dir, account) else {
        return 0;
    };
    let mut reclaimed = 0usize;
    for ep in orphans {
        match unassign_colab_endpoint_at(COLAB_WEB_DOMAIN, &token, &ep) {
            Ok(()) => reclaimed += 1,
            Err(e) => eprintln!("colab-cron: warning: failed to reclaim orphan '{ep}': {e}"),
        }
    }
    reclaimed
}
