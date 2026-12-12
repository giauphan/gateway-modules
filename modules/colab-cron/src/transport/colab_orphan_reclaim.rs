//! Automatic Reclaimer for Untracked (`[?]`) Orphan Google Colab Sessions on HTTP 412.
//!
//! Parses `[?] <endpoint>` rows from `colab sessions` (never touching named runner sessions
//! like `[colab-cpu-worker-1]`) and calls Google Colab's `/tun/m/unassign/<endpoint>`
//! (`GET` XSRF token -> `POST` unassign) using the account's logged-in OAuth bearer token.

use crate::domain::{ColabAccount, DomainError};
use crate::transport::oauth::url_encode_component;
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

fn try_refresh_token_json(home_dir: &Path) -> Option<String> {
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
    let client_id = val
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let client_secret = val
        .get("client_secret")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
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
        if let Ok(bytes) = serde_json::to_vec_pretty(&val) {
            if let Err(e) = fs::write(&token_path, bytes) {
                eprintln!("colab-cron: warning: failed to update token.json after refresh: {e}");
            }
        }
    }
    Some(fresh)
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
    let Some(mut token) = read_fresh_access_token(home_dir, account) else {
        return 0;
    };
    let mut refreshed_once = false;
    let mut reclaimed = 0usize;
    for ep in orphans {
        match unassign_colab_endpoint_at(COLAB_WEB_DOMAIN, &token, &ep) {
            Ok(()) => reclaimed += 1,
            Err(e) if !refreshed_once && e.to_string().contains("401") => {
                refreshed_once = true;
                if let Some(new_tok) = try_refresh_token_json(home_dir) {
                    token = new_tok;
                    match unassign_colab_endpoint_at(COLAB_WEB_DOMAIN, &token, &ep) {
                        Ok(()) => reclaimed += 1,
                        Err(e2) => eprintln!(
                            "colab-cron: warning: failed to reclaim orphan '{ep}' after token refresh: {e2}"
                        ),
                    }
                } else {
                    eprintln!("colab-cron: warning: failed to reclaim orphan '{ep}': {e}");
                }
            }
            Err(e) => eprintln!("colab-cron: warning: failed to reclaim orphan '{ep}': {e}"),
        }
    }
    reclaimed
}
