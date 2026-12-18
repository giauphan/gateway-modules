//! Native Rust Google Colab Tunnel & Runtime-Proxy Session Keep-Alive (`v1.18.4+`).
//!
//! When `colab exec` detaches `Runner.Listener` and disconnects its WebSocket, Google Colab's
//! tunnel backend (`/tun/m/...`) reclaims VMs on accounts without Pro+ Background Execution after
//! ~10–12 minutes unless a connected client periodically sends:
//! 1. `GET /tun/m/<endpoint>/keep-alive/?authuser=0` with `X-Colab-Tunnel: Google`, and
//! 2. `GET <proxy_url>/api/kernels` with a fresh `X-Colab-Runtime-Proxy-Token`.
//!
//! This adapter executes both heartbeats natively in Rust (`ureq`, zero Python subprocesses),
//! refreshes runtime-proxy tokens via `/tun/m/assignments?authuser=0` (also shared with the
//! `v1.18.4` Zero-Python orphan/session cleanup engine), refreshes expired OAuth `access_token`s
//! on HTTP `401`, and immediately prunes locally tracked sessions whose assignment vanished
//! server-side on Google Colab.

use crate::domain::{ColabAccount, DomainError};
use crate::ports::ColabSessionPulseOutcome;
use crate::transport::colab_cli_auth::{
    ensure_default_colab_cli_base_dir, prepare_account_cli_auth,
};
use crate::transport::colab_cli_exec::{
    lock_account_cli, prune_session_from_config, sanitize_slug, write_live_sessions_snapshot,
};
use crate::transport::colab_hosted_runners::expand_surviving_with_hosted_runners;
use crate::transport::colab_orphan_reclaim::{
    read_fresh_access_token, try_refresh_token_json, COLAB_WEB_DOMAIN,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone)]
pub(crate) struct LocalTrackedSession {
    pub(crate) name: String,
    pub(crate) endpoint: String,
    pub(crate) proxy_url: Option<String>,
    pub(crate) proxy_token: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RemoteProxyInfo {
    pub(crate) url: Option<String>,
    pub(crate) token: Option<String>,
}

pub(crate) fn build_keepalive_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .timeout_connect(Some(Duration::from_secs(4)))
        .build()
        .into()
}

pub(crate) fn is_safe_endpoint_id(ep: &str) -> bool {
    !ep.is_empty()
        && ep.len() <= 128
        && ep
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(crate) fn read_local_tracked_sessions(sessions_file: &Path) -> Vec<LocalTrackedSession> {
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
    let mut out = Vec::with_capacity(map.len());
    for (name, entry) in map {
        let Some(ep) = entry
            .get("endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_safe_endpoint_id(s))
        else {
            continue;
        };
        let proxy_url = entry
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let proxy_token = entry
            .get("token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        out.push(LocalTrackedSession {
            name: name.clone(),
            endpoint: ep.to_string(),
            proxy_url,
            proxy_token,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn fetch_colab_assignments_once(
    agent: &ureq::Agent,
    colab_domain: &str,
    access_token: &str,
) -> Result<HashMap<String, RemoteProxyInfo>, DomainError> {
    let base = colab_domain.trim_end_matches('/');
    let url = format!("{base}/tun/m/assignments?authuser=0");
    let auth_header = format!("Bearer {}", access_token.trim());
    let mut resp = agent
        .get(&url)
        .header("authorization", &auth_header)
        .header("accept", "application/json")
        .header("x-colab-client-agent", "colab-cli")
        .call()
        .map_err(|e| DomainError::Dispatch(format!("GET /tun/m/assignments failed: {e}")))?;
    let raw_body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| DomainError::Dispatch(format!("read assignments body failed: {e}")))?;
    let clean_json = raw_body
        .trim_start()
        .strip_prefix(")]}'")
        .unwrap_or(&raw_body)
        .trim();
    let parsed: Value = serde_json::from_str(clean_json)
        .map_err(|e| DomainError::Dispatch(format!("parse assignments JSON failed: {e}")))?;
    let mut by_endpoint = HashMap::new();
    if let Some(arr) = parsed.get("assignments").and_then(Value::as_array) {
        for item in arr {
            let Some(ep) = item
                .get("endpoint")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| is_safe_endpoint_id(s))
            else {
                continue;
            };
            let rpi = item.get("runtimeProxyInfo");
            let url_opt = rpi
                .and_then(|r| r.get("url"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let tok_opt = rpi
                .and_then(|r| r.get("token"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            by_endpoint.insert(
                ep.to_string(),
                RemoteProxyInfo {
                    url: url_opt,
                    token: tok_opt,
                },
            );
        }
    }
    Ok(by_endpoint)
}

pub(crate) fn fetch_assignments_with_refresh(
    agent: &ureq::Agent,
    colab_domain: &str,
    home_dir: &Path,
    token: &mut String,
    refreshed_once: &mut bool,
) -> Result<HashMap<String, RemoteProxyInfo>, DomainError> {
    match fetch_colab_assignments_once(agent, colab_domain, token) {
        Ok(map) => Ok(map),
        Err(e) if !*refreshed_once && e.to_string().contains("401") => {
            *refreshed_once = true;
            if let Some(fresh) = try_refresh_token_json(home_dir) {
                *token = fresh;
                fetch_colab_assignments_once(agent, colab_domain, token)
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    }
}

fn send_tunnel_keepalive_once(
    agent: &ureq::Agent,
    colab_domain: &str,
    access_token: &str,
    endpoint: &str,
) -> Result<(), DomainError> {
    let base = colab_domain.trim_end_matches('/');
    let url = format!("{base}/tun/m/{endpoint}/keep-alive/?authuser=0");
    let auth_header = format!("Bearer {}", access_token.trim());
    agent
        .get(&url)
        .header("authorization", &auth_header)
        .header("accept", "application/json")
        .header("x-colab-tunnel", "Google")
        .header("x-colab-client-agent", "colab-cli")
        .call()
        .map(|_| ())
        .map_err(|e| DomainError::Dispatch(format!("GET keep-alive {endpoint} failed: {e}")))
}

fn is_allowed_colab_proxy_url(proxy_url: &str, colab_domain: &str) -> bool {
    let trimmed = proxy_url.trim().trim_end_matches('/');
    if colab_domain.starts_with("http://127.0.0.1:") && trimmed.starts_with("http://127.0.0.1:") {
        return true;
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    !host.is_empty()
        && !host.contains('@')
        && (host.ends_with(".colab.dev") || host.ends_with(".googleusercontent.com"))
}

fn touch_runtime_proxy_kernels(
    agent: &ureq::Agent,
    colab_domain: &str,
    proxy_url: &str,
    proxy_token: &str,
) {
    if proxy_token.trim().is_empty() || !is_allowed_colab_proxy_url(proxy_url, colab_domain) {
        return;
    }
    let base = proxy_url.trim().trim_end_matches('/');
    for path in ["api/kernels", "api/status"] {
        let target = format!("{base}/{path}");
        let _ = agent
            .get(&target)
            .header("x-colab-runtime-proxy-token", proxy_token.trim())
            .header("x-colab-client-agent", "colab-cli")
            .header("accept", "application/json")
            .call();
    }
}

/// Default-directory wrapper around [`pulse_account_colab_sessions_in`].
///
/// # Errors
/// Returns `DomainError` if credential setup or `/tun/m/assignments` fails.
pub fn pulse_account_colab_sessions(
    account: &ColabAccount,
    oauth_client: Option<(&str, &str)>,
) -> Result<ColabSessionPulseOutcome, DomainError> {
    let base_dir = ensure_default_colab_cli_base_dir()?;
    pulse_account_colab_sessions_in(&base_dir, COLAB_WEB_DOMAIN, account, oauth_client)
}

/// Pulses Google Colab tunnel + runtime-proxy keep-alive endpoints for every active locally
/// tracked session of `account` under `base_dir`, pruning any session whose endpoint vanished
/// from Google Colab's `/tun/m/assignments`.
///
/// # Errors
/// Returns `DomainError` if credentials cannot be prepared or `/tun/m/assignments` fails.
pub fn pulse_account_colab_sessions_in(
    base_dir: &Path,
    colab_domain: &str,
    account: &ColabAccount,
    oauth_client: Option<(&str, &str)>,
) -> Result<ColabSessionPulseOutcome, DomainError> {
    let acct_lock = lock_account_cli(account.id.as_str());
    let _acct_guard = acct_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let acct_slug = sanitize_slug(account.id.as_str(), "default");
    let sessions_file = base_dir.join(&acct_slug).join("sessions.json");
    let tracked = read_local_tracked_sessions(&sessions_file);
    if tracked.is_empty() {
        return Ok(ColabSessionPulseOutcome::default());
    }

    let auth = prepare_account_cli_auth(base_dir, account, oauth_client)?;
    let Some(mut token) = read_fresh_access_token(&auth.home_dir, account) else {
        return Ok(ColabSessionPulseOutcome::default());
    };

    let agent = build_keepalive_agent();
    let mut refreshed_once = false;
    let by_endpoint = fetch_assignments_with_refresh(
        &agent,
        colab_domain,
        &auth.home_dir,
        &mut token,
        &mut refreshed_once,
    )?;

    let mut outcome = ColabSessionPulseOutcome::default();
    let mut surviving_hosts = Vec::with_capacity(by_endpoint.len());
    let mut matched_endpoints = HashSet::with_capacity(tracked.len());

    for sess in tracked {
        let Some(remote_proxy) = by_endpoint.get(&sess.endpoint) else {
            prune_session_from_config(&sessions_file, &sess.name);
            outcome.vanished_pruned += 1;
            continue;
        };
        matched_endpoints.insert(sess.endpoint.clone());
        surviving_hosts.push(sess.name.clone());

        let ka_res = match send_tunnel_keepalive_once(&agent, colab_domain, &token, &sess.endpoint)
        {
            Ok(()) => Ok(()),
            Err(e) if !refreshed_once && e.to_string().contains("401") => {
                refreshed_once = true;
                if let Some(fresh) = try_refresh_token_json(&auth.home_dir) {
                    token = fresh;
                    send_tunnel_keepalive_once(&agent, colab_domain, &token, &sess.endpoint)
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        };
        if ka_res.is_ok() {
            outcome.sessions_pulsed += 1;
        }

        let eff_url = remote_proxy
            .url
            .as_deref()
            .or(sess.proxy_url.as_deref())
            .unwrap_or("");
        let eff_tok = remote_proxy
            .token
            .as_deref()
            .or(sess.proxy_token.as_deref())
            .unwrap_or("");
        touch_runtime_proxy_kernels(&agent, colab_domain, eff_url, eff_tok);
    }

    let mut extra_orphans = Vec::new();
    for ep in by_endpoint.keys() {
        if !matched_endpoints.contains(ep) {
            extra_orphans.push(format!("orphan:{ep}"));
        }
    }
    let surviving_labels =
        expand_surviving_with_hosted_runners(&auth.home_dir, &surviving_hosts, &extra_orphans);
    write_live_sessions_snapshot(&auth.home_dir, &surviving_labels);

    Ok(outcome)
}
