//! Native Rust `OAuth2` Access-Token Refresh & Local `token.json` Synchronizer for Colab Accounts.

use crate::domain::{ColabAccount, DomainError};
use crate::transport::oauth::{discover_colab_cli_oauth_client, url_encode_component};
use std::fs;
use std::path::Path;
use std::time::Duration;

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
