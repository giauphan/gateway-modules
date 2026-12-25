//! Multi-mode Google Drive account login, `OAuth2` PKCE, and profile scan use cases.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::domain::{
    derive_account_id_from_email, AccountId, DomainError, DriveAccountRecord, DriveAccountSummary,
    DriveAuthMode, DEFAULT_DRIVE_LIMIT_BYTES,
};
use crate::ports::{DriveQuotaInfo, PendingOAuthFlowRecord};
use crate::rpc::parse_query_params;
use crate::transport::{
    build_google_authorize_url, discover_local_oauth_client, generate_pkce_and_state,
    GOOGLE_CLOUD_SDK_CLIENT_PREFIX, REMOTE_OOB_REDIRECT_URI,
};

use super::{strip_bearer_prefix, CenterDriveService};

const OAUTH_FLOW_TTL_SECS: u64 = 600;
const OAUTH_COMPLETED_TTL_SECS: u64 = 300;
const TOKEN_REFRESH_BUFFER_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthStartOutput {
    pub account_id: AccountId,
    pub state: String,
    pub auth_url: String,
    pub redirect_uri: String,
    pub flow_mode: String,
    pub oauth_source: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedProfileEntry {
    pub profile: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpsertAccountInput {
    pub account_id: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub auth_mode: Option<DriveAuthMode>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub credentials_json: Option<String>,
    pub quota_limit_bytes: Option<u64>,
    pub quota_used_bytes: Option<u64>,
    pub weight: Option<u32>,
    pub enabled: Option<bool>,
    pub verify_quota: bool,
}

struct ResolvedOAuthClient {
    client_id: String,
    client_secret: Option<String>,
    source: &'static str,
    supports_remote: bool,
}

impl CenterDriveService {
    pub fn oauth_readiness(&self) -> (bool, &'static str) {
        match self.resolve_oauth_client() {
            Ok(r) => (true, r.source),
            Err(_) => (false, "none"),
        }
    }

    fn resolve_oauth_client(&self) -> Result<ResolvedOAuthClient, DomainError> {
        let cfg = self.get_config()?;
        let custom_id = cfg
            .oauth_client_id
            .or_else(|| std::env::var("CENTER_DRIVE_OAUTH_CLIENT_ID").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(client_id) = custom_id {
            let client_secret = cfg
                .oauth_client_secret
                .or_else(|| std::env::var("CENTER_DRIVE_OAUTH_CLIENT_SECRET").ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let supports_remote = client_id.starts_with(GOOGLE_CLOUD_SDK_CLIENT_PREFIX);
            return Ok(ResolvedOAuthClient {
                client_id,
                client_secret,
                source: "custom",
                supports_remote,
            });
        }
        if let Some(found) = discover_local_oauth_client() {
            return Ok(ResolvedOAuthClient {
                client_id: found.client_id,
                client_secret: found.client_secret,
                source: found.source,
                supports_remote: found.supports_remote_redirect,
            });
        }
        Err(DomainError::Validation(
            "oauth_client_id is not configured; set it in Config, CENTER_DRIVE_OAUTH_CLIENT_ID, or connect via Token/Credentials JSON"
                .into(),
        ))
    }

    fn resolve_client_pair(
        &self,
        json_cid: Option<&str>,
        json_csec: Option<&str>,
    ) -> Result<(String, Option<String>), DomainError> {
        if let Some(cid) = json_cid.filter(|s| !s.is_empty()) {
            return Ok((cid.to_owned(), json_csec.map(str::to_owned)));
        }
        let r = self.resolve_oauth_client()?;
        Ok((r.client_id, r.client_secret))
    }

    pub fn start_oauth_login(
        &self,
        raw_account_id: Option<&str>,
        redirect_uri: &str,
        force_remote: Option<bool>,
    ) -> Result<OAuthStartOutput, DomainError> {
        let resolved = self.resolve_oauth_client()?;
        let now = self.now();
        let (code_verifier, code_challenge, state) = generate_pkce_and_state()?;
        let (account_id, auto_derive_id) =
            match raw_account_id.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => (AccountId::parse(raw)?, false),
                None => (AccountId::parse(format!("acct-oauth-{now}"))?, true),
            };

        let use_remote = force_remote
            .unwrap_or_else(|| resolved.supports_remote && !is_loopback_redirect_uri(redirect_uri));
        let effective_redirect = if use_remote {
            REMOTE_OOB_REDIRECT_URI
        } else {
            redirect_uri.trim()
        };
        if effective_redirect.is_empty()
            || (!effective_redirect.starts_with("http://")
                && !effective_redirect.starts_with("https://"))
            || effective_redirect
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(DomainError::Validation(
                "redirect_uri must be a valid http:// or https:// URL".into(),
            ));
        }

        let flow_mode = if use_remote { "remote" } else { "popup" }.to_string();
        let expires_at = now.saturating_add(OAUTH_FLOW_TTL_SECS);
        self.storage.save_oauth_flow(&PendingOAuthFlowRecord {
            state: state.clone(),
            account_id: account_id.clone(),
            auto_derive_id,
            code_verifier,
            redirect_uri: effective_redirect.to_string(),
            flow_mode: flow_mode.clone(),
            status: "pending".to_string(),
            resolved_email: None,
            expires_at,
        })?;

        let auth_url = build_google_authorize_url(
            &resolved.client_id,
            effective_redirect,
            &state,
            &code_challenge,
            use_remote,
        );
        Ok(OAuthStartOutput {
            account_id,
            state,
            auth_url,
            redirect_uri: effective_redirect.to_string(),
            flow_mode,
            oauth_source: resolved.source.to_string(),
            expires_at,
        })
    }

    pub fn complete_oauth_login(
        &self,
        raw_state: &str,
        raw_code: &str,
    ) -> Result<DriveAccountSummary, DomainError> {
        let (state, code) = extract_state_and_code(raw_state, raw_code)?;
        let now = self.now();
        let flow = self.storage.consume_pending_oauth_flow(&state, now)?;
        let resolved = self.resolve_oauth_client()?;
        let tok = self.oauth.exchange_code(
            &resolved.client_id,
            resolved.client_secret.as_deref(),
            &code,
            &flow.code_verifier,
            &flow.redirect_uri,
        )?;

        let quota = self.drive.fetch_about_quota(&tok.access_token).ok();
        let email = quota
            .as_ref()
            .and_then(|q| q.email.clone())
            .or(tok.email)
            .unwrap_or_else(|| format!("{}@drive.local", flow.account_id));
        let display_name = quota
            .as_ref()
            .and_then(|q| q.display_name.clone())
            .or(tok.display_name)
            .unwrap_or_else(|| email.clone());

        let final_id = if flow.auto_derive_id {
            derive_account_id_from_email(&email).unwrap_or_else(|| flow.account_id.clone())
        } else {
            flow.account_id.clone()
        };

        let existing = self.storage.get_account(&final_id)?;
        let record = DriveAccountRecord {
            id: final_id.clone(),
            email: email.clone(),
            display_name,
            auth_mode: DriveAuthMode::OAuthPkce,
            access_token: Some(tok.access_token),
            refresh_token: tok
                .refresh_token
                .or_else(|| existing.as_ref().and_then(|e| e.refresh_token.clone())),
            token_expires_at: tok.expires_in_secs.map(|s| now.saturating_add(s)),
            quota_limit_bytes: quota
                .as_ref()
                .map_or(DEFAULT_DRIVE_LIMIT_BYTES, |q| q.limit_bytes),
            quota_used_bytes: quota.as_ref().map_or(0, |q| q.usage_bytes),
            quota_trash_bytes: quota.as_ref().map_or(0, |q| q.trash_bytes),
            reserved_bytes: existing.as_ref().map_or(0, |e| e.reserved_bytes),
            weight: existing.as_ref().map_or(1, |e| e.weight),
            enabled: true,
            root_drive_folder_id: existing
                .as_ref()
                .and_then(|e| e.root_drive_folder_id.clone()),
            cooldown_until: None,
            cooldown_reason: None,
            upload_count: existing.as_ref().map_or(0, |e| e.upload_count),
            last_assigned_at: existing.as_ref().and_then(|e| e.last_assigned_at),
            last_synced_at: quota.as_ref().map(|_| now),
            created_at: existing.as_ref().map_or(now, |e| e.created_at),
            updated_at: now,
        };
        self.storage.upsert_account(&record)?;
        let mut done_flow = flow;
        done_flow.account_id = final_id;
        let _ = self.storage.mark_oauth_flow_completed(
            &done_flow,
            Some(&email),
            now.saturating_add(OAUTH_COMPLETED_TTL_SECS),
        );

        let cfg = self.get_config()?;
        Ok(record.to_summary(now, cfg.reserve_margin_bytes, cfg.max_fill_ratio))
    }

    pub fn get_oauth_status(&self, state: &str) -> Result<Value, DomainError> {
        let trimmed = state.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation("state is required".into()));
        }
        let now = self.now();
        match self.storage.get_oauth_flow(trimmed, now)? {
            Some(f) => Ok(json!({
                "status": f.status,
                "account_id": f.account_id,
                "email": f.resolved_email,
                "expires_at": f.expires_at,
            })),
            None => Ok(json!({ "status": "not_found" })),
        }
    }

    pub fn upsert_account(
        &self,
        input: UpsertAccountInput,
    ) -> Result<DriveAccountSummary, DomainError> {
        let now = self.now();
        let (json_acc, json_ref, json_email, json_cid, json_csec) =
            parse_credentials_bundle(input.credentials_json.as_deref())?;

        let mut access_token = input
            .access_token
            .as_deref()
            .map(strip_bearer_prefix)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(json_acc);
        let mut refresh_token = input
            .refresh_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(json_ref);
        let mut expires_at = None;

        if access_token.is_none() {
            if let Some(ref rt) = refresh_token {
                let (cid, csec) =
                    self.resolve_client_pair(json_cid.as_deref(), json_csec.as_deref())?;
                let minted = self.oauth.refresh_access_token(&cid, csec.as_deref(), rt)?;
                access_token = Some(minted.access_token);
                if minted.refresh_token.is_some() {
                    refresh_token = minted.refresh_token;
                }
                expires_at = minted.expires_in_secs.map(|s| now.saturating_add(s));
            }
        }
        if access_token.is_none() && refresh_token.is_none() {
            return Err(DomainError::Validation(
                "provide access_token, refresh_token, or credentials_json".into(),
            ));
        }

        let live_quota: Option<DriveQuotaInfo> = match (input.verify_quota, access_token.clone()) {
            (true, Some(tok)) => match self.drive.fetch_about_quota(&tok) {
                Ok(q) => Some(q),
                Err(DomainError::Upstream {
                    auth_expired: true, ..
                }) if refresh_token.is_some() => {
                    let rt = refresh_token.as_deref().unwrap_or_default();
                    let (cid, csec) =
                        self.resolve_client_pair(json_cid.as_deref(), json_csec.as_deref())?;
                    let minted = self.oauth.refresh_access_token(&cid, csec.as_deref(), rt)?;
                    let fresh_tok = minted.access_token;
                    if minted.refresh_token.is_some() {
                        refresh_token = minted.refresh_token;
                    }
                    expires_at = minted.expires_in_secs.map(|s| now.saturating_add(s));
                    let q = self.drive.fetch_about_quota(&fresh_tok)?;
                    access_token = Some(fresh_tok);
                    Some(q)
                }
                Err(e) => return Err(e),
            },
            _ => None,
        };

        let email = input
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| live_quota.as_ref().and_then(|q| q.email.clone()))
            .or(json_email)
            .unwrap_or_else(|| format!("drive-{now}@drive.local"));

        let id = match input
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => AccountId::parse(raw)?,
            None => derive_account_id_from_email(&email).ok_or_else(|| {
                DomainError::Validation("could not derive valid account_id".into())
            })?,
        };

        let existing = self.storage.get_account(&id)?;
        let display_name = input
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| live_quota.as_ref().and_then(|q| q.display_name.clone()))
            .or_else(|| existing.as_ref().map(|e| e.display_name.clone()))
            .unwrap_or_else(|| email.clone());

        let record = DriveAccountRecord {
            id,
            email,
            display_name,
            auth_mode: input.auth_mode.unwrap_or(DriveAuthMode::DirectToken),
            access_token: access_token
                .or_else(|| existing.as_ref().and_then(|e| e.access_token.clone())),
            refresh_token: refresh_token
                .or_else(|| existing.as_ref().and_then(|e| e.refresh_token.clone())),
            token_expires_at: expires_at
                .or_else(|| existing.as_ref().and_then(|e| e.token_expires_at)),
            quota_limit_bytes: live_quota
                .as_ref()
                .map(|q| q.limit_bytes)
                .or(input.quota_limit_bytes)
                .or_else(|| existing.as_ref().map(|e| e.quota_limit_bytes))
                .unwrap_or(DEFAULT_DRIVE_LIMIT_BYTES),
            quota_used_bytes: live_quota
                .as_ref()
                .map(|q| q.usage_bytes)
                .or(input.quota_used_bytes)
                .or_else(|| existing.as_ref().map(|e| e.quota_used_bytes))
                .unwrap_or(0),
            quota_trash_bytes: live_quota
                .as_ref()
                .map(|q| q.trash_bytes)
                .or_else(|| existing.as_ref().map(|e| e.quota_trash_bytes))
                .unwrap_or(0),
            reserved_bytes: existing.as_ref().map_or(0, |e| e.reserved_bytes),
            weight: input
                .weight
                .or_else(|| existing.as_ref().map(|e| e.weight))
                .unwrap_or(1)
                .clamp(1, 100),
            enabled: input
                .enabled
                .or_else(|| existing.as_ref().map(|e| e.enabled))
                .unwrap_or(true),
            root_drive_folder_id: existing
                .as_ref()
                .and_then(|e| e.root_drive_folder_id.clone()),
            cooldown_until: None,
            cooldown_reason: None,
            upload_count: existing.as_ref().map_or(0, |e| e.upload_count),
            last_assigned_at: existing.as_ref().and_then(|e| e.last_assigned_at),
            last_synced_at: if live_quota.is_some() {
                Some(now)
            } else {
                existing.as_ref().and_then(|e| e.last_synced_at)
            },
            created_at: existing.as_ref().map_or(now, |e| e.created_at),
            updated_at: now,
        };
        self.storage.upsert_account(&record)?;
        let cfg = self.get_config()?;
        Ok(record.to_summary(now, cfg.reserve_margin_bytes, cfg.max_fill_ratio))
    }

    pub fn import_local_profiles(
        &self,
        verify_quota: bool,
    ) -> Result<Vec<DriveAccountSummary>, DomainError> {
        self.import_local_profiles_detailed(verify_quota)
            .map(|(imported, _)| imported)
    }

    pub fn import_local_profiles_detailed(
        &self,
        verify_quota: bool,
    ) -> Result<(Vec<DriveAccountSummary>, Vec<SkippedProfileEntry>), DomainError> {
        let mut discovered = self.oauth.scan_local_profiles()?;
        discovered.extend(self.storage.discover_sibling_profiles()?);

        let mut seen = HashSet::with_capacity(discovered.len());
        let mut imported = Vec::new();
        let mut skipped = Vec::new();

        for (name, bundle) in discovered {
            let slug: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let clean_slug = slug.trim_matches(['.', '-']);
            let suffix = if clean_slug.is_empty() {
                "imported"
            } else {
                clean_slug
            };
            let acc_id = format!("prof-{suffix}");
            if !seen.insert(acc_id.to_ascii_lowercase()) {
                continue;
            }

            match self.upsert_account(UpsertAccountInput {
                account_id: Some(acc_id),
                email: bundle.email,
                display_name: bundle.display_name.or_else(|| Some(name.clone())),
                auth_mode: Some(DriveAuthMode::ImportedProfile),
                access_token: Some(bundle.access_token).filter(|s| !s.is_empty()),
                refresh_token: bundle.refresh_token,
                verify_quota,
                ..UpsertAccountInput::default()
            }) {
                Ok(summary) => imported.push(summary),
                Err(err) => skipped.push(SkippedProfileEntry {
                    profile: name,
                    reason: err.to_string(),
                }),
            }
        }
        Ok((imported, skipped))
    }

    pub fn list_accounts(&self) -> Result<Vec<DriveAccountSummary>, DomainError> {
        let now = self.now();
        let _ = self.storage.reap_expired_leases(now)?;
        let cfg = self.get_config()?;
        let list = self.storage.list_accounts()?;
        Ok(list
            .iter()
            .map(|a| a.to_summary(now, cfg.reserve_margin_bytes, cfg.max_fill_ratio))
            .collect())
    }

    pub fn refresh_account_token(
        &self,
        raw_account_id: &str,
    ) -> Result<DriveAccountSummary, DomainError> {
        let id = AccountId::parse(raw_account_id)?;
        let _ = self.force_refresh_token(&id)?;
        let now = self.now();
        let cfg = self.get_config()?;
        let acc = self
            .storage
            .get_account(&id)?
            .ok_or_else(|| DomainError::NotFound {
                kind: "drive_account",
                id: id.to_string(),
            })?;
        Ok(acc.to_summary(now, cfg.reserve_margin_bytes, cfg.max_fill_ratio))
    }

    pub fn set_account_enabled(
        &self,
        raw_account_id: &str,
        enabled: bool,
    ) -> Result<DriveAccountSummary, DomainError> {
        let id = AccountId::parse(raw_account_id)?;
        let now = self.now();
        let cfg = self.get_config()?;
        let updated = self.storage.set_account_enabled(&id, enabled, now)?;
        Ok(updated.to_summary(now, cfg.reserve_margin_bytes, cfg.max_fill_ratio))
    }

    pub fn remove_account(&self, raw_account_id: &str) -> Result<bool, DomainError> {
        let id = AccountId::parse(raw_account_id)?;
        let _ = self.storage.reap_expired_leases(self.now())?;
        self.storage.delete_account(&id)
    }

    pub(crate) fn ensure_valid_access_token(
        &self,
        account_id: &AccountId,
    ) -> Result<String, DomainError> {
        let acc = self
            .storage
            .get_account(account_id)?
            .ok_or_else(|| DomainError::NotFound {
                kind: "drive_account",
                id: account_id.to_string(),
            })?;
        let now = self.now();
        let expiring = acc
            .token_expires_at
            .is_some_and(|exp| exp <= now.saturating_add(TOKEN_REFRESH_BUFFER_SECS));
        let current = acc
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(tok) = current {
            if !expiring || acc.refresh_token.is_none() {
                return Ok(tok.to_string());
            }
        }
        if acc.refresh_token.is_some() {
            return self.force_refresh_token(account_id);
        }
        Err(DomainError::Unauthorized(format!(
            "account '{account_id}' has no usable access_token or refresh_token"
        )))
    }

    pub(crate) fn force_refresh_token(
        &self,
        account_id: &AccountId,
    ) -> Result<String, DomainError> {
        let acc = self
            .storage
            .get_account(account_id)?
            .ok_or_else(|| DomainError::NotFound {
                kind: "drive_account",
                id: account_id.to_string(),
            })?;
        let rt = acc
            .refresh_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Validation(format!("account '{account_id}' has no refresh_token"))
            })?;
        let resolved = self.resolve_oauth_client()?;
        let refreshed = self.oauth.refresh_access_token(
            &resolved.client_id,
            resolved.client_secret.as_deref(),
            rt,
        )?;
        let now = self.now();
        let exp = refreshed.expires_in_secs.map(|s| now.saturating_add(s));
        self.storage.update_account_tokens(
            account_id,
            &refreshed.access_token,
            refreshed.refresh_token.as_deref(),
            exp,
            now,
        )?;
        Ok(refreshed.access_token)
    }
}

pub fn extract_state_and_code(
    raw_state: &str,
    raw_code: &str,
) -> Result<(String, String), DomainError> {
    let cleaned = raw_code.trim().trim_matches('"').trim_matches('\'').trim();
    if let Some((_, raw_query)) = cleaned.split_once('?') {
        let query = raw_query.split('#').next().unwrap_or(raw_query);
        let params = parse_query_params(query);
        if let Some(err) = params
            .get("error")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
        {
            return Err(DomainError::Validation(format!(
                "Google OAuth returned error: {err}"
            )));
        }
        let code = params
            .get("code")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Validation("missing 'code' parameter in OAuth callback URL".into())
            })?;
        let state = if raw_state.trim().is_empty() {
            params
                .get("state")
                .map_or_else(String::new, |s| s.trim().to_string())
        } else {
            raw_state.trim().to_string()
        };
        if state.is_empty() {
            return Err(DomainError::Validation(
                "missing 'state' parameter in OAuth callback".into(),
            ));
        }
        return Ok((state, code));
    }
    let code_no_frag = cleaned.split('#').next().unwrap_or(cleaned).trim();
    let state = raw_state.trim();
    if state.is_empty() || code_no_frag.is_empty() {
        return Err(DomainError::Validation(
            "both OAuth 'state' and authorization 'code' are required".into(),
        ));
    }
    Ok((state.to_string(), code_no_frag.to_string()))
}

#[allow(clippy::type_complexity)]
fn parse_credentials_bundle(
    raw_json: Option<&str>,
) -> Result<
    (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    DomainError,
> {
    let Some(txt) = raw_json.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None, None, None, None));
    };
    let val: Value = serde_json::from_str(txt)
        .map_err(|e| DomainError::Validation(format!("invalid credentials_json: {e}")))?;
    let pick = |k: &str| {
        val.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    Ok((
        pick("access_token").or_else(|| pick("token")),
        pick("refresh_token"),
        pick("email").or_else(|| pick("client_email")),
        pick("client_id"),
        pick("client_secret"),
    ))
}

pub fn is_loopback_redirect_uri(uri: &str) -> bool {
    let Some(rest) = uri.trim().strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(v6_rest) = authority.strip_prefix("[::1]") {
        return v6_rest.is_empty()
            || v6_rest
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    }
    let (host, port_ok) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().is_ok_and(|n| n > 0)),
        None => (authority, true),
    };
    port_ok && (host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1")
}
