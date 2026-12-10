//! Google `OAuth2` PKCE Flow, Token Refresh, `colab-cli` Import, and Explicit Token Export.

use crate::domain::{
    AccountId, ColabAccount, ColabAccountSummary, ColabAuthMode, DomainError, GpuType,
};
use crate::service::ColabCronService;
use crate::transport::oauth::{generate_pkce_and_state, url_encode_component};
use serde::Serialize;

const OAUTH_FLOW_TTL_SECS: u64 = 600;
const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const COLAB_SCOPES: &str =
    "https://www.googleapis.com/auth/colaboratory https://www.googleapis.com/auth/userinfo.email";

#[derive(Debug, Clone)]
pub struct PendingOAuthFlow {
    pub state: String,
    pub account_id: AccountId,
    pub preferred_gpu: GpuType,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OAuthStartResult {
    pub account_id: AccountId,
    pub state: String,
    pub auth_url: String,
    pub redirect_uri: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountTokenBundle {
    pub account_id: AccountId,
    pub colab_profile: String,
    pub auth_mode: ColabAuthMode,
    pub access_token: Option<String>,
    pub has_refresh_token: bool,
    pub cli_login_cmd: String,
}

impl ColabCronService {
    fn resolve_oauth_client(&self) -> Result<(String, Option<String>), DomainError> {
        let cfg = self.get_config()?;
        let client_id = cfg
            .oauth_client_id
            .or_else(|| std::env::var("COLAB_OAUTH_CLIENT_ID").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Validation(
                    "oauth_client_id is not configured (set in Config or COLAB_OAUTH_CLIENT_ID)"
                        .to_string(),
                )
            })?;
        let client_secret = cfg
            .oauth_client_secret
            .or_else(|| std::env::var("COLAB_OAUTH_CLIENT_SECRET").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok((client_id, client_secret))
    }

    /// Starts a Google `OAuth2` PKCE login flow for `raw_account_id` (`prompt=consent select_account`).
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if `oauth_client_id` is missing or `account_id`/`redirect_uri` is invalid.
    pub fn start_oauth_login(
        &self,
        raw_account_id: &str,
        redirect_uri: &str,
        preferred_gpu: GpuType,
    ) -> Result<OAuthStartResult, DomainError> {
        let account_id = AccountId::parse(raw_account_id)?;
        let (client_id, _) = self.resolve_oauth_client()?;
        let clean_redirect = redirect_uri.trim();
        if clean_redirect.is_empty()
            || (!clean_redirect.starts_with("http://") && !clean_redirect.starts_with("https://"))
            || clean_redirect
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(DomainError::Validation(
                "redirect_uri must be a valid http:// or https:// URL".to_string(),
            ));
        }

        let (code_verifier, code_challenge, state) = generate_pkce_and_state()?;
        let now = self.now();
        let expires_at = now.saturating_add(OAUTH_FLOW_TTL_SECS);

        {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard.pending_oauth.retain(|f| f.expires_at > now);
            guard.pending_oauth.push(PendingOAuthFlow {
                state: state.clone(),
                account_id: account_id.clone(),
                preferred_gpu,
                code_verifier,
                redirect_uri: clean_redirect.to_string(),
                expires_at,
            });
        }

        let auth_url = format!(
            "{GOOGLE_AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&access_type=offline&prompt={}&code_challenge={}&code_challenge_method=S256&state={}",
            url_encode_component(&client_id),
            url_encode_component(clean_redirect),
            url_encode_component(COLAB_SCOPES),
            url_encode_component("consent select_account"),
            url_encode_component(&code_challenge),
            url_encode_component(&state),
        );

        Ok(OAuthStartResult {
            account_id,
            state,
            auth_url,
            redirect_uri: clean_redirect.to_string(),
            expires_at,
        })
    }

    /// Completes a pending `OAuth2` PKCE flow using `state` and `code`, saving the Google Colab account.
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` if `state` is unknown/expired or code exchange fails.
    pub fn complete_oauth_callback(
        &self,
        state_param: &str,
        code: &str,
    ) -> Result<ColabAccountSummary, DomainError> {
        let now = self.now();
        let flow = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard.pending_oauth.retain(|f| f.expires_at > now);
            let idx = guard
                .pending_oauth
                .iter()
                .position(|f| {
                    crate::transport::crypto::constant_time_eq(
                        f.state.as_bytes(),
                        state_param.as_bytes(),
                    )
                })
                .ok_or_else(|| {
                    DomainError::Unauthorized("invalid or expired OAuth state".to_string())
                })?;
            guard.pending_oauth.remove(idx)
        };

        let (client_id, client_secret) = self.resolve_oauth_client()?;
        let tok = self.oauth.exchange_code(
            &client_id,
            client_secret.as_deref(),
            code,
            &flow.code_verifier,
            &flow.redirect_uri,
        )?;

        let profile = tok
            .email
            .clone()
            .unwrap_or_else(|| flow.account_id.as_str().to_string());
        self.upsert_colab_account(ColabAccount {
            id: flow.account_id,
            email: tok.email,
            colab_profile: profile,
            auth_mode: ColabAuthMode::OAuthToken,
            access_token: Some(tok.access_token),
            refresh_token: tok.refresh_token,
            subscription_tier: "oauth_verified".to_string(),
            preferred_gpu: flow.preferred_gpu,
            high_ram: false,
            background_execution: false,
            compute_units: None,
            active_gpu_sessions: 0,
            active_gpu_runtime_names: Vec::new(),
            enabled: true,
            cooldown_until: None,
            active_runtime_names: Vec::new(),
            last_verified_at: Some(now),
            created_at: now,
            updated_at: now,
        })
    }

    /// Refreshes an account's `OAuth2` `access_token` using its stored `refresh_token`.
    ///
    /// # Errors
    /// Returns `DomainError` if `account/refresh_token` is missing or OAuth refresh fails.
    pub fn refresh_account_token(
        &self,
        raw_account_id: &str,
    ) -> Result<ColabAccountSummary, DomainError> {
        let id = AccountId::parse(raw_account_id)?;
        let refresh_tok = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let acc = guard
                .colab_accounts
                .iter()
                .find(|a| a.id == id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "colab_account",
                    id: id.to_string(),
                })?;
            acc.refresh_token
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    DomainError::Validation(format!(
                        "account '{}' has no refresh_token stored",
                        acc.id
                    ))
                })?
        };

        let (client_id, client_secret) = self.resolve_oauth_client()?;
        let refreshed =
            self.oauth
                .refresh_access_token(&client_id, client_secret.as_deref(), &refresh_tok)?;

        let now = self.now();
        let (summary, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let acc = guard
                .colab_accounts
                .iter_mut()
                .find(|a| a.id == id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "colab_account",
                    id: id.to_string(),
                })?;
            acc.access_token = Some(refreshed.access_token);
            if let Some(new_rt) = refreshed.refresh_token {
                acc.refresh_token = Some(new_rt);
            }
            acc.last_verified_at = Some(now);
            acc.updated_at = now;
            (ColabAccountSummary::from(&*acc), guard.to_snapshot())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(summary)
    }

    /// Scans local `google-colab-cli` profile directories and imports/updates matching accounts.
    ///
    /// # Errors
    /// Returns `DomainError` if profile scanning or persistence fails.
    pub fn import_colab_cli_profiles(&self) -> Result<Vec<ColabAccountSummary>, DomainError> {
        let discovered = self.oauth.scan_cli_profiles()?;
        let mut imported = Vec::with_capacity(discovered.len());
        let now = self.now();

        for prof in discovered {
            let slug: String = prof
                .profile_name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let id = AccountId::parse(format!("cli-{slug}"))?;
            let mode = if prof.access_token.is_some() {
                ColabAuthMode::OAuthToken
            } else {
                ColabAuthMode::ColabCliProfile
            };
            let summary = self.upsert_colab_account(ColabAccount {
                id,
                email: prof.email,
                colab_profile: prof.profile_name,
                auth_mode: mode,
                access_token: prof.access_token,
                refresh_token: prof.refresh_token,
                subscription_tier: "cli_imported".to_string(),
                preferred_gpu: GpuType::T4,
                high_ram: false,
                background_execution: false,
                compute_units: None,
                active_gpu_sessions: 0,
                active_gpu_runtime_names: Vec::new(),
                enabled: true,
                cooldown_until: None,
                active_runtime_names: Vec::new(),
                last_verified_at: Some(now),
                created_at: now,
                updated_at: now,
            })?;
            imported.push(summary);
        }
        Ok(imported)
    }

    /// Explicitly exports an account's stored `access_token` and `COLAB_PROFILE` login command for copying.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if `raw_account_id` does not exist.
    pub fn export_account_token_bundle(
        &self,
        raw_account_id: &str,
    ) -> Result<AccountTokenBundle, DomainError> {
        let id = AccountId::parse(raw_account_id)?;
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        let acc = guard
            .colab_accounts
            .iter()
            .find(|a| a.id == id)
            .ok_or_else(|| DomainError::NotFound {
                kind: "colab_account",
                id: id.to_string(),
            })?;
        let quoted_profile = shell_single_quote(&acc.colab_profile);
        Ok(AccountTokenBundle {
            account_id: acc.id.clone(),
            colab_profile: acc.colab_profile.clone(),
            auth_mode: acc.auth_mode,
            access_token: acc.access_token.clone(),
            has_refresh_token: acc.refresh_token.as_ref().is_some_and(|s| !s.is_empty()),
            cli_login_cmd: format!("COLAB_PROFILE={quoted_profile} colab auth login"),
        })
    }
}

fn shell_single_quote(raw: &str) -> String {
    if !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_'))
    {
        return raw.to_string();
    }
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}
