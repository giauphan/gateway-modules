//! Google `OAuth2` PKCE Flow, Token Refresh, `colab-cli` Import, and Explicit Token Export.

use crate::domain::{
    AccountId, ColabAccount, ColabAccountSummary, ColabAuthMode, DomainError, GpuType,
};
use crate::service::ColabCronService;
use crate::transport::oauth::{
    discover_colab_cli_oauth_client, generate_pkce_and_state, url_encode_component,
};
use serde::Serialize;

const OAUTH_FLOW_TTL_SECS: u64 = 600;
const OAUTH_COMPLETED_TTL_SECS: u64 = 180;
const MAX_COMPLETED_OAUTH_ENTRIES: usize = 64;
const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const REMOTE_REDIRECT_URI: &str = "https://sdk.cloud.google.com/applicationdefaultauthcode.html";
const COLAB_SCOPES: &str =
    "https://www.googleapis.com/auth/colaboratory https://www.googleapis.com/auth/userinfo.email";
const COLAB_REMOTE_SCOPES: &str = "openid https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/colaboratory https://www.googleapis.com/auth/drive.file";

#[derive(Debug, Clone)]
pub struct PendingOAuthFlow {
    pub state: String,
    pub account_id: AccountId,
    pub auto_derive_id: bool,
    pub preferred_gpu: GpuType,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct CompletedOAuthFlow {
    pub state: String,
    pub account_id: AccountId,
    pub email: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OAuthFlowStatus {
    pub status: &'static str,
    pub account_id: Option<AccountId>,
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OAuthStartResult {
    pub account_id: AccountId,
    pub state: String,
    pub auth_url: String,
    pub redirect_uri: String,
    pub flow_mode: String,
    pub oauth_source: String,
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
    /// Returns `(ready, source)` where `source` is `"custom"`, `"colab_cli"`, or `"none"`.
    #[must_use]
    pub fn oauth_readiness(&self) -> (bool, &'static str) {
        match self.resolve_oauth_client() {
            Ok((_, _, source, _)) => (true, source),
            Err(_) => (false, "none"),
        }
    }

    fn resolve_oauth_client(
        &self,
    ) -> Result<(String, Option<String>, &'static str, bool), DomainError> {
        let cfg = self.get_config()?;
        let custom_id = cfg
            .oauth_client_id
            .or_else(|| std::env::var("COLAB_OAUTH_CLIENT_ID").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(client_id) = custom_id {
            let client_secret = cfg
                .oauth_client_secret
                .or_else(|| std::env::var("COLAB_OAUTH_CLIENT_SECRET").ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            return Ok((client_id, client_secret, "custom", false));
        }
        if let Some(cli) = discover_colab_cli_oauth_client() {
            return Ok((
                cli.client_id,
                cli.client_secret,
                "colab_cli",
                cli.supports_remote_redirect,
            ));
        }
        Err(DomainError::Validation(
            "oauth_client_id is not configured (set in Config, COLAB_OAUTH_CLIENT_ID, or install google-colab-cli)"
                .to_string(),
        ))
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
        self.start_oauth_login_with_options(
            raw_account_id,
            redirect_uri,
            preferred_gpu,
            false,
            None,
        )
    }

    /// Starts a Google `OAuth2` PKCE login flow with explicit `auto_derive_id` and `force_remote` options.
    ///
    /// When using the auto-discovered `colab-cli` client (or when `force_remote == Some(true)`),
    /// generates a remote copy-paste login link (`sdk.cloud.google.com/applicationdefaultauthcode.html`)
    /// so users can click the link in any browser and paste back the code with zero OAuth setup.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if no OAuth client is available or inputs are invalid.
    pub fn start_oauth_login_with_options(
        &self,
        raw_account_id: &str,
        redirect_uri: &str,
        preferred_gpu: GpuType,
        auto_derive_id: bool,
        force_remote: Option<bool>,
    ) -> Result<OAuthStartResult, DomainError> {
        let account_id = AccountId::parse(raw_account_id)?;
        let (client_id, _, oauth_source, supports_remote_redirect) = self.resolve_oauth_client()?;
        let use_remote = force_remote
            .unwrap_or_else(|| supports_remote_redirect && !is_loopback_redirect_uri(redirect_uri));

        let effective_redirect = if use_remote {
            REMOTE_REDIRECT_URI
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
                auto_derive_id,
                preferred_gpu,
                code_verifier,
                redirect_uri: effective_redirect.to_string(),
                expires_at,
            });
        }

        let scopes = if use_remote || oauth_source == "colab_cli" {
            COLAB_REMOTE_SCOPES
        } else {
            COLAB_SCOPES
        };
        let extra = if use_remote {
            "&token_usage=remote"
        } else {
            ""
        };
        let auth_url = format!(
            "{GOOGLE_AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&access_type=offline&prompt={}{extra}&code_challenge={}&code_challenge_method=S256&state={}",
            url_encode_component(&client_id),
            url_encode_component(effective_redirect),
            url_encode_component(scopes),
            url_encode_component("consent select_account"),
            url_encode_component(&code_challenge),
            url_encode_component(&state),
        );

        Ok(OAuthStartResult {
            account_id,
            state,
            auth_url,
            redirect_uri: effective_redirect.to_string(),
            flow_mode: if use_remote { "remote" } else { "popup" }.to_string(),
            oauth_source: oauth_source.to_string(),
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

        let (client_id, client_secret, _, _) = self.resolve_oauth_client()?;
        let tok = self.oauth.exchange_code(
            &client_id,
            client_secret.as_deref(),
            code,
            &flow.code_verifier,
            &flow.redirect_uri,
        )?;

        let final_id = if flow.auto_derive_id {
            derive_email_account_id(tok.email.as_deref()).unwrap_or(flow.account_id)
        } else {
            flow.account_id
        };
        let profile = tok
            .email
            .clone()
            .unwrap_or_else(|| final_id.as_str().to_string());
        let summary = self.upsert_colab_account(ColabAccount {
            id: final_id,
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
        })?;

        if let Ok(mut guard) = self.state.write() {
            guard.completed_oauth.retain(|c| c.expires_at > now);
            if guard.completed_oauth.len() >= MAX_COMPLETED_OAUTH_ENTRIES {
                guard.completed_oauth.remove(0);
            }
            guard.completed_oauth.push(CompletedOAuthFlow {
                state: flow.state,
                account_id: summary.id.clone(),
                email: summary.email.clone(),
                expires_at: now.saturating_add(OAUTH_COMPLETED_TTL_SECS),
            });
        }

        Ok(summary)
    }

    /// Checks whether an in-flight `OAuth2` login identified by `state_param` is pending or completed.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn get_oauth_flow_status(&self, state_param: &str) -> Result<OAuthFlowStatus, DomainError> {
        let now = self.now();
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        if let Some(done) = guard.completed_oauth.iter().find(|c| {
            c.expires_at > now
                && crate::transport::crypto::constant_time_eq(
                    c.state.as_bytes(),
                    state_param.as_bytes(),
                )
        }) {
            return Ok(OAuthFlowStatus {
                status: "completed",
                account_id: Some(done.account_id.clone()),
                email: done.email.clone(),
            });
        }
        if guard.pending_oauth.iter().any(|f| {
            f.expires_at > now
                && crate::transport::crypto::constant_time_eq(
                    f.state.as_bytes(),
                    state_param.as_bytes(),
                )
        }) {
            return Ok(OAuthFlowStatus {
                status: "pending",
                account_id: None,
                email: None,
            });
        }
        Ok(OAuthFlowStatus {
            status: "not_found",
            account_id: None,
            email: None,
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

        let (client_id, client_secret, _, _) = self.resolve_oauth_client()?;
        let refreshed =
            self.oauth
                .refresh_access_token(&client_id, client_secret.as_deref(), &refresh_tok)?;

        let now = self.now();
        self.mutate_and_persist(|state| {
            let acc = state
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
            Ok((ColabAccountSummary::from(&*acc), true))
        })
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

fn is_loopback_redirect_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1"
}

fn derive_email_account_id(email: Option<&str>) -> Option<AccountId> {
    let local = email?.split('@').next()?.trim();
    let mut slug: String = local
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while slug.contains("..") {
        slug = slug.replace("..", ".");
    }
    let clean = slug.trim_matches(|c| c == '.' || c == '-');
    if clean.is_empty() {
        return None;
    }
    let bounded: String = clean.chars().take(64).collect();
    AccountId::parse(bounded).ok()
}
