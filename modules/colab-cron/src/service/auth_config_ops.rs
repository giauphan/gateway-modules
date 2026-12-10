//! Cluster Configuration Updates & Transport-Aware Worker/Admin Authorization.

use crate::domain::{DomainError, WorkerSelectionStrategy};
use crate::ports::ClusterConfig;
use crate::service::ColabCronService;
use crate::transport::crypto::constant_time_eq;
use serde_json::Value;

impl ColabCronService {
    /// Returns a copy of the active cluster configuration (for internal use).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if internal state lock is poisoned.
    pub fn get_config(&self) -> Result<ClusterConfig, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard.config.clone())
    }

    /// Updates cluster configuration fields and persists the snapshot.
    ///
    /// Preserves existing write-only secrets/tokens (`worker_registration_token`, `admin_api_token`,
    /// `oauth_client_id`, `oauth_client_secret`) when omitted or blank unless an explicit
    /// `clear_<field>: true` boolean is passed.
    ///
    /// # Errors
    /// Returns `DomainError` if configuration values are invalid or persistence fails.
    pub fn update_config(&self, patch: &Value) -> Result<ClusterConfig, DomainError> {
        let (updated, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;

            apply_scalar_config_patch(&mut guard.config, patch)?;
            apply_secret_config_patch(&mut guard.config, patch);

            (guard.config.clone(), guard.to_snapshot())
        };

        self.persist_snapshot(&snapshot)?;
        Ok(updated)
    }

    /// Verifies a worker registration/auth token when configured (trusted gateway mode).
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` if a cluster token is configured and doesn't match.
    pub fn authorize_worker_token(&self, presented: Option<&str>) -> Result<(), DomainError> {
        self.authorize_worker_token_strict(presented, false)
    }

    /// Verifies a worker registration/auth token, optionally failing closed when no token is configured.
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` on missing configuration (when `require_configured`) or mismatch.
    pub fn authorize_worker_token_strict(
        &self,
        presented: Option<&str>,
        require_configured: bool,
    ) -> Result<(), DomainError> {
        let expected = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard
                .config
                .worker_registration_token
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    std::env::var("COLAB_CRON_WORKER_TOKEN")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };
        verify_token_match(expected.as_deref(), presented, require_configured, "worker")
    }

    /// Verifies an admin API token (`ClusterConfig::admin_api_token` or `COLAB_CRON_ADMIN_TOKEN`).
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` on missing configuration (when `require_configured`) or mismatch.
    pub fn authorize_admin_token(
        &self,
        presented: Option<&str>,
        require_configured: bool,
    ) -> Result<(), DomainError> {
        let expected = {
            let guard = self
                .state
                .read()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            guard
                .config
                .admin_api_token
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    std::env::var("COLAB_CRON_ADMIN_TOKEN")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };
        verify_token_match(expected.as_deref(), presented, require_configured, "admin")
    }
}

fn verify_token_match(
    expected: Option<&str>,
    presented: Option<&str>,
    require_configured: bool,
    role: &str,
) -> Result<(), DomainError> {
    let Some(exp) = expected.map(str::trim).filter(|s| !s.is_empty()) else {
        if require_configured {
            return Err(DomainError::Unauthorized(format!(
                "{role} authorization token is not configured"
            )));
        }
        return Ok(());
    };
    let Some(got) = presented.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(DomainError::Unauthorized(format!(
            "missing {role} authorization token"
        )));
    };
    if !constant_time_eq(exp.as_bytes(), got.as_bytes()) {
        return Err(DomainError::Unauthorized(format!(
            "invalid {role} authorization token"
        )));
    }
    Ok(())
}

fn apply_scalar_config_patch(cfg: &mut ClusterConfig, patch: &Value) -> Result<(), DomainError> {
    if let Some(host) = patch.get("http_bind_host").and_then(Value::as_str) {
        let clean = host.trim();
        if clean.is_empty() || clean.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(DomainError::Validation(
                "http_bind_host must be a non-empty host or IP address".to_string(),
            ));
        }
        cfg.http_bind_host = clean.to_string();
    }
    if let Some(port) = patch.get("http_port").and_then(Value::as_u64) {
        cfg.http_port = u16::try_from(port)
            .map_err(|_| DomainError::Validation("http_port must be 0..=65535".to_string()))?;
    }
    if let Some(tick) = patch.get("tick_interval_secs").and_then(Value::as_u64) {
        cfg.tick_interval_secs = tick.clamp(1, 3600);
    }
    if let Some(hb) = patch.get("heartbeat_timeout_secs").and_then(Value::as_u64) {
        cfg.heartbeat_timeout_secs = hb.clamp(15, 3600);
    }
    if let Some(ttl) = patch
        .get("default_max_session_secs")
        .and_then(Value::as_u64)
    {
        cfg.default_max_session_secs = ttl.clamp(300, 86_400);
    }
    if let Some(strat_raw) = patch
        .get("worker_selection_strategy")
        .and_then(Value::as_str)
    {
        cfg.worker_selection_strategy =
            WorkerSelectionStrategy::parse(strat_raw).ok_or_else(|| {
                DomainError::Validation(format!("invalid worker_selection_strategy '{strat_raw}'"))
            })?;
    }
    if let Some(pub_url) = patch.get("public_orchestrator_url").and_then(Value::as_str) {
        let clean = pub_url.trim();
        if !clean.is_empty()
            && (!clean.starts_with("http://") && !clean.starts_with("https://")
                || clean.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            return Err(DomainError::Validation(
                "public_orchestrator_url must use http:// or https://".to_string(),
            ));
        }
        cfg.public_orchestrator_url = clean.to_string();
    }
    if let Some(proxy) = patch.get("proxy_url").and_then(Value::as_str) {
        let clean = proxy.trim();
        if !clean.is_empty() && clean.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(DomainError::Validation(
                "proxy_url cannot contain whitespace or control characters".to_string(),
            ));
        }
        cfg.proxy_url = clean.to_string();
    }
    if let Some(allow_priv) = patch
        .get("allow_private_endpoints")
        .and_then(Value::as_bool)
    {
        cfg.allow_private_endpoints = allow_priv;
    }
    Ok(())
}

fn apply_secret_config_patch(cfg: &mut ClusterConfig, patch: &Value) {
    update_optional_secret(
        &mut cfg.worker_registration_token,
        patch,
        "worker_registration_token",
        "clear_worker_registration_token",
    );
    update_optional_secret(
        &mut cfg.admin_api_token,
        patch,
        "admin_api_token",
        "clear_admin_api_token",
    );
    update_optional_secret(
        &mut cfg.oauth_client_id,
        patch,
        "oauth_client_id",
        "clear_oauth_client_id",
    );
    update_optional_secret(
        &mut cfg.oauth_client_secret,
        patch,
        "oauth_client_secret",
        "clear_oauth_client_secret",
    );
}

fn update_optional_secret(
    slot: &mut Option<String>,
    patch: &Value,
    field_key: &str,
    clear_key: &str,
) {
    if patch.get(clear_key).and_then(Value::as_bool) == Some(true) {
        *slot = None;
        return;
    }
    if let Some(raw) = patch.get(field_key).and_then(Value::as_str) {
        let clean = raw.trim();
        if !clean.is_empty() {
            *slot = Some(clean.to_string());
        }
    }
}
