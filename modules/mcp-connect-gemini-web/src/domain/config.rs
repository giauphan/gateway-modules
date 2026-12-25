//! Domain configuration model and workspace boundary resolution.

use super::{DomainError, DEFAULT_CLOUDFLARED_BIN, MIN_TIMEOUT_SEC};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeConfig {
    pub host: String,
    pub port: u16,
    pub agy_bin: String,
    pub allowed_root: PathBuf,
    pub default_workdir: PathBuf,
    pub max_output_chars: usize,
    pub default_timeout_sec: u64,
    pub max_timeout_sec: u64,
    pub allow_skip_permissions: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_secret: Option<String>,
    #[serde(default = "default_cloudflared_bin")]
    pub cloudflared_bin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_tunnel_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_public_hostname: Option<String>,
    #[serde(default)]
    pub cloudflare_auto_start: bool,
    #[serde(default)]
    pub ssh_allowed_hosts: Vec<String>,
}

fn default_cloudflared_bin() -> String {
    DEFAULT_CLOUDFLARED_BIN.to_string()
}

impl BridgeConfig {
    /// Clamps a requested timeout into `[MIN_TIMEOUT_SEC, self.max_timeout_sec]`.
    #[must_use]
    pub fn clamp_timeout(&self, requested: Option<u64>) -> u64 {
        let max_t = self.max_timeout_sec.max(MIN_TIMEOUT_SEC);
        let raw = requested.unwrap_or(self.default_timeout_sec);
        raw.clamp(MIN_TIMEOUT_SEC, max_t)
    }

    /// Resolves and canonicalizes a requested workspace directory, enforcing
    /// that the resolved path stays strictly within `self.allowed_root`.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidParam`] if the directory does not exist,
    /// is not a directory, or escapes `allowed_root`.
    pub fn resolve_workdir(&self, raw_workdir: Option<&str>) -> Result<PathBuf, DomainError> {
        let canonical_root =
            std::fs::canonicalize(&self.allowed_root).unwrap_or_else(|_| self.allowed_root.clone());

        let candidate = match raw_workdir.map(str::trim).filter(|s| !s.is_empty()) {
            None => self.default_workdir.clone(),
            Some(raw) => {
                let p = Path::new(raw);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    canonical_root.join(p)
                }
            }
        };

        let target = std::fs::canonicalize(&candidate).map_err(|_| {
            DomainError::InvalidParam(format!(
                "workdir '{}' does not exist or is not accessible",
                candidate.display()
            ))
        })?;

        if !target.starts_with(&canonical_root) {
            return Err(DomainError::InvalidParam(format!(
                "workdir '{}' is outside ALLOWED_ROOT ({})",
                raw_workdir.unwrap_or_default(),
                canonical_root.display()
            )));
        }

        if !target.is_dir() {
            return Err(DomainError::InvalidParam(format!(
                "workdir '{}' does not exist or is not a directory",
                target.display()
            )));
        }

        Ok(target)
    }

    /// Returns a redacted copy safe for HTTP JSON responses (never exposes secrets).
    #[must_use]
    pub fn redacted_json(&self, secret_configured: bool, secret_preview: &str) -> Value {
        let cf_token_configured = self
            .cloudflare_tunnel_token
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        json!({
            "host": self.host,
            "port": self.port,
            "agy_bin": self.agy_bin,
            "allowed_root": self.allowed_root.display().to_string(),
            "default_workdir": self.default_workdir.display().to_string(),
            "max_output_chars": self.max_output_chars,
            "default_timeout_sec": self.default_timeout_sec,
            "max_timeout_sec": self.max_timeout_sec,
            "allow_skip_permissions": self.allow_skip_permissions,
            "secret_configured": secret_configured,
            "secret_preview": secret_preview,
            "cloudflared_bin": self.cloudflared_bin,
            "cloudflare_tunnel_token_configured": cf_token_configured,
            "cloudflare_public_hostname": self.cloudflare_public_hostname,
            "cloudflare_auto_start": self.cloudflare_auto_start,
            "ssh_allowed_hosts": self.ssh_allowed_hosts,
        })
    }

    /// Returns the local HTTP origin URL (`http://<host>:<port>`).
    #[must_use]
    pub fn local_http_url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }
}
