//! Multi-Account Google Colab Login & GitHub Self-Hosted Repo Link Domain Models.

use crate::domain::error::DomainError;
use crate::domain::ids::{PipelineId, SecretName};
use crate::domain::worker::GpuType;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

fn validate_account_or_link_id(raw: &str, kind: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(DomainError::InvalidIdentifier {
            value: raw.to_string(),
            reason: if kind == "account" {
                "account id must match [A-Za-z0-9_.-]{1,64}"
            } else {
                "github link id must match [A-Za-z0-9_.-]{1,64}"
            },
        });
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(String);

impl AccountId {
    /// Parses and validates a Colab account identifier.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidIdentifier` if empty, over-length, or unsafe.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        validate_account_or_link_id(raw.as_ref(), "account").map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for AccountId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitHubRepoLinkId(String);

impl GitHubRepoLinkId {
    /// Parses and validates a GitHub repo link identifier.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidIdentifier` if empty, over-length, or unsafe.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        validate_account_or_link_id(raw.as_ref(), "link").map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GitHubRepoLinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for GitHubRepoLinkId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for GitHubRepoLinkId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ColabAuthMode {
    /// Direct Google Colab REST API (`colaboratory.googleapis.com/v1beta`) using `OAuth2` Bearer token.
    #[default]
    OAuthToken,
    /// Official `google-colab-cli` isolated profile (`COLAB_PROFILE=<profile>`).
    ColabCliProfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColabAccount {
    pub id: AccountId,
    pub email: Option<String>,
    pub colab_profile: String,
    pub auth_mode: ColabAuthMode,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub subscription_tier: String,
    pub preferred_gpu: GpuType,
    pub enabled: bool,
    pub cooldown_until: Option<u64>,
    pub active_runtime_names: Vec<String>,
    pub last_verified_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Safe public view of `ColabAccount` that never exposes `access_token` or `refresh_token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColabAccountSummary {
    pub id: AccountId,
    pub email: Option<String>,
    pub colab_profile: String,
    pub auth_mode: ColabAuthMode,
    pub has_access_token: bool,
    pub has_refresh_token: bool,
    pub subscription_tier: String,
    pub preferred_gpu: GpuType,
    pub enabled: bool,
    pub cooldown_until: Option<u64>,
    pub active_runtime_names: Vec<String>,
    pub last_verified_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl From<&ColabAccount> for ColabAccountSummary {
    fn from(a: &ColabAccount) -> Self {
        Self {
            id: a.id.clone(),
            email: a.email.clone(),
            colab_profile: a.colab_profile.clone(),
            auth_mode: a.auth_mode,
            has_access_token: a.access_token.as_ref().is_some_and(|t| !t.is_empty()),
            has_refresh_token: a.refresh_token.as_ref().is_some_and(|t| !t.is_empty()),
            subscription_tier: a.subscription_tier.clone(),
            preferred_gpu: a.preferred_gpu.clone(),
            enabled: a.enabled,
            cooldown_until: a.cooldown_until,
            active_runtime_names: a.active_runtime_names.clone(),
            last_verified_at: a.last_verified_at,
            created_at: a.created_at,
            updated_at: a.updated_at,
        }
    }
}

impl ColabAccount {
    /// Validates account fields (`colab_profile`, optional email, and auth credentials).
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if profile is empty or email is malformed.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.colab_profile.trim().is_empty() || self.colab_profile.len() > 128 {
            return Err(DomainError::Validation(
                "colab_profile must be 1..=128 characters".to_string(),
            ));
        }
        if let Some(ref em) = self.email {
            let trimmed = em.trim();
            if !trimmed.is_empty() && (!trimmed.contains('@') || !trimmed.contains('.')) {
                return Err(DomainError::Validation(format!(
                    "invalid Google account email '{em}'"
                )));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn is_available(&self, now_secs: u64) -> bool {
        self.enabled && self.cooldown_until.is_none_or(|until| now_secs >= until)
    }
}

/// Maps a GitHub repository (`owner/repo`) + CI pipeline to one or more logged-in Google Colab accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRepoLink {
    pub id: GitHubRepoLinkId,
    pub repo_full_name: String,
    pub repo_url: String,
    pub pipeline_id: PipelineId,
    pub colab_account_ids: Vec<AccountId>,
    pub branch_filter: String,
    pub auto_provision_runtime: bool,
    pub preferred_gpu: GpuType,
    pub webhook_secret_name: Option<SecretName>,
    pub enabled: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

impl GitHubRepoLink {
    /// Validates `repo_full_name` (`owner/repo`), `branch_filter`, and linked account IDs.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` when `repo_full_name` is invalid or `colab_account_ids` is empty.
    pub fn validate(&mut self) -> Result<(), DomainError> {
        let clean_repo = self.repo_full_name.trim().trim_matches('/');
        let Some((owner, repo)) = clean_repo.split_once('/') else {
            return Err(DomainError::Validation(format!(
                "repo_full_name '{}' must be in 'owner/repo' format",
                self.repo_full_name
            )));
        };
        if owner.is_empty()
            || repo.is_empty()
            || repo.contains('/')
            || owner.bytes().any(|b| b.is_ascii_whitespace())
            || repo.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(DomainError::Validation(format!(
                "invalid GitHub repo_full_name '{}'",
                self.repo_full_name
            )));
        }
        let normalized = format!("{owner}/{repo}");
        self.repo_full_name = normalized;
        if self.repo_url.trim().is_empty() {
            self.repo_url = format!("https://github.com/{}", self.repo_full_name);
        }
        if self.branch_filter.trim().is_empty() {
            self.branch_filter = "*".to_string();
        }
        if self.colab_account_ids.is_empty() {
            return Err(DomainError::Validation(
                "github repo link must bind at least one colab_account_id".to_string(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn matches_branch(&self, branch: &str) -> bool {
        let filter = self.branch_filter.trim();
        if filter.is_empty() || filter == "*" {
            return true;
        }
        if let Some(prefix) = filter.strip_suffix('*') {
            return branch.starts_with(prefix);
        }
        filter == branch
    }
}
