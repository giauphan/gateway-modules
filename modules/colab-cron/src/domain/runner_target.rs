//! Domain Entity: Persisted GitHub Actions Self-Hosted Runner Target (`SavedRunnerTarget`).

use crate::domain::{DomainError, GpuType};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_SAVED_RUNNER_TARGETS: usize = 64;
pub const MAX_TARGET_RUNNERS: usize = 32;
pub const DEFAULT_KEEP_ALIVE_INTERVAL_SECS: u64 = 120;
pub const MIN_KEEP_ALIVE_INTERVAL_SECS: u64 = 60;
pub const MAX_KEEP_ALIVE_INTERVAL_SECS: u64 = 3600;
pub const REGISTRATION_TOKEN_FRESH_TTL_SECS: u64 = 2700;

/// Persisted GitHub Repo/Org runner configuration stored in SQLite (`ClusterSnapshot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedRunnerTarget {
    pub id: String,
    pub repo_full_name: String,
    pub runner_name: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default = "default_cpu_gpu")]
    pub gpu: GpuType,
    #[serde(default = "default_runner_count")]
    pub count: usize,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default = "default_github_secret_name")]
    pub github_secret_name: String,
    /// Optional write-only GitHub registration token (expires after 1h per GitHub policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_token: Option<String>,
    /// Enables 24/7 background watchdog reconciliation via saved GitHub PAT.
    #[serde(default)]
    pub keep_alive: bool,
    /// Watchdog check interval in seconds (clamped 60..=3600, default 300).
    #[serde(default = "default_keep_alive_interval_secs")]
    pub check_interval_secs: u64,
    #[serde(default)]
    pub last_checked_at: Option<u64>,
    #[serde(default)]
    pub last_online_count: Option<usize>,
    #[serde(default)]
    pub last_heal_message: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub slot_accounts: BTreeMap<String, String>,
    pub updated_at: u64,
}

/// Real-time GitHub Actions self-hosted runner counts queried live from GitHub API,
/// enriched with local Colab session boot markers (`booting`) while `./config.sh` registers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveRunnerCounts {
    pub active: usize,
    pub idle: usize,
    pub offline: usize,
    #[serde(default)]
    pub booting: usize,
}

/// Redacted API view of `SavedRunnerTarget` that never exposes raw registration tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedRunnerTargetSummary {
    pub id: String,
    pub repo_full_name: String,
    pub runner_name: String,
    pub labels: Vec<String>,
    pub gpu: GpuType,
    pub count: usize,
    pub account_id: Option<String>,
    pub ephemeral: bool,
    pub github_secret_name: String,
    pub has_registration_token: bool,
    pub keep_alive: bool,
    pub check_interval_secs: u64,
    pub last_checked_at: Option<u64>,
    pub last_online_count: Option<usize>,
    pub last_heal_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_counts: Option<LiveRunnerCounts>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub slot_accounts: BTreeMap<String, String>,
    pub updated_at: u64,
}

impl SavedRunnerTarget {
    #[must_use]
    pub fn to_summary(&self) -> SavedRunnerTargetSummary {
        SavedRunnerTargetSummary {
            id: self.id.clone(),
            repo_full_name: self.repo_full_name.clone(),
            runner_name: self.runner_name.clone(),
            labels: self.labels.clone(),
            gpu: self.gpu.clone(),
            count: self.count,
            account_id: self.account_id.clone(),
            ephemeral: self.ephemeral,
            github_secret_name: self.github_secret_name.clone(),
            has_registration_token: self
                .registration_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty()),
            keep_alive: self.keep_alive,
            check_interval_secs: self.check_interval_secs,
            last_checked_at: self.last_checked_at,
            last_online_count: self.last_online_count,
            last_heal_message: self.last_heal_message.clone(),
            live_counts: None,
            slot_accounts: self.slot_accounts.clone(),
            updated_at: self.updated_at,
        }
    }

    /// Derives a deterministic, URL-safe target ID from `repo_full_name` (e.g. `giauphan/repo` -> `giauphan-repo`).
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if the sanitized ID is empty.
    pub fn derive_id(raw_id: Option<&str>, repo_full_name: &str) -> Result<String, DomainError> {
        let source = raw_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(repo_full_name);
        let mut out = String::with_capacity(source.len());
        for ch in source.chars() {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
                out.push(ch.to_ascii_lowercase());
            } else if !out.ends_with('-') {
                out.push('-');
            }
        }
        let cleaned = out.trim_matches('-').to_string();
        if cleaned.is_empty() || cleaned.len() > 128 {
            return Err(DomainError::Validation(
                "runner target id must be 1..=128 valid characters".to_string(),
            ));
        }
        Ok(cleaned)
    }
}

fn default_cpu_gpu() -> GpuType {
    GpuType::Cpu
}

const fn default_runner_count() -> usize {
    1
}

fn default_github_secret_name() -> String {
    "GITHUB_TOKEN".to_string()
}

const fn default_keep_alive_interval_secs() -> u64 {
    DEFAULT_KEEP_ALIVE_INTERVAL_SECS
}
