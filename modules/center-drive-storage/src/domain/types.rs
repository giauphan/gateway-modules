//! Core domain records, configuration schemas, quota-drop alerts, and redacted summaries.

use serde::{Deserialize, Serialize};

use super::errors::DomainError;
use super::paths::{AccountId, VirtualPath};

pub const MODULE_ID: &str = "center-drive-storage";
pub const MODULE_NAMESPACE: &str = "/custom/center-drive-storage";
pub const DEFAULT_DRIVE_LIMIT_BYTES: u64 = 15 * 1024 * 1024 * 1024;
pub const DEFAULT_RESERVE_MARGIN_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_FILL_RATIO: f64 = 0.95;
pub const DEFAULT_QUOTA_SYNC_INTERVAL_SECS: u64 = 900;
pub const DEFAULT_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_FAILOVER_ATTEMPTS: usize = 3;
pub const DEFAULT_ROOT_FOLDER_NAME: &str = "CenterDriveStorage";
pub const LEASE_SENTINEL_UPLOAD: &str = "LEASE_CENTER_DRIVE_UPLOAD_V1";
pub const LEASE_SENTINEL_REBALANCE: &str = "LEASE_CENTER_DRIVE_REBALANCE_V1";

const fn default_quota_sync_interval_secs() -> u64 {
    DEFAULT_QUOTA_SYNC_INTERVAL_SECS
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllocationStrategy {
    #[default]
    MostFreeSpace,
    WeightedFreeRatio,
    FolderAffinity,
    RoundRobin,
}

impl AllocationStrategy {
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "weighted_free_ratio" | "weighted" => Self::WeightedFreeRatio,
            "folder_affinity" | "affinity" => Self::FolderAffinity,
            "round_robin" | "rr" => Self::RoundRobin,
            _ => Self::MostFreeSpace,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MostFreeSpace => "most_free_space",
            Self::WeightedFreeRatio => "weighted_free_ratio",
            Self::FolderAffinity => "folder_affinity",
            Self::RoundRobin => "round_robin",
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderPlacementPolicy {
    #[default]
    AutoBalance,
    FolderAffinity,
    PinnedAccount,
}

impl FolderPlacementPolicy {
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "folder_affinity" | "affinity" => Self::FolderAffinity,
            "pinned_account" | "pinned" | "pin_account" => Self::PinnedAccount,
            _ => Self::AutoBalance,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoBalance => "auto_balance",
            Self::FolderAffinity => "folder_affinity",
            Self::PinnedAccount => "pinned_account",
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveAuthMode {
    #[default]
    OAuthPkce,
    DirectToken,
    ImportedProfile,
}

impl DriveAuthMode {
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "direct_token" | "token" => Self::DirectToken,
            "imported_profile" | "profile" => Self::ImportedProfile,
            _ => Self::OAuthPkce,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OAuthPkce => "oauth_pkce",
            Self::DirectToken => "direct_token",
            Self::ImportedProfile => "imported_profile",
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountHealthStatus {
    Healthy,
    NearFull,
    QuotaExceeded,
    Cooldown,
    AuthExpired,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaDropAlert {
    pub id: String,
    pub account_id: AccountId,
    pub email: String,
    pub previous_limit_bytes: u64,
    pub new_limit_bytes: u64,
    pub usage_bytes: u64,
    pub over_quota: bool,
    pub auto_evacuated_files: usize,
    pub auto_evacuated_bytes: u64,
    pub detected_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveAccountRecord {
    pub id: AccountId,
    pub email: String,
    pub display_name: String,
    pub auth_mode: DriveAuthMode,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub token_expires_at: Option<u64>,
    pub quota_limit_bytes: u64,
    pub quota_used_bytes: u64,
    pub quota_trash_bytes: u64,
    pub reserved_bytes: u64,
    pub weight: u32,
    pub enabled: bool,
    pub root_drive_folder_id: Option<String>,
    pub cooldown_until: Option<u64>,
    pub cooldown_reason: Option<String>,
    pub upload_count: u64,
    pub last_assigned_at: Option<u64>,
    pub last_synced_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl DriveAccountRecord {
    pub fn has_usable_credentials(&self) -> bool {
        let has_access = self
            .access_token
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_refresh = self
            .refresh_token
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        has_access || has_refresh
    }

    pub const fn committed_bytes(&self) -> u64 {
        self.quota_used_bytes.saturating_add(self.reserved_bytes)
    }

    pub const fn effective_free_bytes(&self, reserve_margin_bytes: u64) -> u64 {
        self.quota_limit_bytes
            .saturating_sub(self.committed_bytes())
            .saturating_sub(reserve_margin_bytes)
    }

    #[allow(clippy::cast_precision_loss)]
    pub fn fill_ratio(&self) -> f64 {
        if self.quota_limit_bytes == 0 {
            return 1.0;
        }
        (self.committed_bytes() as f64) / (self.quota_limit_bytes as f64)
    }

    #[allow(clippy::cast_precision_loss)]
    pub fn projected_fill_ratio(&self, extra_bytes: u64) -> f64 {
        if self.quota_limit_bytes == 0 {
            return 1.0;
        }
        (self.committed_bytes().saturating_add(extra_bytes) as f64)
            / (self.quota_limit_bytes as f64)
    }

    pub fn health_status(
        &self,
        now: u64,
        reserve_margin_bytes: u64,
        max_fill_ratio: f64,
    ) -> AccountHealthStatus {
        if !self.enabled {
            return AccountHealthStatus::Disabled;
        }
        if !self.has_usable_credentials() {
            return AccountHealthStatus::AuthExpired;
        }
        if let Some(until) = self.cooldown_until {
            if until > now {
                return match self.cooldown_reason.as_deref() {
                    Some("auth_expired") => AccountHealthStatus::AuthExpired,
                    Some("quota_exceeded") => AccountHealthStatus::QuotaExceeded,
                    _ => AccountHealthStatus::Cooldown,
                };
            }
        }
        if self.committed_bytes() >= self.quota_limit_bytes && self.quota_limit_bytes > 0 {
            return AccountHealthStatus::QuotaExceeded;
        }
        if self.effective_free_bytes(reserve_margin_bytes) == 0
            || self.fill_ratio() >= max_fill_ratio
        {
            return AccountHealthStatus::NearFull;
        }
        AccountHealthStatus::Healthy
    }

    pub fn is_eligible_for_bytes(
        &self,
        size_bytes: u64,
        now: u64,
        reserve_margin_bytes: u64,
        max_fill_ratio: f64,
    ) -> bool {
        if !matches!(
            self.health_status(now, reserve_margin_bytes, max_fill_ratio),
            AccountHealthStatus::Healthy
        ) {
            return false;
        }
        if self.effective_free_bytes(reserve_margin_bytes) < size_bytes {
            return false;
        }
        size_bytes == 0 || self.projected_fill_ratio(size_bytes) <= max_fill_ratio
    }

    pub fn to_summary(
        &self,
        now: u64,
        reserve_margin_bytes: u64,
        max_fill_ratio: f64,
    ) -> DriveAccountSummary {
        DriveAccountSummary {
            id: self.id.clone(),
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            auth_mode: self.auth_mode,
            has_access_token: self
                .access_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            has_refresh_token: self
                .refresh_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            token_expires_at: self.token_expires_at,
            quota_limit_bytes: self.quota_limit_bytes,
            quota_used_bytes: self.quota_used_bytes,
            quota_trash_bytes: self.quota_trash_bytes,
            reserved_bytes: self.reserved_bytes,
            effective_free_bytes: self.effective_free_bytes(reserve_margin_bytes),
            fill_ratio: self.fill_ratio(),
            health_status: self.health_status(now, reserve_margin_bytes, max_fill_ratio),
            weight: self.weight.max(1),
            enabled: self.enabled,
            root_drive_folder_id: self.root_drive_folder_id.clone(),
            cooldown_until: self.cooldown_until.filter(|&u| u > now),
            cooldown_reason: if self.cooldown_until.is_some_and(|u| u > now) {
                self.cooldown_reason.clone()
            } else {
                None
            },
            upload_count: self.upload_count,
            last_assigned_at: self.last_assigned_at,
            last_synced_at: self.last_synced_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveAccountSummary {
    pub id: AccountId,
    pub email: String,
    pub display_name: String,
    pub auth_mode: DriveAuthMode,
    pub has_access_token: bool,
    pub has_refresh_token: bool,
    pub token_expires_at: Option<u64>,
    pub quota_limit_bytes: u64,
    pub quota_used_bytes: u64,
    pub quota_trash_bytes: u64,
    pub reserved_bytes: u64,
    pub effective_free_bytes: u64,
    pub fill_ratio: f64,
    pub health_status: AccountHealthStatus,
    pub weight: u32,
    pub enabled: bool,
    pub root_drive_folder_id: Option<String>,
    pub cooldown_until: Option<u64>,
    pub cooldown_reason: Option<String>,
    pub upload_count: u64,
    pub last_assigned_at: Option<u64>,
    pub last_synced_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualFolder {
    pub id: String,
    pub path: VirtualPath,
    pub placement_policy: FolderPlacementPolicy,
    pub preferred_account_id: Option<AccountId>,
    pub file_count: u64,
    pub total_bytes: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderBinding {
    pub folder_id: String,
    pub folder_path: String,
    pub account_id: AccountId,
    pub drive_folder_id: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredFileRecord {
    pub id: String,
    pub file_name: String,
    pub virtual_folder_id: String,
    pub virtual_folder_path: String,
    pub virtual_full_path: String,
    pub account_id: AccountId,
    pub account_email: String,
    pub drive_file_id: String,
    pub drive_folder_id: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub web_view_link: Option<String>,
    pub web_content_link: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CenterDriveConfig {
    pub strategy: AllocationStrategy,
    pub reserve_margin_bytes: u64,
    pub max_fill_ratio: f64,
    #[serde(default = "default_quota_sync_interval_secs")]
    pub quota_sync_interval_secs: u64,
    #[serde(default = "default_true")]
    pub auto_rebalance_on_quota_drop: bool,
    pub max_file_bytes: usize,
    pub max_failover_attempts: usize,
    pub root_folder_name: String,
    pub quota_project_id: Option<String>,
    pub allow_url_fetch: bool,
    pub http_host: String,
    pub http_port: u16,
    pub public_base_url: String,
    pub oauth_client_id: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub admin_token: Option<String>,
}

impl Default for CenterDriveConfig {
    fn default() -> Self {
        Self {
            strategy: AllocationStrategy::MostFreeSpace,
            reserve_margin_bytes: DEFAULT_RESERVE_MARGIN_BYTES,
            max_fill_ratio: DEFAULT_MAX_FILL_RATIO,
            quota_sync_interval_secs: DEFAULT_QUOTA_SYNC_INTERVAL_SECS,
            auto_rebalance_on_quota_drop: true,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_failover_attempts: DEFAULT_MAX_FAILOVER_ATTEMPTS,
            root_folder_name: DEFAULT_ROOT_FOLDER_NAME.to_string(),
            quota_project_id: None,
            allow_url_fetch: true,
            http_host: "127.0.0.1".to_string(),
            http_port: 0,
            public_base_url: String::new(),
            oauth_client_id: None,
            oauth_client_secret: None,
            admin_token: None,
        }
    }
}

impl CenterDriveConfig {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(0.05..=0.999).contains(&self.max_fill_ratio) {
            return Err(DomainError::Validation(
                "max_fill_ratio must be within 0.05..=0.999".to_string(),
            ));
        }
        if self.quota_sync_interval_secs != 0
            && !(60..=86_400).contains(&self.quota_sync_interval_secs)
        {
            return Err(DomainError::Validation(
                "quota_sync_interval_secs must be 0 (disabled) or within 60..=86400".to_string(),
            ));
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > 512 * 1024 * 1024 {
            return Err(DomainError::Validation(
                "max_file_bytes must be within 1..=536870912".to_string(),
            ));
        }
        if self.max_failover_attempts == 0 || self.max_failover_attempts > 16 {
            return Err(DomainError::Validation(
                "max_failover_attempts must be within 1..=16".to_string(),
            ));
        }
        let root = self.root_folder_name.trim();
        if root.is_empty()
            || root.len() > 128
            || root.contains('/')
            || root.contains('\\')
            || root.chars().any(char::is_control)
        {
            return Err(DomainError::Validation(
                "root_folder_name must be 1..=128 valid characters without slashes".to_string(),
            ));
        }
        if let Some(ref proj) = self.quota_project_id {
            let trimmed = proj.trim();
            let valid = !trimmed.is_empty()
                && trimmed.len() <= 128
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
            if !valid {
                return Err(DomainError::Validation(
                    "quota_project_id must be 1..=128 valid characters [a-zA-Z0-9._:-]".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn to_public(&self) -> PublicCenterDriveConfig {
        PublicCenterDriveConfig {
            strategy: self.strategy,
            reserve_margin_bytes: self.reserve_margin_bytes,
            max_fill_ratio: self.max_fill_ratio,
            quota_sync_interval_secs: self.quota_sync_interval_secs,
            auto_rebalance_on_quota_drop: self.auto_rebalance_on_quota_drop,
            max_file_bytes: self.max_file_bytes,
            max_failover_attempts: self.max_failover_attempts,
            root_folder_name: self.root_folder_name.clone(),
            quota_project_id: self.quota_project_id.clone(),
            allow_url_fetch: self.allow_url_fetch,
            http_host: self.http_host.clone(),
            http_port: self.http_port,
            public_base_url: self.public_base_url.clone(),
            oauth_client_id: self.oauth_client_id.clone(),
            has_oauth_client_secret: self
                .oauth_client_secret
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            admin_token_configured: self
                .admin_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicCenterDriveConfig {
    pub strategy: AllocationStrategy,
    pub reserve_margin_bytes: u64,
    pub max_fill_ratio: f64,
    pub quota_sync_interval_secs: u64,
    pub auto_rebalance_on_quota_drop: bool,
    pub max_file_bytes: usize,
    pub max_failover_attempts: usize,
    pub root_folder_name: String,
    pub quota_project_id: Option<String>,
    pub allow_url_fetch: bool,
    pub http_host: String,
    pub http_port: u16,
    pub public_base_url: String,
    pub oauth_client_id: Option<String>,
    pub has_oauth_client_secret: bool,
    pub admin_token_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoragePoolStats {
    pub total_accounts: usize,
    pub healthy_accounts: usize,
    pub total_capacity_bytes: u64,
    pub total_used_bytes: u64,
    pub total_reserved_bytes: u64,
    pub total_effective_free_bytes: u64,
    pub pool_fill_ratio: f64,
    pub stored_files_count: u64,
    pub virtual_folders_count: u64,
    pub strategy: AllocationStrategy,
}
