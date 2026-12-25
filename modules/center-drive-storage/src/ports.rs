//! Hexagonal ports for persistence, Google Drive v3 API, Google `OAuth2`, and SSRF URL fetching.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::domain::{
    AccountId, CenterDriveConfig, DomainError, DriveAccountRecord, FolderBinding,
    FolderPlacementPolicy, QuotaDropAlert, StoredFileRecord, VirtualFolder, VirtualPath,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveQuotaInfo {
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub limit_bytes: u64,
    pub usage_bytes: u64,
    pub trash_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveUploadedFile {
    pub drive_file_id: String,
    pub name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub web_view_link: Option<String>,
    pub web_content_link: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenBundle {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in_secs: Option<u64>,
    pub email: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOAuthFlowRecord {
    pub state: String,
    pub account_id: AccountId,
    pub auto_derive_id: bool,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub flow_mode: String,
    pub status: String,
    pub resolved_email: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllocationLease {
    pub lease_id: String,
    pub account_id: AccountId,
    pub reserved_bytes: u64,
    pub sentinel: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct AcquireLeaseRequest<'a> {
    pub account_id: &'a AccountId,
    pub size_bytes: u64,
    pub reserve_margin_bytes: u64,
    pub max_fill_ratio: f64,
    pub sentinel: &'a str,
    pub ttl_secs: u64,
    pub now: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct RelocateFileCommit<'a> {
    pub file_id: &'a str,
    pub from_account: &'a AccountId,
    pub to_account: &'a AccountId,
    pub to_email: &'a str,
    pub new_drive_file_id: &'a str,
    pub new_drive_folder_id: &'a str,
    pub lease_id: &'a str,
    pub now: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileFilter {
    pub folder_path: Option<String>,
    pub account_id: Option<String>,
    pub query: Option<String>,
    pub mime_type: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

pub trait StoragePort: Send + Sync {
    fn is_vault_encrypted(&self) -> bool {
        false
    }
    fn discover_sibling_profiles(&self) -> Result<Vec<(String, OAuthTokenBundle)>, DomainError> {
        Ok(Vec::new())
    }
    fn load_quota_alerts(&self) -> Result<Vec<QuotaDropAlert>, DomainError> {
        Ok(Vec::new())
    }
    fn save_quota_alerts(&self, _alerts: &[QuotaDropAlert]) -> Result<(), DomainError> {
        Ok(())
    }

    fn load_config(&self) -> Result<Option<CenterDriveConfig>, DomainError>;
    fn save_config(&self, cfg: &CenterDriveConfig) -> Result<(), DomainError>;

    fn upsert_account(&self, acc: &DriveAccountRecord) -> Result<(), DomainError>;
    fn get_account(&self, id: &AccountId) -> Result<Option<DriveAccountRecord>, DomainError>;
    fn list_accounts(&self) -> Result<Vec<DriveAccountRecord>, DomainError>;
    fn delete_account(&self, id: &AccountId) -> Result<bool, DomainError>;
    fn update_account_tokens(
        &self,
        id: &AccountId,
        access_token: &str,
        refresh_token: Option<&str>,
        expires_at: Option<u64>,
        now: u64,
    ) -> Result<(), DomainError>;
    fn update_account_quota(
        &self,
        id: &AccountId,
        quota: &DriveQuotaInfo,
        now: u64,
    ) -> Result<DriveAccountRecord, DomainError>;
    fn set_account_cooldown(
        &self,
        id: &AccountId,
        until: Option<u64>,
        reason: Option<&str>,
        now: u64,
    ) -> Result<(), DomainError>;
    fn set_account_enabled(
        &self,
        id: &AccountId,
        enabled: bool,
        now: u64,
    ) -> Result<DriveAccountRecord, DomainError>;
    fn set_account_root_folder(
        &self,
        id: &AccountId,
        drive_folder_id: &str,
        now: u64,
    ) -> Result<(), DomainError>;

    fn save_oauth_flow(&self, flow: &PendingOAuthFlowRecord) -> Result<(), DomainError>;
    fn consume_pending_oauth_flow(
        &self,
        state: &str,
        now: u64,
    ) -> Result<PendingOAuthFlowRecord, DomainError>;
    fn mark_oauth_flow_completed(
        &self,
        flow: &PendingOAuthFlowRecord,
        email: Option<&str>,
        expires_at: u64,
    ) -> Result<(), DomainError>;
    fn get_oauth_flow(
        &self,
        state: &str,
        now: u64,
    ) -> Result<Option<PendingOAuthFlowRecord>, DomainError>;

    fn upsert_virtual_folder(
        &self,
        path: &VirtualPath,
        policy: FolderPlacementPolicy,
        preferred_account: Option<&AccountId>,
        now: u64,
    ) -> Result<VirtualFolder, DomainError>;
    fn get_virtual_folder_by_path(
        &self,
        path: &VirtualPath,
    ) -> Result<Option<VirtualFolder>, DomainError>;
    fn list_virtual_folders(&self) -> Result<Vec<VirtualFolder>, DomainError>;
    fn delete_virtual_folder(&self, folder_id: &str) -> Result<bool, DomainError>;

    fn get_folder_binding(
        &self,
        folder_id: &str,
        account_id: &AccountId,
    ) -> Result<Option<String>, DomainError>;
    fn save_folder_binding(&self, binding: &FolderBinding) -> Result<(), DomainError>;
    fn list_folder_bindings(
        &self,
        folder_id: Option<&str>,
    ) -> Result<Vec<FolderBinding>, DomainError>;

    fn reap_expired_leases(&self, now: u64) -> Result<usize, DomainError>;
    fn acquire_lease(&self, req: &AcquireLeaseRequest<'_>) -> Result<AllocationLease, DomainError>;
    fn release_lease(&self, lease_id: &str, now: u64) -> Result<(), DomainError>;

    fn commit_uploaded_file(
        &self,
        file: &StoredFileRecord,
        lease_id: &str,
        now: u64,
    ) -> Result<(), DomainError>;
    fn get_file(&self, file_id: &str) -> Result<Option<StoredFileRecord>, DomainError>;
    fn list_files(&self, filter: &FileFilter) -> Result<Vec<StoredFileRecord>, DomainError>;
    fn relocate_file_record(
        &self,
        req: &RelocateFileCommit<'_>,
    ) -> Result<StoredFileRecord, DomainError>;
    fn delete_file_record(
        &self,
        file_id: &str,
        account_id: &AccountId,
        now: u64,
    ) -> Result<bool, DomainError>;
    fn count_files_and_folders(&self) -> Result<(u64, u64), DomainError>;
}

pub trait DriveApiPort: Send + Sync {
    fn set_default_quota_project(&self, _project_id: Option<String>) {}
    fn set_sponsor_tokens_provider(&self, _provider: Arc<dyn Fn() -> Vec<String> + Send + Sync>) {}
    fn fetch_about_quota(&self, access_token: &str) -> Result<DriveQuotaInfo, DomainError>;
    fn ensure_folder(
        &self,
        access_token: &str,
        name: &str,
        parent_drive_id: Option<&str>,
    ) -> Result<String, DomainError>;
    fn upload_file(
        &self,
        access_token: &str,
        parent_drive_id: &str,
        file_name: &str,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<DriveUploadedFile, DomainError>;
    fn download_file(
        &self,
        access_token: &str,
        drive_file_id: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, DomainError>;
    fn delete_file(&self, access_token: &str, drive_file_id: &str) -> Result<(), DomainError>;
}

pub trait OAuthPort: Send + Sync {
    fn exchange_code(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<OAuthTokenBundle, DomainError>;
    fn refresh_access_token(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        refresh_token: &str,
    ) -> Result<OAuthTokenBundle, DomainError>;
    fn scan_local_profiles(&self) -> Result<Vec<(String, OAuthTokenBundle)>, DomainError>;
}

pub trait UrlFetchPort: Send + Sync {
    fn fetch_bytes(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<String>), DomainError>;
}
