//! `SQLite` WAL storage adapter with `BEGIN IMMEDIATE` write isolation and `AES-256-GCM` token sealing.

pub mod accounts_repo;
pub mod files_repo;
pub mod schema;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::crypto::TokenVault;
use crate::domain::{
    AccountId, CenterDriveConfig, DomainError, DriveAccountRecord, FolderBinding,
    FolderPlacementPolicy, QuotaDropAlert, StoredFileRecord, VirtualFolder, VirtualPath,
};
use crate::ports::{
    AcquireLeaseRequest, AllocationLease, DriveQuotaInfo, FileFilter, OAuthTokenBundle,
    PendingOAuthFlowRecord, RelocateFileCommit, StoragePort,
};

const DB_ENV_KEYS: [&str; 4] = [
    "CENTER_DRIVE_DB_PATH",
    "GW_MODULE_DB_PATH",
    "GATEWAY_DB_PATH",
    "TOOLCASE_GATEWAY_DB",
];

const PRAGMAS_SQL: &str = "\
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;";

pub fn resolve_db_path_with_env(
    base_dir: &Path,
    mut get_env: impl FnMut(&str) -> Option<String>,
) -> PathBuf {
    for key in DB_ENV_KEYS {
        if let Some(val) = get_env(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    if let Some(dir) = get_env("GW_STATE_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("gateway.db");
        }
    }
    base_dir.join(".state/center-drive-storage.db")
}

pub struct SqliteDriveStorage {
    conn: Mutex<Connection>,
    vault: TokenVault,
}

impl SqliteDriveStorage {
    pub fn open(db_path: &Path, vault: TokenVault) -> Result<Self, DomainError> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| DomainError::Storage(format!("mkdir db dir: {e}")))?;
                set_unix_mode(parent, 0o700)?;
            }
        }
        let conn = Connection::open(db_path)
            .map_err(|e| DomainError::Storage(format!("open sqlite db: {e}")))?;
        set_unix_mode(db_path, 0o600)?;
        configure_and_init(conn, vault)
    }

    pub fn open_in_memory(vault: TokenVault) -> Result<Self, DomainError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| DomainError::Storage(format!("open memory db: {e}")))?;
        configure_and_init(conn, vault)
    }

    pub fn delete_account_at(&self, id: &AccountId, now: u64) -> Result<bool, DomainError> {
        accounts_repo::delete_account_at(self, id, now)
    }

    pub fn explain_query_plan(&self, sql: &str) -> Result<String, DomainError> {
        let conn = self.lock_conn()?;
        let eqp_sql = format!("EXPLAIN QUERY PLAN {sql}");
        let mut stmt = conn.prepare(&eqp_sql).map_err(map_sql_err)?;
        let mut rows = stmt.query([]).map_err(map_sql_err)?;
        let mut lines = Vec::new();
        while let Some(row) = rows.next().map_err(map_sql_err)? {
            let detail: String = row.get(3).map_err(map_sql_err)?;
            lines.push(detail);
        }
        Ok(lines.join(" | "))
    }

    pub(crate) fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, DomainError> {
        self.conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite connection mutex poisoned".to_string()))
    }

    pub(crate) const fn vault(&self) -> &TokenVault {
        &self.vault
    }
}

fn configure_and_init(
    conn: Connection,
    vault: TokenVault,
) -> Result<SqliteDriveStorage, DomainError> {
    conn.execute_batch(PRAGMAS_SQL)
        .map_err(|e| DomainError::Storage(format!("apply sqlite pragmas: {e}")))?;
    schema::init_schema(&conn)?;
    Ok(SqliteDriveStorage {
        conn: Mutex::new(conn),
        vault,
    })
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| DomainError::Storage(format!("set db permissions: {e}")))
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) -> Result<(), DomainError> {
    Ok(())
}

pub(crate) fn begin_immediate(conn: &mut Connection) -> Result<Transaction<'_>, DomainError> {
    conn.transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql_err)
}

pub(crate) fn map_sql_err(err: rusqlite::Error) -> DomainError {
    DomainError::Storage(format!("sqlite error: {err}"))
}

pub(crate) fn to_i64(val: u64) -> Result<i64, DomainError> {
    i64::try_from(val)
        .map_err(|_| DomainError::Validation("numeric value exceeds i64::MAX".to_string()))
}

pub(crate) fn to_u64(val: i64) -> u64 {
    u64::try_from(val).unwrap_or(0)
}

impl StoragePort for SqliteDriveStorage {
    fn is_vault_encrypted(&self) -> bool {
        self.vault.is_enabled()
    }

    fn discover_sibling_profiles(&self) -> Result<Vec<(String, OAuthTokenBundle)>, DomainError> {
        accounts_repo::discover_sibling_profiles(self)
    }

    fn load_quota_alerts(&self) -> Result<Vec<QuotaDropAlert>, DomainError> {
        accounts_repo::load_quota_alerts(self)
    }

    fn save_quota_alerts(&self, alerts: &[QuotaDropAlert]) -> Result<(), DomainError> {
        accounts_repo::save_quota_alerts(self, alerts)
    }

    fn load_config(&self) -> Result<Option<CenterDriveConfig>, DomainError> {
        accounts_repo::load_config(self)
    }

    fn save_config(&self, cfg: &CenterDriveConfig) -> Result<(), DomainError> {
        accounts_repo::save_config(self, cfg)
    }

    fn upsert_account(&self, acc: &DriveAccountRecord) -> Result<(), DomainError> {
        accounts_repo::upsert_account(self, acc)
    }

    fn get_account(&self, id: &AccountId) -> Result<Option<DriveAccountRecord>, DomainError> {
        accounts_repo::get_account(self, id)
    }

    fn list_accounts(&self) -> Result<Vec<DriveAccountRecord>, DomainError> {
        accounts_repo::list_accounts(self)
    }

    fn delete_account(&self, id: &AccountId) -> Result<bool, DomainError> {
        accounts_repo::delete_account(self, id)
    }

    fn update_account_tokens(
        &self,
        id: &AccountId,
        access_token: &str,
        refresh_token: Option<&str>,
        expires_at: Option<u64>,
        now: u64,
    ) -> Result<(), DomainError> {
        accounts_repo::update_account_tokens(self, id, access_token, refresh_token, expires_at, now)
    }

    fn update_account_quota(
        &self,
        id: &AccountId,
        quota: &DriveQuotaInfo,
        now: u64,
    ) -> Result<DriveAccountRecord, DomainError> {
        accounts_repo::update_account_quota(self, id, quota, now)
    }

    fn set_account_cooldown(
        &self,
        id: &AccountId,
        until: Option<u64>,
        reason: Option<&str>,
        now: u64,
    ) -> Result<(), DomainError> {
        accounts_repo::set_account_cooldown(self, id, until, reason, now)
    }

    fn set_account_enabled(
        &self,
        id: &AccountId,
        enabled: bool,
        now: u64,
    ) -> Result<DriveAccountRecord, DomainError> {
        accounts_repo::set_account_enabled(self, id, enabled, now)
    }

    fn set_account_root_folder(
        &self,
        id: &AccountId,
        drive_folder_id: &str,
        now: u64,
    ) -> Result<(), DomainError> {
        accounts_repo::set_account_root_folder(self, id, drive_folder_id, now)
    }

    fn save_oauth_flow(&self, flow: &PendingOAuthFlowRecord) -> Result<(), DomainError> {
        accounts_repo::save_oauth_flow(self, flow)
    }

    fn consume_pending_oauth_flow(
        &self,
        state: &str,
        now: u64,
    ) -> Result<PendingOAuthFlowRecord, DomainError> {
        accounts_repo::consume_pending_oauth_flow(self, state, now)
    }

    fn mark_oauth_flow_completed(
        &self,
        flow: &PendingOAuthFlowRecord,
        email: Option<&str>,
        expires_at: u64,
    ) -> Result<(), DomainError> {
        accounts_repo::mark_oauth_flow_completed(self, flow, email, expires_at)
    }

    fn get_oauth_flow(
        &self,
        state: &str,
        now: u64,
    ) -> Result<Option<PendingOAuthFlowRecord>, DomainError> {
        accounts_repo::get_oauth_flow(self, state, now)
    }

    fn upsert_virtual_folder(
        &self,
        path: &VirtualPath,
        policy: FolderPlacementPolicy,
        preferred_account: Option<&AccountId>,
        now: u64,
    ) -> Result<VirtualFolder, DomainError> {
        files_repo::upsert_virtual_folder(self, path, policy, preferred_account, now)
    }

    fn get_virtual_folder_by_path(
        &self,
        path: &VirtualPath,
    ) -> Result<Option<VirtualFolder>, DomainError> {
        files_repo::get_virtual_folder_by_path(self, path)
    }

    fn list_virtual_folders(&self) -> Result<Vec<VirtualFolder>, DomainError> {
        files_repo::list_virtual_folders(self)
    }

    fn delete_virtual_folder(&self, folder_id: &str) -> Result<bool, DomainError> {
        files_repo::delete_virtual_folder(self, folder_id)
    }

    fn get_folder_binding(
        &self,
        folder_id: &str,
        account_id: &AccountId,
    ) -> Result<Option<String>, DomainError> {
        files_repo::get_folder_binding(self, folder_id, account_id)
    }

    fn save_folder_binding(&self, binding: &FolderBinding) -> Result<(), DomainError> {
        files_repo::save_folder_binding(self, binding)
    }

    fn list_folder_bindings(
        &self,
        folder_id: Option<&str>,
    ) -> Result<Vec<FolderBinding>, DomainError> {
        files_repo::list_folder_bindings(self, folder_id)
    }

    fn reap_expired_leases(&self, now: u64) -> Result<usize, DomainError> {
        files_repo::reap_expired_leases(self, now)
    }

    fn acquire_lease(&self, req: &AcquireLeaseRequest<'_>) -> Result<AllocationLease, DomainError> {
        files_repo::acquire_lease(self, req)
    }

    fn release_lease(&self, lease_id: &str, now: u64) -> Result<(), DomainError> {
        files_repo::release_lease(self, lease_id, now)
    }

    fn commit_uploaded_file(
        &self,
        file: &StoredFileRecord,
        lease_id: &str,
        now: u64,
    ) -> Result<(), DomainError> {
        files_repo::commit_uploaded_file(self, file, lease_id, now)
    }

    fn get_file(&self, file_id: &str) -> Result<Option<StoredFileRecord>, DomainError> {
        files_repo::get_file(self, file_id)
    }

    fn list_files(&self, filter: &FileFilter) -> Result<Vec<StoredFileRecord>, DomainError> {
        files_repo::list_files(self, filter)
    }

    fn relocate_file_record(
        &self,
        req: &RelocateFileCommit<'_>,
    ) -> Result<StoredFileRecord, DomainError> {
        files_repo::relocate_file_record(self, req)
    }

    fn delete_file_record(
        &self,
        file_id: &str,
        account_id: &AccountId,
        now: u64,
    ) -> Result<bool, DomainError> {
        files_repo::delete_file_record(self, file_id, account_id, now)
    }

    fn count_files_and_folders(&self) -> Result<(u64, u64), DomainError> {
        files_repo::count_files_and_folders(self)
    }
}
