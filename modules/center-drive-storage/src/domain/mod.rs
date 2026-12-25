//! Pure domain layer for `center-drive-storage` (`v0.1.4`).

pub mod allocator;
pub mod errors;
pub mod paths;
pub mod types;

pub use allocator::{
    plan_account_drain_moves, plan_rebalance_moves, rank_and_select_accounts, AllocationPlan,
    CandidateScore, RebalanceMoveProposal,
};
pub use errors::DomainError;
pub use paths::{derive_account_id_from_email, AccountId, SafeFileName, VirtualPath};
pub use types::{
    AccountHealthStatus, AllocationStrategy, CenterDriveConfig, DriveAccountRecord,
    DriveAccountSummary, DriveAuthMode, FolderBinding, FolderPlacementPolicy,
    PublicCenterDriveConfig, QuotaDropAlert, StoragePoolStats, StoredFileRecord, VirtualFolder,
    DEFAULT_DRIVE_LIMIT_BYTES, DEFAULT_MAX_FAILOVER_ATTEMPTS, DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILL_RATIO, DEFAULT_QUOTA_SYNC_INTERVAL_SECS, DEFAULT_RESERVE_MARGIN_BYTES,
    DEFAULT_ROOT_FOLDER_NAME, LEASE_SENTINEL_REBALANCE, LEASE_SENTINEL_UPLOAD, MODULE_ID,
    MODULE_NAMESPACE,
};
