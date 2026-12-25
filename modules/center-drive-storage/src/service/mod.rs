//! Application use-case orchestrator for `center-drive-storage`.

pub mod account_ops;
pub mod quota_watch;
pub mod rebalance_ops;
pub mod upload_ops;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::crypto::constant_time_eq;
use crate::domain::{
    AccountHealthStatus, AccountId, AllocationStrategy, CenterDriveConfig, DomainError,
    FolderBinding, FolderPlacementPolicy, PublicCenterDriveConfig, StoragePoolStats, VirtualFolder,
    VirtualPath,
};
use crate::ports::{DriveApiPort, OAuthPort, StoragePort, UrlFetchPort};

pub use account_ops::{OAuthStartOutput, SkippedProfileEntry, UpsertAccountInput};
pub use quota_watch::spawn_quota_watcher;
pub use rebalance_ops::{DrainAccountReport, RebalanceReport};
pub use upload_ops::{SaveFileOutcome, SaveFileRequest, UploadPayloadSource};

const MASK_MARKERS: [&str; 3] = ["***", "[REDACTED]", "enc:v1:"];
const SPONSOR_REFRESH_BUFFER_SECS: u64 = 60;
const MAX_SPONSOR_ACCOUNTS: usize = 8;

#[derive(Clone)]
pub struct CenterDriveService {
    pub(crate) storage: Arc<dyn StoragePort>,
    pub(crate) drive: Arc<dyn DriveApiPort>,
    pub(crate) oauth: Arc<dyn OAuthPort>,
    pub(crate) fetcher: Arc<dyn UrlFetchPort>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl CenterDriveService {
    pub fn new(
        storage: Arc<dyn StoragePort>,
        drive: Arc<dyn DriveApiPort>,
        oauth: Arc<dyn OAuthPort>,
        fetcher: Arc<dyn UrlFetchPort>,
    ) -> Self {
        if let Ok(Some(cfg)) = storage.load_config() {
            drive.set_default_quota_project(cfg.quota_project_id);
        }
        let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
        let svc = Self {
            storage,
            drive,
            oauth,
            fetcher,
            clock,
        };
        svc.install_sponsor_provider();
        svc
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self.install_sponsor_provider();
        self
    }

    fn install_sponsor_provider(&self) {
        let storage = Arc::clone(&self.storage);
        let oauth = Arc::clone(&self.oauth);
        let clock = Arc::clone(&self.clock);
        self.drive.set_sponsor_tokens_provider(Arc::new(move || {
            collect_pool_sponsor_tokens(storage.as_ref(), oauth.as_ref(), (clock)())
        }));
    }

    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn is_vault_encrypted(&self) -> bool {
        self.storage.is_vault_encrypted()
    }

    pub fn get_config(&self) -> Result<CenterDriveConfig, DomainError> {
        Ok(self.storage.load_config()?.unwrap_or_default())
    }

    pub fn get_public_config(&self) -> Result<PublicCenterDriveConfig, DomainError> {
        Ok(self.get_config()?.to_public())
    }

    pub fn update_config(&self, patch: &Value) -> Result<PublicCenterDriveConfig, DomainError> {
        let obj = patch
            .as_object()
            .ok_or_else(|| DomainError::Validation("config patch must be a JSON object".into()))?;
        let mut cfg = self.get_config()?;

        if let Some(s) = obj.get("strategy").and_then(Value::as_str) {
            cfg.strategy = AllocationStrategy::parse_lossy(s);
        }
        apply_u64_field(obj, "reserve_margin_bytes", &mut cfg.reserve_margin_bytes)?;
        if let Some(v) = obj.get("max_fill_ratio") {
            cfg.max_fill_ratio = v
                .as_f64()
                .ok_or_else(|| DomainError::Validation("max_fill_ratio must be numeric".into()))?;
        }
        apply_u64_field(
            obj,
            "quota_sync_interval_secs",
            &mut cfg.quota_sync_interval_secs,
        )?;
        if let Some(b) = obj
            .get("auto_rebalance_on_quota_drop")
            .and_then(Value::as_bool)
        {
            cfg.auto_rebalance_on_quota_drop = b;
        }
        apply_usize_field(obj, "max_file_bytes", &mut cfg.max_file_bytes)?;
        apply_usize_field(obj, "max_failover_attempts", &mut cfg.max_failover_attempts)?;
        if let Some(s) = obj
            .get("root_folder_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cfg.root_folder_name = s.to_string();
        }
        apply_opt_str(obj, "quota_project_id", &mut cfg.quota_project_id);
        if let Some(b) = obj.get("allow_url_fetch").and_then(Value::as_bool) {
            cfg.allow_url_fetch = b;
        }
        if let Some(h) = obj.get("http_host").and_then(Value::as_str).map(str::trim) {
            if !h.is_empty() {
                cfg.http_host = h.to_string();
            }
        }
        if let Some(p) = obj
            .get("http_port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
        {
            cfg.http_port = p;
        }
        if let Some(u) = obj.get("public_base_url").and_then(Value::as_str) {
            cfg.public_base_url = u.trim().trim_end_matches('/').to_string();
        }
        apply_opt_str(obj, "oauth_client_id", &mut cfg.oauth_client_id);
        apply_secret_str(obj, "oauth_client_secret", &mut cfg.oauth_client_secret);
        apply_secret_str(obj, "admin_token", &mut cfg.admin_token);

        cfg.validate()?;
        self.storage.save_config(&cfg)?;
        self.drive
            .set_default_quota_project(cfg.quota_project_id.clone());
        Ok(cfg.to_public())
    }

    pub fn check_admin_auth(&self, supplied_token: Option<&str>) -> Result<(), DomainError> {
        let cfg = self.get_config()?;
        let Some(expected) = cfg
            .admin_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(());
        };
        if supplied_token
            .is_some_and(|raw| raw.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f))
        {
            return Err(DomainError::Unauthorized("invalid admin token".into()));
        }
        let provided = supplied_token
            .map(strip_bearer_prefix)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::Unauthorized("missing admin token".into()))?;
        if constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
            Ok(())
        } else {
            Err(DomainError::Unauthorized("invalid admin token".into()))
        }
    }

    #[allow(clippy::cast_precision_loss)]
    pub fn get_pool_stats(&self) -> Result<StoragePoolStats, DomainError> {
        let now = self.now();
        let _ = self.storage.reap_expired_leases(now)?;
        let cfg = self.get_config()?;
        let accounts = self.storage.list_accounts()?;
        let (stored_files_count, virtual_folders_count) = self.storage.count_files_and_folders()?;

        let mut cap = 0u64;
        let mut used = 0u64;
        let mut reserved = 0u64;
        let mut free = 0u64;
        let mut healthy = 0usize;

        for acc in &accounts {
            if acc.enabled {
                cap = cap.saturating_add(acc.quota_limit_bytes);
                used = used.saturating_add(acc.quota_used_bytes);
                reserved = reserved.saturating_add(acc.reserved_bytes);
                free = free.saturating_add(acc.effective_free_bytes(cfg.reserve_margin_bytes));
            }
            if matches!(
                acc.health_status(now, cfg.reserve_margin_bytes, cfg.max_fill_ratio),
                AccountHealthStatus::Healthy
            ) {
                healthy += 1;
            }
        }
        let pool_fill_ratio = if cap == 0 {
            0.0
        } else {
            (used.saturating_add(reserved) as f64) / (cap as f64)
        };

        Ok(StoragePoolStats {
            total_accounts: accounts.len(),
            healthy_accounts: healthy,
            total_capacity_bytes: cap,
            total_used_bytes: used,
            total_reserved_bytes: reserved,
            total_effective_free_bytes: free,
            pool_fill_ratio,
            stored_files_count,
            virtual_folders_count,
            strategy: cfg.strategy,
        })
    }

    pub fn create_or_update_folder(
        &self,
        raw_path: &str,
        policy: FolderPlacementPolicy,
        preferred_account_id: Option<&str>,
    ) -> Result<VirtualFolder, DomainError> {
        let path = VirtualPath::parse(raw_path)?;
        let pref_clean = preferred_account_id
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if policy == FolderPlacementPolicy::PinnedAccount && pref_clean.is_none() {
            return Err(DomainError::Validation(
                "pinned_account policy requires preferred_account_id".into(),
            ));
        }
        let pref_acc = match pref_clean {
            Some(raw) => {
                let id = AccountId::parse(raw)?;
                if self.storage.get_account(&id)?.is_none() {
                    return Err(DomainError::NotFound {
                        kind: "drive_account",
                        id: id.to_string(),
                    });
                }
                Some(id)
            }
            None => None,
        };

        let now = self.now();
        self.ensure_ancestor_virtual_folders(&path, now)?;
        self.storage
            .upsert_virtual_folder(&path, policy, pref_acc.as_ref(), now)
    }

    pub fn list_folders(&self) -> Result<Vec<VirtualFolder>, DomainError> {
        self.storage.list_virtual_folders()
    }

    pub fn list_folder_bindings(
        &self,
        folder_id: Option<&str>,
    ) -> Result<Vec<FolderBinding>, DomainError> {
        self.storage
            .list_folder_bindings(folder_id.map(str::trim).filter(|s| !s.is_empty()))
    }

    pub fn delete_folder(&self, folder_id: &str) -> Result<bool, DomainError> {
        let trimmed = folder_id.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation("folder_id is required".into()));
        }
        self.storage.delete_virtual_folder(trimmed)
    }

    pub(crate) fn ensure_ancestor_virtual_folders(
        &self,
        path: &VirtualPath,
        now: u64,
    ) -> Result<(), DomainError> {
        let segs = path.segments();
        if segs.len() <= 1 {
            return Ok(());
        }
        let mut cur = String::new();
        for seg in &segs[..segs.len() - 1] {
            cur.push('/');
            cur.push_str(seg);
            let ancestor = VirtualPath::parse(&cur)?;
            if self
                .storage
                .get_virtual_folder_by_path(&ancestor)?
                .is_none()
            {
                let _ = self.storage.upsert_virtual_folder(
                    &ancestor,
                    FolderPlacementPolicy::AutoBalance,
                    None,
                    now,
                )?;
            }
        }
        Ok(())
    }
}

fn resolve_oauth_pair_from_storage(storage: &dyn StoragePort) -> Option<(String, Option<String>)> {
    let cfg = storage.load_config().ok().flatten().unwrap_or_default();
    let custom_id = cfg
        .oauth_client_id
        .or_else(|| std::env::var("CENTER_DRIVE_OAUTH_CLIENT_ID").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(cid) = custom_id {
        let csec = cfg
            .oauth_client_secret
            .or_else(|| std::env::var("CENTER_DRIVE_OAUTH_CLIENT_SECRET").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        return Some((cid, csec));
    }
    crate::transport::discover_local_oauth_client().map(|d| (d.client_id, d.client_secret))
}

fn collect_pool_sponsor_tokens(
    storage: &dyn StoragePort,
    oauth: &dyn OAuthPort,
    now: u64,
) -> Vec<String> {
    let Ok(mut accounts) = storage.list_accounts() else {
        return Vec::new();
    };
    accounts.retain(|a| a.enabled);
    accounts.sort_by(|a, b| {
        a.last_synced_at
            .is_none()
            .cmp(&b.last_synced_at.is_none())
            .then_with(|| b.quota_limit_bytes.cmp(&a.quota_limit_bytes))
    });

    let mut oauth_pair: Option<Option<(String, Option<String>)>> = None;
    let mut tokens = Vec::new();

    for acc in accounts.into_iter().take(MAX_SPONSOR_ACCOUNTS) {
        let expiring = acc
            .token_expires_at
            .is_some_and(|exp| exp <= now.saturating_add(SPONSOR_REFRESH_BUFFER_SECS));
        let cur = acc
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(tok) = cur {
            if !expiring || acc.refresh_token.is_none() {
                tokens.push(tok.to_owned());
                continue;
            }
        }
        let Some(rt) = acc
            .refresh_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let pair = oauth_pair.get_or_insert_with(|| resolve_oauth_pair_from_storage(storage));
        let Some((ref cid, ref csec)) = *pair else {
            continue;
        };
        if let Ok(minted) = oauth.refresh_access_token(cid, csec.as_deref(), rt) {
            let exp = minted.expires_in_secs.map(|s| now.saturating_add(s));
            let _ = storage.update_account_tokens(
                &acc.id,
                &minted.access_token,
                minted.refresh_token.as_deref(),
                exp,
                now,
            );
            if !minted.access_token.trim().is_empty() {
                tokens.push(minted.access_token);
            }
        }
    }
    tokens
}

#[must_use]
pub fn strip_bearer_prefix(raw: &str) -> &str {
    let lead = raw.trim_start_matches([' ', '\t']);
    if lead
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer ") || p.eq_ignore_ascii_case(b"bearer\t"))
    {
        lead.get(7..).map_or("", str::trim)
    } else if lead.eq_ignore_ascii_case("bearer") {
        ""
    } else {
        raw.trim()
    }
}

fn apply_opt_str(obj: &Map<String, Value>, key: &str, dst: &mut Option<String>) {
    if let Some(val) = obj.get(key) {
        if val.is_null() {
            *dst = None;
        } else if let Some(s) = val.as_str().map(str::trim) {
            *dst = if s.is_empty() {
                None
            } else {
                Some(s.to_string())
            };
        }
    }
}

fn apply_secret_str(obj: &Map<String, Value>, key: &str, dst: &mut Option<String>) {
    let Some(val) = obj.get(key) else { return };
    if val.is_null() {
        *dst = None;
        return;
    }
    if let Some(s) = val.as_str().map(str::trim) {
        if s.is_empty() {
            *dst = None;
        } else if !MASK_MARKERS.iter().any(|m| s.contains(m)) {
            *dst = Some(s.to_string());
        }
    }
}

fn apply_u64_field(obj: &Map<String, Value>, key: &str, dst: &mut u64) -> Result<(), DomainError> {
    if let Some(v) = obj.get(key) {
        *dst = v
            .as_u64()
            .ok_or_else(|| DomainError::Validation(format!("{key} must be an unsigned integer")))?;
    }
    Ok(())
}

fn apply_usize_field(
    obj: &Map<String, Value>,
    key: &str,
    dst: &mut usize,
) -> Result<(), DomainError> {
    if let Some(v) = obj.get(key) {
        let n = v
            .as_u64()
            .ok_or_else(|| DomainError::Validation(format!("{key} must be an unsigned integer")))?;
        *dst = usize::try_from(n)
            .map_err(|_| DomainError::Validation(format!("{key} exceeds usize")))?;
    }
    Ok(())
}
