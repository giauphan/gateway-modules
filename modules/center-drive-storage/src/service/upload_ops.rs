//! Smart load-balanced file upload, lazy Drive folder materialization, failover, download & delete.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::Serialize;
use uuid::Uuid;

use crate::crypto::sha256_hex;
use crate::domain::{
    rank_and_select_accounts, AccountId, AllocationPlan, AllocationStrategy, DomainError,
    FolderBinding, FolderPlacementPolicy, SafeFileName, StoredFileRecord, VirtualFolder,
    VirtualPath, LEASE_SENTINEL_UPLOAD,
};
use crate::ports::{AcquireLeaseRequest, DriveUploadedFile, FileFilter};

use super::CenterDriveService;

const UPLOAD_LEASE_TTL_SECS: u64 = 900;

#[derive(Debug, Clone)]
pub enum UploadPayloadSource {
    Bytes(Vec<u8>),
    Base64(String),
    Text(String),
    RemoteUrl(String),
}

#[derive(Debug, Clone)]
pub struct SaveFileRequest {
    pub file_name: String,
    pub folder_path: String,
    pub mime_type: Option<String>,
    pub placement_policy: Option<FolderPlacementPolicy>,
    pub preferred_account_id: Option<String>,
    pub source: UploadPayloadSource,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveFileOutcome {
    pub file: StoredFileRecord,
    pub strategy_used: AllocationStrategy,
    pub attempts: usize,
    pub failover_occurred: bool,
    pub account_effective_free_after_bytes: u64,
}

impl CenterDriveService {
    pub fn preview_allocation(
        &self,
        folder_path: &str,
        size_bytes: u64,
    ) -> Result<AllocationPlan, DomainError> {
        let now = self.now();
        let _ = self.storage.reap_expired_leases(now)?;
        let cfg = self.get_config()?;
        let vpath = VirtualPath::parse(folder_path)?;
        let folder = self.storage.get_virtual_folder_by_path(&vpath)?;
        let bound_accounts = match folder.as_ref() {
            Some(vf) => self
                .storage
                .list_folder_bindings(Some(&vf.id))?
                .into_iter()
                .map(|b| b.account_id)
                .collect(),
            None => Vec::new(),
        };
        let accounts = self.storage.list_accounts()?;
        rank_and_select_accounts(
            &accounts,
            folder.as_ref(),
            &bound_accounts,
            size_bytes,
            &cfg,
            now,
            &[],
        )
    }

    pub fn save_file_balanced(&self, req: SaveFileRequest) -> Result<SaveFileOutcome, DomainError> {
        let cfg = self.get_config()?;
        let safe_name = SafeFileName::parse(&req.file_name)?;
        let vpath = VirtualPath::parse(&req.folder_path)?;
        let (bytes, fetched_mime) = self.resolve_upload_bytes(&req.source, &cfg)?;
        if bytes.len() > cfg.max_file_bytes {
            return Err(DomainError::PayloadTooLarge(format!(
                "file size ({} bytes) exceeds max_file_bytes ({})",
                bytes.len(),
                cfg.max_file_bytes
            )));
        }
        let mime_type = req
            .mime_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(fetched_mime)
            .unwrap_or_else(|| safe_name.guess_mime_type().to_string());
        let sha256 = sha256_hex(&bytes);
        let size_bytes = bytes.len() as u64;

        let vfolder = self.resolve_or_create_target_folder(
            &vpath,
            req.placement_policy,
            req.preferred_account_id.as_deref(),
        )?;
        let max_attempts = if vfolder.placement_policy == FolderPlacementPolicy::PinnedAccount {
            1
        } else {
            cfg.max_failover_attempts.max(1)
        };

        let mut excluded: Vec<AccountId> = Vec::new();
        let mut last_err: Option<DomainError> = None;

        for attempt in 1..=max_attempts {
            let now = self.now();
            let accounts = self.storage.list_accounts()?;
            let bound_accounts: Vec<AccountId> = self
                .storage
                .list_folder_bindings(Some(&vfolder.id))?
                .into_iter()
                .map(|b| b.account_id)
                .collect();

            let plan = match rank_and_select_accounts(
                &accounts,
                Some(&vfolder),
                &bound_accounts,
                size_bytes,
                &cfg,
                now,
                &excluded,
            ) {
                Ok(p) => p,
                Err(e) => return Err(last_err.unwrap_or(e)),
            };

            let target_id = plan.chosen_account_id.clone();
            let Ok(lease) = self.storage.acquire_lease(&AcquireLeaseRequest {
                account_id: &target_id,
                size_bytes,
                reserve_margin_bytes: cfg.reserve_margin_bytes,
                max_fill_ratio: cfg.max_fill_ratio,
                sentinel: LEASE_SENTINEL_UPLOAD,
                ttl_secs: UPLOAD_LEASE_TTL_SECS,
                now,
            }) else {
                excluded.push(target_id);
                continue;
            };

            let upload_res = self.execute_account_upload(
                &target_id,
                &vfolder,
                &cfg.root_folder_name,
                safe_name.as_str(),
                &mime_type,
                &bytes,
            );

            match upload_res {
                Ok((drive_folder_id, uploaded, account_email)) => {
                    let done_now = self.now();
                    let record = StoredFileRecord {
                        id: format!("file-{}", Uuid::new_v4().simple()),
                        file_name: safe_name.as_str().to_string(),
                        virtual_folder_id: vfolder.id.clone(),
                        virtual_folder_path: vfolder.path.as_str().to_string(),
                        virtual_full_path: vfolder.path.join_file(&safe_name),
                        account_id: target_id.clone(),
                        account_email,
                        drive_file_id: uploaded.drive_file_id,
                        drive_folder_id,
                        mime_type,
                        size_bytes,
                        sha256_hex: sha256,
                        web_view_link: uploaded.web_view_link,
                        web_content_link: uploaded.web_content_link,
                        created_at: done_now,
                        updated_at: done_now,
                    };
                    self.storage
                        .commit_uploaded_file(&record, &lease.lease_id, done_now)?;
                    let free_after = self
                        .storage
                        .get_account(&target_id)?
                        .map_or(0, |a| a.effective_free_bytes(cfg.reserve_margin_bytes));
                    return Ok(SaveFileOutcome {
                        file: record,
                        strategy_used: plan.strategy_used,
                        attempts: attempt,
                        failover_occurred: attempt > 1,
                        account_effective_free_after_bytes: free_after,
                    });
                }
                Err(err) => {
                    let fail_now = self.now();
                    let _ = self.storage.release_lease(&lease.lease_id, fail_now);
                    self.apply_failure_cooldown(&target_id, &err, fail_now);
                    if !plan.allow_failover
                        || !err.is_retryable_failover()
                        || attempt == max_attempts
                    {
                        return Err(err);
                    }
                    excluded.push(target_id);
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            DomainError::InsufficientStorage("all upload failover attempts exhausted".into())
        }))
    }

    pub fn list_files(&self, filter: &FileFilter) -> Result<Vec<StoredFileRecord>, DomainError> {
        self.storage.list_files(filter)
    }

    pub fn get_file(&self, file_id: &str) -> Result<StoredFileRecord, DomainError> {
        let trimmed = file_id.trim();
        self.storage
            .get_file(trimmed)?
            .ok_or_else(|| DomainError::NotFound {
                kind: "stored_file",
                id: trimmed.to_string(),
            })
    }

    pub fn download_file_bytes(
        &self,
        file_id: &str,
        max_bytes: Option<usize>,
    ) -> Result<(StoredFileRecord, Vec<u8>), DomainError> {
        let cfg = self.get_config()?;
        let cap = max_bytes
            .unwrap_or(cfg.max_file_bytes)
            .min(cfg.max_file_bytes);
        let file = self.get_file(file_id)?;
        let acc =
            self.storage
                .get_account(&file.account_id)?
                .ok_or_else(|| DomainError::NotFound {
                    kind: "drive_account",
                    id: file.account_id.to_string(),
                })?;
        let tok = self.ensure_valid_access_token(&file.account_id)?;
        let bytes = match self.drive.download_file(&tok, &file.drive_file_id, cap) {
            Ok(b) => b,
            Err(DomainError::Upstream {
                auth_expired: true, ..
            }) if acc.refresh_token.is_some() => {
                let fresh = self.force_refresh_token(&file.account_id)?;
                self.drive.download_file(&fresh, &file.drive_file_id, cap)?
            }
            Err(e) => return Err(e),
        };
        Ok((file, bytes))
    }

    pub fn delete_file(&self, file_id: &str) -> Result<StoredFileRecord, DomainError> {
        let file = self.get_file(file_id)?;
        if let Some(acc) = self.storage.get_account(&file.account_id)? {
            if let Ok(tok) = self.ensure_valid_access_token(&acc.id) {
                match self.drive.delete_file(&tok, &file.drive_file_id) {
                    Ok(()) => {}
                    Err(DomainError::Upstream {
                        auth_expired: true, ..
                    }) if acc.refresh_token.is_some() => {
                        let fresh = self.force_refresh_token(&acc.id)?;
                        self.drive.delete_file(&fresh, &file.drive_file_id)?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let now = self.now();
        let _ = self
            .storage
            .delete_file_record(&file.id, &file.account_id, now)?;
        Ok(file)
    }

    fn resolve_upload_bytes(
        &self,
        source: &UploadPayloadSource,
        cfg: &crate::domain::CenterDriveConfig,
    ) -> Result<(Vec<u8>, Option<String>), DomainError> {
        match source {
            UploadPayloadSource::Bytes(b) => Ok((b.clone(), None)),
            UploadPayloadSource::Text(t) => Ok((t.as_bytes().to_vec(), Some("text/plain".into()))),
            UploadPayloadSource::Base64(raw) => {
                let payload = if let Some((_, after)) = raw.split_once(";base64,") {
                    after
                } else {
                    raw.as_str()
                };
                let cleaned: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
                let bytes = STANDARD
                    .decode(cleaned.as_bytes())
                    .map_err(|e| DomainError::Validation(format!("invalid base64 payload: {e}")))?;
                Ok((bytes, None))
            }
            UploadPayloadSource::RemoteUrl(url) => {
                if !cfg.allow_url_fetch {
                    return Err(DomainError::Forbidden(
                        "remote source_url ingestion is disabled in config".into(),
                    ));
                }
                self.fetcher.fetch_bytes(url, cfg.max_file_bytes)
            }
        }
    }

    fn resolve_or_create_target_folder(
        &self,
        vpath: &VirtualPath,
        policy: Option<FolderPlacementPolicy>,
        preferred_account_id: Option<&str>,
    ) -> Result<VirtualFolder, DomainError> {
        if policy.is_some() || preferred_account_id.is_some() {
            return self.create_or_update_folder(
                vpath.as_str(),
                policy.unwrap_or(FolderPlacementPolicy::AutoBalance),
                preferred_account_id,
            );
        }
        if let Some(existing) = self.storage.get_virtual_folder_by_path(vpath)? {
            return Ok(existing);
        }
        self.create_or_update_folder(vpath.as_str(), FolderPlacementPolicy::AutoBalance, None)
    }

    pub(crate) fn execute_account_upload(
        &self,
        account_id: &AccountId,
        vfolder: &VirtualFolder,
        root_folder_name: &str,
        file_name: &str,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<(String, DriveUploadedFile, String), DomainError> {
        let acc = self
            .storage
            .get_account(account_id)?
            .ok_or_else(|| DomainError::NotFound {
                kind: "drive_account",
                id: account_id.to_string(),
            })?;
        let mut tok = self.ensure_valid_access_token(account_id)?;
        let drive_folder_id =
            match self.ensure_physical_drive_folder(account_id, &tok, vfolder, root_folder_name) {
                Ok(fid) => fid,
                Err(DomainError::Upstream {
                    auth_expired: true, ..
                }) if acc.refresh_token.is_some() => {
                    tok = self.force_refresh_token(account_id)?;
                    self.ensure_physical_drive_folder(account_id, &tok, vfolder, root_folder_name)?
                }
                Err(e) => return Err(e),
            };

        let uploaded =
            match self
                .drive
                .upload_file(&tok, &drive_folder_id, file_name, mime_type, bytes)
            {
                Ok(u) => u,
                Err(DomainError::Upstream {
                    auth_expired: true, ..
                }) if acc.refresh_token.is_some() => {
                    let fresh = self.force_refresh_token(account_id)?;
                    self.drive
                        .upload_file(&fresh, &drive_folder_id, file_name, mime_type, bytes)?
                }
                Err(e) => return Err(e),
            };
        Ok((drive_folder_id, uploaded, acc.email))
    }

    pub(crate) fn ensure_physical_drive_folder(
        &self,
        account_id: &AccountId,
        access_token: &str,
        vfolder: &VirtualFolder,
        root_folder_name: &str,
    ) -> Result<String, DomainError> {
        if let Some(cached) = self.storage.get_folder_binding(&vfolder.id, account_id)? {
            return Ok(cached);
        }
        let acc = self
            .storage
            .get_account(account_id)?
            .ok_or_else(|| DomainError::NotFound {
                kind: "drive_account",
                id: account_id.to_string(),
            })?;
        let now = self.now();
        let root_id = match acc.root_drive_folder_id {
            Some(existing) if !existing.trim().is_empty() => existing,
            _ => {
                let created = self
                    .drive
                    .ensure_folder(access_token, root_folder_name, None)?;
                self.storage
                    .set_account_root_folder(account_id, &created, now)?;
                created
            }
        };

        if vfolder.path.is_root() {
            self.storage.save_folder_binding(&FolderBinding {
                folder_id: vfolder.id.clone(),
                folder_path: "/".to_string(),
                account_id: account_id.clone(),
                drive_folder_id: root_id.clone(),
                created_at: now,
            })?;
            return Ok(root_id);
        }

        let mut parent_drive_id = root_id;
        let mut cur_path = String::new();
        for seg in vfolder.path.segments() {
            cur_path.push('/');
            cur_path.push_str(seg);
            let step_path = VirtualPath::parse(&cur_path)?;
            let step_folder = match self.storage.get_virtual_folder_by_path(&step_path)? {
                Some(f) => f,
                None => self.storage.upsert_virtual_folder(
                    &step_path,
                    FolderPlacementPolicy::AutoBalance,
                    None,
                    now,
                )?,
            };
            if let Some(bound_id) = self
                .storage
                .get_folder_binding(&step_folder.id, account_id)?
            {
                parent_drive_id = bound_id;
                continue;
            }
            let created_id = self
                .drive
                .ensure_folder(access_token, seg, Some(&parent_drive_id))?;
            self.storage.save_folder_binding(&FolderBinding {
                folder_id: step_folder.id,
                folder_path: step_path.as_str().to_string(),
                account_id: account_id.clone(),
                drive_folder_id: created_id.clone(),
                created_at: now,
            })?;
            parent_drive_id = created_id;
        }
        Ok(parent_drive_id)
    }

    fn apply_failure_cooldown(&self, account_id: &AccountId, err: &DomainError, now: u64) {
        let (secs, reason) = match err {
            DomainError::Upstream {
                quota_exceeded: true,
                ..
            } => (1800, "quota_exceeded"),
            DomainError::Upstream {
                auth_expired: true, ..
            } => (3600, "auth_expired"),
            DomainError::RateLimited(_)
            | DomainError::Upstream {
                status: 429,
                retryable: true,
                ..
            } => (120, "rate_limited"),
            DomainError::Upstream {
                retryable: true, ..
            } => (60, "upstream_transient"),
            _ => return,
        };
        let _ = self.storage.set_account_cooldown(
            account_id,
            Some(now.saturating_add(secs)),
            Some(reason),
            now,
        );
    }
}
