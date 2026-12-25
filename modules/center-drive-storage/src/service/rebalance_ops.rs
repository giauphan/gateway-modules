//! Cross-account storage rebalancer, 0-byte account drain, and zero-data-loss file relocation.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::domain::{
    plan_account_drain_moves, plan_rebalance_moves, AccountId, DomainError, FolderPlacementPolicy,
    RebalanceMoveProposal, StoredFileRecord, VirtualPath, LEASE_SENTINEL_REBALANCE,
};
use crate::ports::{AcquireLeaseRequest, FileFilter, RelocateFileCommit};

use super::CenterDriveService;

const REBALANCE_LEASE_TTL_SECS: u64 = 900;
const DRAIN_SCAN_PAGE: usize = 500;
const MAX_DRAIN_SCAN_PAGES: usize = 40;

#[derive(Debug, Clone, Serialize)]
pub struct RebalanceReport {
    pub dry_run: bool,
    pub target_max_fill_ratio: f64,
    pub proposed_moves: usize,
    pub executed_moves: usize,
    pub moved_bytes: u64,
    pub moves: Vec<RebalanceMoveProposal>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainAccountReport {
    pub account_id: AccountId,
    pub dry_run: bool,
    pub source_disabled: bool,
    pub force_unpin: bool,
    pub proposed_moves: usize,
    pub executed_moves: usize,
    pub moved_bytes: u64,
    pub remaining_files: usize,
    pub remaining_bytes: u64,
    pub pinned_skipped_files: usize,
    pub moves: Vec<RebalanceMoveProposal>,
    pub errors: Vec<String>,
}

impl CenterDriveService {
    pub fn relocate_file(
        &self,
        file_id: &str,
        target_account_id: &str,
    ) -> Result<StoredFileRecord, DomainError> {
        let cfg = self.get_config()?;
        let dst_id = AccountId::parse(target_account_id)?;
        let (file, bytes) = self.download_file_bytes(file_id, Some(cfg.max_file_bytes))?;
        if file.account_id == dst_id {
            return Ok(file);
        }

        let vpath = VirtualPath::parse(&file.virtual_folder_path)?;
        let vfolder = match self.storage.get_virtual_folder_by_path(&vpath)? {
            Some(vf) => vf,
            None => self.create_or_update_folder(
                vpath.as_str(),
                FolderPlacementPolicy::AutoBalance,
                None,
            )?,
        };
        if vfolder.placement_policy == FolderPlacementPolicy::PinnedAccount
            && vfolder.preferred_account_id.as_ref() != Some(&dst_id)
        {
            return Err(DomainError::Forbidden(format!(
                "cannot relocate file out of pinned_account folder '{}'",
                vfolder.path
            )));
        }

        let now = self.now();
        let lease = self.storage.acquire_lease(&AcquireLeaseRequest {
            account_id: &dst_id,
            size_bytes: file.size_bytes,
            reserve_margin_bytes: cfg.reserve_margin_bytes,
            max_fill_ratio: cfg.max_fill_ratio,
            sentinel: LEASE_SENTINEL_REBALANCE,
            ttl_secs: REBALANCE_LEASE_TTL_SECS,
            now,
        })?;

        let upload_res = self.execute_account_upload(
            &dst_id,
            &vfolder,
            &cfg.root_folder_name,
            &file.file_name,
            &file.mime_type,
            &bytes,
        );

        let (new_drive_folder_id, uploaded, dst_email) = match upload_res {
            Ok(tuple) => tuple,
            Err(err) => {
                let _ = self.storage.release_lease(&lease.lease_id, self.now());
                return Err(err);
            }
        };

        let old_account = file.account_id.clone();
        let old_drive_file_id = file.drive_file_id.clone();
        let commit_now = self.now();
        let relocated = self.storage.relocate_file_record(&RelocateFileCommit {
            file_id: &file.id,
            from_account: &old_account,
            to_account: &dst_id,
            to_email: &dst_email,
            new_drive_file_id: &uploaded.drive_file_id,
            new_drive_folder_id: &new_drive_folder_id,
            lease_id: &lease.lease_id,
            now: commit_now,
        })?;

        if let Ok(src_tok) = self.ensure_valid_access_token(&old_account) {
            let _ = self.drive.delete_file(&src_tok, &old_drive_file_id);
        }
        Ok(relocated)
    }

    pub fn rebalance_pool(
        &self,
        target_max_fill_ratio: Option<f64>,
        max_moves: Option<usize>,
        dry_run: bool,
    ) -> Result<RebalanceReport, DomainError> {
        let now = self.now();
        let _ = self.storage.reap_expired_leases(now)?;
        let cfg = self.get_config()?;
        let ratio = target_max_fill_ratio
            .unwrap_or(cfg.max_fill_ratio * 0.90)
            .clamp(0.10, 0.99);
        let cap_moves = max_moves.unwrap_or(10).clamp(1, 100);

        let accounts = self.storage.list_accounts()?;
        let folders = self.storage.list_virtual_folders()?;
        let files = self.storage.list_files(&FileFilter {
            limit: 500,
            ..FileFilter::default()
        })?;

        let proposals = plan_rebalance_moves(
            &accounts,
            &files,
            &folders,
            ratio,
            cap_moves,
            cfg.reserve_margin_bytes,
            now,
        );
        if dry_run {
            let planned_bytes = proposals.iter().map(|m| m.size_bytes).sum();
            return Ok(RebalanceReport {
                dry_run: true,
                target_max_fill_ratio: ratio,
                proposed_moves: proposals.len(),
                executed_moves: 0,
                moved_bytes: planned_bytes,
                moves: proposals,
                errors: Vec::new(),
            });
        }

        let mut executed = 0usize;
        let mut moved_bytes = 0u64;
        let mut errors = Vec::new();
        for prop in &proposals {
            match self.relocate_file(&prop.file_id, prop.to_account_id.as_str()) {
                Ok(rec) => {
                    executed += 1;
                    moved_bytes = moved_bytes.saturating_add(rec.size_bytes);
                }
                Err(err) => errors.push(format!("{}: {err}", prop.file_id)),
            }
        }

        Ok(RebalanceReport {
            dry_run: false,
            target_max_fill_ratio: ratio,
            proposed_moves: proposals.len(),
            executed_moves: executed,
            moved_bytes,
            moves: proposals,
            errors,
        })
    }

    pub fn drain_account(
        &self,
        raw_account_id: &str,
        max_moves: Option<usize>,
        dry_run: bool,
        disable_source: bool,
        force_unpin: bool,
    ) -> Result<DrainAccountReport, DomainError> {
        let src_id = AccountId::parse(raw_account_id)?;
        let now = self.now();
        let _ = self.storage.reap_expired_leases(now)?;
        let existing = self
            .storage
            .get_account(&src_id)?
            .ok_or_else(|| DomainError::NotFound {
                kind: "drive_account",
                id: src_id.to_string(),
            })?;

        let source_disabled = if !dry_run && disable_source && existing.enabled {
            let _ = self.storage.set_account_enabled(&src_id, false, now)?;
            true
        } else {
            !existing.enabled
        };

        let cfg = self.get_config()?;
        let cap_moves = max_moves.unwrap_or(100).clamp(1, 500);
        let accounts = self.storage.list_accounts()?;
        let folders = self.storage.list_virtual_folders()?;
        let src_files = self.collect_account_files(&src_id)?;

        let pinned_paths: HashSet<&str> = folders
            .iter()
            .filter(|f| f.placement_policy == FolderPlacementPolicy::PinnedAccount)
            .map(|f| f.path.as_str())
            .collect();
        let pinned_skipped_files = if force_unpin {
            0
        } else {
            src_files
                .iter()
                .filter(|f| pinned_paths.contains(f.virtual_folder_path.as_str()))
                .count()
        };

        let proposals = plan_account_drain_moves(
            &accounts,
            &src_files,
            &folders,
            &src_id,
            cap_moves,
            cfg.max_fill_ratio,
            cfg.reserve_margin_bytes,
            force_unpin,
            now,
        );

        if dry_run {
            let planned_bytes: u64 = proposals.iter().map(|m| m.size_bytes).sum();
            let total_bytes: u64 = src_files.iter().map(|f| f.size_bytes).sum();
            return Ok(DrainAccountReport {
                account_id: src_id,
                dry_run: true,
                source_disabled,
                force_unpin,
                proposed_moves: proposals.len(),
                executed_moves: 0,
                moved_bytes: planned_bytes,
                remaining_files: src_files.len().saturating_sub(proposals.len()),
                remaining_bytes: total_bytes.saturating_sub(planned_bytes),
                pinned_skipped_files,
                moves: proposals,
                errors: Vec::new(),
            });
        }

        let mut executed = 0usize;
        let mut moved_bytes = 0u64;
        let mut errors = Vec::new();
        for prop in &proposals {
            if force_unpin {
                self.rehome_pinned_folder_if_needed(
                    &prop.virtual_folder_path,
                    &src_id,
                    &prop.to_account_id,
                );
            }
            match self.relocate_file(&prop.file_id, prop.to_account_id.as_str()) {
                Ok(rec) => {
                    executed += 1;
                    moved_bytes = moved_bytes.saturating_add(rec.size_bytes);
                }
                Err(err) => errors.push(format!("{}: {err}", prop.file_id)),
            }
        }

        let after_files = self.collect_account_files(&src_id)?;
        let remaining_bytes: u64 = after_files.iter().map(|f| f.size_bytes).sum();

        Ok(DrainAccountReport {
            account_id: src_id,
            dry_run: false,
            source_disabled,
            force_unpin,
            proposed_moves: proposals.len(),
            executed_moves: executed,
            moved_bytes,
            remaining_files: after_files.len(),
            remaining_bytes,
            pinned_skipped_files,
            moves: proposals,
            errors,
        })
    }

    pub(crate) fn collect_account_files(
        &self,
        account_id: &AccountId,
    ) -> Result<Vec<StoredFileRecord>, DomainError> {
        let mut all = Vec::new();
        for page in 0..MAX_DRAIN_SCAN_PAGES {
            let batch = self.storage.list_files(&FileFilter {
                account_id: Some(account_id.to_string()),
                limit: DRAIN_SCAN_PAGE,
                offset: page * DRAIN_SCAN_PAGE,
                ..FileFilter::default()
            })?;
            let count = batch.len();
            all.extend(batch);
            if count < DRAIN_SCAN_PAGE {
                break;
            }
        }
        Ok(all)
    }

    fn rehome_pinned_folder_if_needed(
        &self,
        folder_path: &str,
        old_pinned: &AccountId,
        new_pinned: &AccountId,
    ) {
        let Ok(vpath) = VirtualPath::parse(folder_path) else {
            return;
        };
        let Ok(Some(vf)) = self.storage.get_virtual_folder_by_path(&vpath) else {
            return;
        };
        if vf.placement_policy == FolderPlacementPolicy::PinnedAccount
            && vf.preferred_account_id.as_ref() == Some(old_pinned)
        {
            let _ = self.storage.upsert_virtual_folder(
                &vpath,
                FolderPlacementPolicy::PinnedAccount,
                Some(new_pinned),
                self.now(),
            );
        }
    }
}
