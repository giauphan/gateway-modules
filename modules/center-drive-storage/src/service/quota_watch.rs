//! Live Google Drive quota synchronization, `5 TB -> 15 GB / 5 GB` downgrade detection,
//! automatic emergency evacuation, and background periodic watcher thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::domain::{
    AccountId, CenterDriveConfig, DomainError, DriveAccountRecord, DriveAccountSummary,
    QuotaDropAlert,
};

use super::CenterDriveService;

const WATCHER_POLL_TICK_MS: u64 = 500;
const WATCHER_SWEEP_EVERY_TICKS: u64 = 20;
const AUTO_EVACUATE_BATCH_CAP: usize = 100;
const MAX_STORED_ALERTS: usize = 50;

pub fn spawn_quota_watcher(
    service: Arc<CenterDriveService>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut ticks = 0u64;
        while !stop.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(WATCHER_POLL_TICK_MS));
            if stop.load(Ordering::Acquire) {
                break;
            }
            ticks = ticks.saturating_add(1);
            if ticks >= WATCHER_SWEEP_EVERY_TICKS {
                ticks = 0;
                let _ = service.run_periodic_quota_watch_if_due();
            }
        }
    })
}

impl CenterDriveService {
    pub fn list_quota_alerts(&self) -> Result<Vec<QuotaDropAlert>, DomainError> {
        self.storage.load_quota_alerts()
    }

    pub fn clear_quota_alerts(&self, account_id: Option<&str>) -> Result<usize, DomainError> {
        let mut alerts = self.storage.load_quota_alerts()?;
        let before = alerts.len();
        match account_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let target = AccountId::parse(raw)?;
                alerts.retain(|a| a.account_id != target);
            }
            None => alerts.clear(),
        }
        let cleared = before.saturating_sub(alerts.len());
        if cleared > 0 {
            self.storage.save_quota_alerts(&alerts)?;
        }
        Ok(cleared)
    }

    pub fn sync_account_quotas(
        &self,
        target_account_id: Option<&str>,
    ) -> Result<Vec<DriveAccountSummary>, DomainError> {
        let accounts = match target_account_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let id = AccountId::parse(raw)?;
                let acc = self
                    .storage
                    .get_account(&id)?
                    .ok_or_else(|| DomainError::NotFound {
                        kind: "drive_account",
                        id: id.to_string(),
                    })?;
                vec![acc]
            }
            None => self
                .storage
                .list_accounts()?
                .into_iter()
                .filter(|a| a.enabled)
                .collect(),
        };

        let cfg = self.get_config()?;
        let mut summaries = Vec::with_capacity(accounts.len());
        for acc in accounts {
            let summary = self.sync_single_account_and_detect_drop(&acc, &cfg)?;
            summaries.push(summary);
        }
        Ok(summaries)
    }

    pub fn run_periodic_quota_watch_if_due(&self) -> Result<usize, DomainError> {
        let cfg = self.get_config()?;
        if cfg.quota_sync_interval_secs == 0 {
            return Ok(0);
        }
        let now = self.now();
        let due_accounts: Vec<DriveAccountRecord> = self
            .storage
            .list_accounts()?
            .into_iter()
            .filter(|a| {
                a.enabled
                    && a.has_usable_credentials()
                    && a.last_synced_at
                        .is_none_or(|ts| now.saturating_sub(ts) >= cfg.quota_sync_interval_secs)
            })
            .collect();

        let mut synced = 0usize;
        for acc in due_accounts {
            if self.sync_single_account_and_detect_drop(&acc, &cfg).is_ok() {
                synced += 1;
            }
        }
        Ok(synced)
    }

    fn sync_single_account_and_detect_drop(
        &self,
        prev: &DriveAccountRecord,
        cfg: &CenterDriveConfig,
    ) -> Result<DriveAccountSummary, DomainError> {
        let tok = self.ensure_valid_access_token(&prev.id)?;
        let quota = match self.drive.fetch_about_quota(&tok) {
            Ok(q) => q,
            Err(DomainError::Upstream {
                auth_expired: true, ..
            }) if prev.refresh_token.is_some() => {
                let fresh = self.force_refresh_token(&prev.id)?;
                self.drive.fetch_about_quota(&fresh)?
            }
            Err(e) => return Err(e),
        };

        let now = self.now();
        let prev_limit = prev.quota_limit_bytes;
        let mut updated = self.storage.update_account_quota(&prev.id, &quota, now)?;

        if prev_limit > 0 && quota.limit_bytes > 0 && quota.limit_bytes < prev_limit {
            let over_quota = updated.fill_ratio() >= cfg.max_fill_ratio
                || updated.effective_free_bytes(cfg.reserve_margin_bytes) == 0;
            let (evac_files, evac_bytes) = if cfg.auto_rebalance_on_quota_drop && over_quota {
                match self.drain_account(
                    prev.id.as_str(),
                    Some(AUTO_EVACUATE_BATCH_CAP),
                    false,
                    false,
                    false,
                ) {
                    Ok(rep) => (rep.executed_moves, rep.moved_bytes),
                    Err(_) => (0, 0),
                }
            } else {
                (0, 0)
            };

            if evac_files > 0 {
                if let Ok(Some(reloaded)) = self.storage.get_account(&prev.id) {
                    updated = reloaded;
                }
            }

            self.record_quota_drop_alert(QuotaDropAlert {
                id: format!("qdrop-{}-{now}", prev.id),
                account_id: prev.id.clone(),
                email: updated.email.clone(),
                previous_limit_bytes: prev_limit,
                new_limit_bytes: quota.limit_bytes,
                usage_bytes: updated.quota_used_bytes,
                over_quota,
                auto_evacuated_files: evac_files,
                auto_evacuated_bytes: evac_bytes,
                detected_at: now,
            })?;
        }

        Ok(updated.to_summary(now, cfg.reserve_margin_bytes, cfg.max_fill_ratio))
    }

    fn record_quota_drop_alert(&self, alert: QuotaDropAlert) -> Result<(), DomainError> {
        let mut alerts = self.storage.load_quota_alerts()?;
        alerts.retain(|existing| {
            !(existing.account_id == alert.account_id
                && existing.new_limit_bytes == alert.new_limit_bytes)
        });
        alerts.insert(0, alert);
        if alerts.len() > MAX_STORED_ALERTS {
            alerts.truncate(MAX_STORED_ALERTS);
        }
        self.storage.save_quota_alerts(&alerts)
    }
}
