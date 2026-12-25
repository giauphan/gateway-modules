//! Duplicate Validation & Auto-Removal Pool Mutations for `ProxyPool`.
//!
//! Clean Architecture: Application Layer (Submodule of `proxy_pool`).

use super::identity::now_epoch_secs;
use super::mutations::merge_live_health_into_disk;
use super::ProxyPool;
use crate::domain::{
    proxy_endpoint_dedup_key, validate_and_deduplicate_proxies, DedupReport, DuplicateEntry,
    DuplicateReason, UpstreamProxy,
};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

impl ProxyPool {
    fn cleanup_state_for_removed(&self, removed_ids: &[String]) {
        if removed_ids.is_empty() {
            return;
        }
        if let Ok(mut sessions) = self.sticky_sessions.write() {
            sessions.retain(|_, v| !removed_ids.iter().any(|r| r == &v.proxy_id));
        }
        self.provider_dist
            .invalidate_leases_for_proxies(removed_ids);
        if let Ok(mut counters) = self.group_rr_counters.lock() {
            for r in removed_ids {
                counters.remove(r);
            }
        }
        for r in removed_ids {
            self.exit_ip_cache.invalidate(r, None);
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
    }

    fn sweep_existing_duplicates_in_list(
        &self,
        list: &mut Vec<UpstreamProxy>,
    ) -> Vec<DuplicateEntry> {
        let outcome = validate_and_deduplicate_proxies(list, &BTreeMap::new());
        if outcome.removed_ids.is_empty() {
            return Vec::new();
        }
        *list = outcome.kept;
        self.cleanup_state_for_removed(&outcome.removed_ids);
        outcome.duplicates
    }

    fn insert_with_dedup(
        list: &mut Vec<UpstreamProxy>,
        proxy: UpstreamProxy,
        allow_duplicates: bool,
    ) -> (String, Vec<DuplicateEntry>) {
        let proxy_id = proxy.id.clone();
        if let Some(pos) = list.iter().position(|p| p.id == proxy_id) {
            list[pos] = proxy;
            return (proxy_id, Vec::new());
        }

        if !allow_duplicates {
            if let Some(ep_key) = proxy_endpoint_dedup_key(&proxy) {
                if let Some(pos) = list.iter().position(|existing| {
                    proxy_endpoint_dedup_key(existing).as_deref() == Some(ep_key.as_str())
                }) {
                    let existing = &list[pos];
                    let dup_list = if crate::domain::is_better_keeper(existing, &proxy) {
                        let loser = std::mem::replace(&mut list[pos], proxy);
                        vec![DuplicateEntry {
                            removed_id: loser.id,
                            kept_id: proxy_id.clone(),
                            reason: DuplicateReason::SameEndpoint,
                            host: loser.host,
                            port: loser.port,
                            exit_ip: None,
                        }]
                    } else {
                        let kept_id = existing.id.clone();
                        let dup = DuplicateEntry {
                            removed_id: proxy.id,
                            kept_id: kept_id.clone(),
                            reason: DuplicateReason::SameEndpoint,
                            host: proxy.host,
                            port: proxy.port,
                            exit_ip: None,
                        };
                        return (kept_id, vec![dup]);
                    };
                    return (proxy_id, dup_list);
                }
            }
        }

        list.push(proxy);
        (proxy_id, Vec::new())
    }

    pub(super) fn add_proxy_validated_impl(
        &self,
        proxy: UpstreamProxy,
        allow_duplicates: bool,
    ) -> Result<(String, Vec<DuplicateEntry>), String> {
        proxy.validate_for_persistence()?;
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;

        let mut list = self.storage.load_proxies();
        if let Ok(in_mem) = self.proxies.read() {
            merge_live_health_into_disk(&mut list, &in_mem, now_epoch_secs());
        }

        let (kept_id, mut duplicates) = Self::insert_with_dedup(&mut list, proxy, allow_duplicates);
        let mut swept_ids: Vec<String> = duplicates
            .iter()
            .filter(|d| d.removed_id != kept_id)
            .map(|d| d.removed_id.clone())
            .collect();

        if !allow_duplicates {
            let swept = self.sweep_existing_duplicates_in_list(&mut list);
            for d in &swept {
                swept_ids.push(d.removed_id.clone());
            }
            duplicates.extend(swept);
        }

        if swept_ids.is_empty()
            && duplicates
                .iter()
                .any(|d| d.kept_id == kept_id && d.removed_id != kept_id)
        {
            // Existing entry was kept and incoming duplicate was rejected without modifying pool
            return Ok((kept_id, duplicates));
        }

        self.storage.save_proxies(&list)?;
        self.cleanup_state_for_removed(&swept_ids);
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        Ok((kept_id, duplicates))
    }

    pub(super) fn add_proxies_batch_validated_impl(
        &self,
        proxies: Vec<UpstreamProxy>,
        allow_duplicates: bool,
    ) -> Result<(Vec<String>, Vec<DuplicateEntry>), String> {
        if proxies.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        for proxy in &proxies {
            proxy.validate_for_persistence()?;
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        if let Ok(in_mem) = self.proxies.read() {
            merge_live_health_into_disk(&mut list, &in_mem, now_epoch_secs());
        }

        let mut added_ids: Vec<String> = Vec::with_capacity(proxies.len());
        let mut duplicates: Vec<DuplicateEntry> = Vec::new();
        let mut removed_ids: Vec<String> = Vec::new();

        for proxy in proxies {
            let incoming_id = proxy.id.clone();
            let (kept_id, dups) = Self::insert_with_dedup(&mut list, proxy, allow_duplicates);
            if (dups.is_empty() || kept_id == incoming_id) && !added_ids.contains(&kept_id) {
                added_ids.push(kept_id);
            }
            for d in dups {
                if d.removed_id != incoming_id {
                    removed_ids.push(d.removed_id.clone());
                }
                duplicates.push(d);
            }
        }

        if !allow_duplicates {
            let swept = self.sweep_existing_duplicates_in_list(&mut list);
            for d in &swept {
                removed_ids.push(d.removed_id.clone());
            }
            duplicates.extend(swept);
        }

        self.storage.save_proxies(&list)?;
        self.cleanup_state_for_removed(&removed_ids);
        added_ids.retain(|id| list.iter().any(|p| p.id == *id));
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        Ok((added_ids, duplicates))
    }

    pub(super) fn deduplicate_proxies_impl(
        &self,
        exit_ips_by_id: &BTreeMap<String, String>,
        dry_run: bool,
    ) -> Result<DedupReport, String> {
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        if let Ok(in_mem) = self.proxies.read() {
            merge_live_health_into_disk(&mut list, &in_mem, now_epoch_secs());
        }
        let total_before = list.len();
        let outcome = validate_and_deduplicate_proxies(&list, exit_ips_by_id);

        if !dry_run && !outcome.removed_ids.is_empty() {
            self.storage.save_proxies(&outcome.kept)?;
            self.cleanup_state_for_removed(&outcome.removed_ids);
            self.dirty_health_count.store(0, Ordering::Relaxed);
            if let Ok(mut write_lock) = self.proxies.write() {
                *write_lock = outcome.kept.clone();
            }
        }

        Ok(outcome.into_report(total_before))
    }
}
