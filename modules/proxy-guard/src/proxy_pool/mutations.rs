//! Pool persistence sync and CRUD mutations for `ProxyPool`.
//!
//! Clean Architecture: Application Layer (Submodule of `proxy_pool`).

use super::identity::{now_epoch_secs, same_proxy_identity};
use super::ProxyPool;
use crate::domain::{
    countries_match, extract_country_from_username, normalize_client_preferred_countries,
    normalize_provider_preferred_countries, UpstreamProxy, UpstreamProxyUpdate,
};
use std::collections::HashSet;
use std::sync::atomic::Ordering;

fn merge_live_health_into_disk(
    disk: &mut [UpstreamProxy],
    in_mem: &[UpstreamProxy],
    now_secs: u64,
) {
    for p in disk.iter_mut() {
        if let Some(live) = in_mem.iter().find(|m| m.id == p.id) {
            if live.success_count > p.success_count {
                p.success_count = live.success_count;
            }
            if live.failure_count > p.failure_count {
                p.failure_count = live.failure_count;
            }
            if live.is_auth_quarantined(now_secs) && !p.is_auth_quarantined(now_secs) {
                p.quarantined_until_epoch_secs = live.quarantined_until_epoch_secs;
            }
            if live.is_in_cooldown(now_secs) && !p.is_in_cooldown(now_secs) {
                p.cooldown_until_epoch_secs = live.cooldown_until_epoch_secs;
            }
            if p.last_error.is_none() && live.last_error.is_some() {
                p.last_error.clone_from(&live.last_error);
                p.last_error_at.clone_from(&live.last_error_at);
            }
        }
    }
}

pub(super) fn proxies_config_changed(current: &[UpstreamProxy], disk: &[UpstreamProxy]) -> bool {
    if current.len() != disk.len() {
        return true;
    }
    current.iter().zip(disk.iter()).any(|(cur, d)| {
        cur.id != d.id
            || cur.url != d.url
            || cur.enabled != d.enabled
            || cur.country != d.country
            || cur.pool_name != d.pool_name
            || (cur.quarantined_until_epoch_secs.is_some()
                && d.quarantined_until_epoch_secs.is_none())
            || (cur.cooldown_until_epoch_secs.is_some() && d.cooldown_until_epoch_secs.is_none())
    })
}

impl ProxyPool {
    pub(super) fn sync_pool_state_from_storage(&self) {
        let Ok(_mutation_guard) = self.mutation_lock.try_lock() else {
            return;
        };
        let now = now_epoch_secs();
        self.last_pool_sync_secs.store(now, Ordering::Relaxed);

        let mut loaded = self.storage.load_proxies();
        let disk_reset_seq = self.storage.load_health_reset_seq();
        let seen_reset_seq = self.last_health_reset_seq.load(Ordering::Relaxed);
        let remote_health_reset = disk_reset_seq > seen_reset_seq;
        let dirty_health = self.dirty_health_count.load(Ordering::Relaxed);
        if dirty_health == 0 || remote_health_reset {
            self.reconcile_group_rr_counters(&loaded);
            if let Ok(mut lock) = self.proxies.write() {
                if !remote_health_reset {
                    merge_live_health_into_disk(&mut loaded, &lock, now);
                }
                *lock = loaded;
            }
            if remote_health_reset {
                self.last_health_reset_seq
                    .store(disk_reset_seq, Ordering::Relaxed);
                self.dirty_health_count.store(0, Ordering::Relaxed);
                self.dirty_provider_health.store(0, Ordering::Relaxed);
                self.dirty_bandit_ewma.store(0, Ordering::Relaxed);
                self.provider_dist.clear_cooldowns();
                self.bandit_ewma.reset_all();
            }
        } else {
            let needs_reconcile = if let Ok(mut lock) = self.proxies.write() {
                if proxies_config_changed(&lock, &loaded) {
                    merge_live_health_into_disk(&mut loaded, &lock, now);
                    *lock = loaded.clone();
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if needs_reconcile {
                // Reconcile group_rr_counters AFTER releasing self.proxies.write() to preserve lock order
                self.reconcile_group_rr_counters(&loaded);
            }
        }

        if self.dirty_rr_count.load(Ordering::Relaxed) == 0 {
            let counter = self.storage.load_rr_counter();
            self.rr_counter.store(counter, Ordering::Relaxed);
        }

        if self.dirty_provider_health.load(Ordering::Relaxed) > 0 {
            let records = self.provider_dist.export_health_records();
            if self.storage.save_provider_health(&records).is_ok() {
                self.dirty_provider_health.store(0, Ordering::Relaxed);
            }
        }
        let persisted_provider_health = self.storage.load_provider_health();
        self.provider_dist
            .merge_health_records(&persisted_provider_health);

        if let Some(persisted_bandit) = self.storage.load_bandit_ewma_snapshot() {
            self.bandit_ewma.merge_snapshot(&persisted_bandit);
        }
        if self.dirty_bandit_ewma.load(Ordering::Relaxed) > 0 {
            let snap = self.bandit_ewma.export_snapshot();
            if self.storage.save_bandit_ewma_snapshot(&snap).is_ok() {
                self.dirty_bandit_ewma.store(0, Ordering::Relaxed);
            }
        }

        if let Some(persisted_strategy) = self.storage.load_strategy() {
            let mut changed = false;
            if let Ok(mut lock) = self.strategy.write() {
                if *lock != persisted_strategy {
                    *lock = persisted_strategy;
                    changed = true;
                }
            }
            if changed {
                if let Ok(mut sessions) = self.sticky_sessions.write() {
                    sessions.clear();
                }
            }
        }

        if let Some(persisted_port) = self.storage.load_proxy_listener_port() {
            self.proxy_listener_port
                .store(persisted_port, Ordering::Relaxed);
        }

        if let Some(persisted_ip) = self.storage.load_detected_public_ip() {
            if let Ok(mut guard) = self.detected_public_ip.write() {
                *guard = Some(persisted_ip);
            }
        }

        if !self.auth_pw_env_override.load(Ordering::Relaxed) {
            let loaded_pw = self.storage.load_proxy_auth_password();
            if let Ok(mut lock) = self.proxy_auth_password.write() {
                *lock = loaded_pw;
            }
            self.last_auth_pw_sync_secs.store(now, Ordering::Relaxed);
        }

        if !self.allowlist_env_override.load(Ordering::Relaxed) {
            let loaded_allowlist = self.storage.load_client_ip_allowlist();
            if let Ok(mut lock) = self.client_ip_allowlist.write() {
                *lock = loaded_allowlist;
            }
        }

        if !self.resi_providers_env_override.load(Ordering::Relaxed) {
            let loaded_resi_providers = crate::domain::normalize_resi_allowed_providers(
                self.storage.load_resi_allowed_providers(),
            );
            if let Ok(mut lock) = self.resi_allowed_providers.write() {
                *lock = loaded_resi_providers;
            }
        }

        if let Ok(loaded_client_pref) =
            normalize_client_preferred_countries(self.storage.load_client_preferred_countries())
        {
            if let Ok(mut lock) = self.client_preferred_countries.write() {
                *lock = loaded_client_pref;
            }
        }
        if let Ok(loaded_prov_pref) =
            normalize_provider_preferred_countries(self.storage.load_provider_preferred_countries())
        {
            if let Ok(mut lock) = self.provider_preferred_countries.write() {
                *lock = loaded_prov_pref;
            }
        }

        if !self.max_concurrent_env_override.load(Ordering::Relaxed) {
            if let Some(loaded_limit) = self.storage.load_max_concurrent_per_proxy() {
                self.max_concurrent_per_proxy
                    .store(loaded_limit, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn add_proxy_impl(&self, proxy: UpstreamProxy) -> Result<String, String> {
        proxy.validate_for_persistence()?;
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let proxy_id = proxy.id.clone();

        let mut list = self.storage.load_proxies();
        if let Ok(in_mem) = self.proxies.read() {
            merge_live_health_into_disk(&mut list, &in_mem, now_epoch_secs());
        }
        let idx = if let Some(pos) = list.iter().position(|p| p.id == proxy_id) {
            list[pos] = proxy;
            pos
        } else {
            list.push(proxy);
            list.len() - 1
        };

        self.storage.upsert_proxy(&list[idx], &list)?;
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        Ok(proxy_id)
    }

    pub(super) fn add_proxies_batch_impl(
        &self,
        proxies: Vec<UpstreamProxy>,
    ) -> Result<Vec<String>, String> {
        if proxies.is_empty() {
            return Ok(Vec::new());
        }
        for proxy in &proxies {
            proxy.validate_for_persistence()?;
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        if let Ok(in_mem) = self.proxies.read() {
            merge_live_health_into_disk(&mut list, &in_mem, now_epoch_secs());
        }
        let mut added_ids = Vec::with_capacity(proxies.len());

        for proxy in proxies {
            let proxy_id = proxy.id.clone();
            if let Some(pos) = list.iter().position(|p| p.id == proxy_id) {
                list[pos] = proxy;
            } else {
                list.push(proxy);
            }
            added_ids.push(proxy_id);
        }

        self.storage.save_proxies(&list)?;
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        Ok(added_ids)
    }

    pub(super) fn replace_proxies_impl(&self, proxies: Vec<UpstreamProxy>) -> Result<(), String> {
        for proxy in &proxies {
            proxy.validate_for_persistence()?;
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut unique_proxies: Vec<UpstreamProxy> = Vec::with_capacity(proxies.len());
        let mut seen = HashSet::with_capacity(proxies.len());
        for p in proxies {
            if seen.insert(p.id.clone()) {
                unique_proxies.push(p);
            }
        }
        self.storage.save_proxies(&unique_proxies)?;
        self.reconcile_group_rr_counters(&unique_proxies);
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = unique_proxies;
        }
        Ok(())
    }

    pub(super) fn remove_proxies_batch_impl(&self, ids: &[String]) -> Result<Vec<String>, String> {
        let targets: Vec<&str> = ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if targets.is_empty() {
            return Err("Missing required 'ids' list".to_string());
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        let mut resolved_ids: HashSet<String> = HashSet::with_capacity(targets.len());

        for target in &targets {
            if let Some(exact) = list.iter().find(|p| p.id == *target) {
                resolved_ids.insert(exact.id.clone());
                continue;
            }
            let target_cc = target
                .splitn(3, ':')
                .nth(2)
                .and_then(extract_country_from_username);
            let mut identity_matches = list
                .iter()
                .filter(|p| same_proxy_identity(p, target))
                .collect::<Vec<_>>();
            if identity_matches.is_empty() {
                continue;
            }
            if let Some(ref cc) = target_cc {
                let cc_exact: Vec<_> = identity_matches
                    .iter()
                    .copied()
                    .filter(|p| {
                        p.country
                            .as_deref()
                            .is_some_and(|pc| countries_match(pc, cc))
                    })
                    .collect();
                if !cc_exact.is_empty() {
                    identity_matches = cc_exact;
                }
            }
            if let Some(chosen) = identity_matches.first() {
                resolved_ids.insert(chosen.id.clone());
            }
        }

        let mut removed = Vec::with_capacity(resolved_ids.len());
        list.retain(|p| {
            if resolved_ids.contains(&p.id) {
                removed.push(p.id.clone());
                false
            } else {
                true
            }
        });

        if removed.is_empty() {
            if ids.len() == 1 {
                return Err(format!("Proxy with ID '{}' not found in pool", ids[0]));
            }
            return Err("No matching proxy IDs found in pool".to_string());
        }

        if removed.len() == 1 {
            self.storage.delete_proxy(&removed[0], &list)?;
        } else {
            self.storage.save_proxies(&list)?;
        }
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        self.dirty_health_count.store(0, Ordering::Relaxed);
        if let Ok(mut sessions) = self.sticky_sessions.write() {
            sessions.retain(|_, v| !removed.contains(&v.proxy_id));
        }
        self.provider_dist.invalidate_leases_for_proxies(&removed);
        if let Ok(mut counters) = self.group_rr_counters.lock() {
            for r in &removed {
                counters.remove(r);
            }
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(removed)
    }

    pub(super) fn update_proxy_impl(
        &self,
        patch: UpstreamProxyUpdate,
    ) -> Result<UpstreamProxy, String> {
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        let pos = list
            .iter()
            .position(|p| p.id == patch.id)
            .ok_or_else(|| format!("Proxy with ID '{}' not found in pool", patch.id))?;
        let updated = patch.apply_to(&list[pos])?;
        if updated.id != patch.id
            && list
                .iter()
                .enumerate()
                .any(|(idx, p)| idx != pos && p.id == updated.id)
        {
            return Err(format!(
                "Another proxy with ID '{}' already exists in pool",
                updated.id
            ));
        }

        let reset_requested = patch.reset_health;
        list[pos] = updated.clone();
        if updated.id == patch.id {
            self.storage.upsert_proxy(&updated, &list)?;
        } else {
            self.storage.save_proxies(&list)?;
        }
        if reset_requested {
            if let Ok(seq) = self.storage.bump_health_reset_seq() {
                self.last_health_reset_seq.store(seq, Ordering::Relaxed);
            }
        }
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        if updated.id != patch.id {
            if let Ok(mut sessions) = self.sticky_sessions.write() {
                sessions.retain(|_, v| v.proxy_id != patch.id);
            }
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(updated)
    }

    pub(super) fn update_proxies_batch_impl(
        &self,
        ids: &[String],
        template_patch: &UpstreamProxyUpdate,
    ) -> Result<Vec<UpstreamProxy>, String> {
        let targets: HashSet<&str> = ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if targets.is_empty() {
            return Err("Missing required 'ids' list".to_string());
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        let mut updated_records = Vec::with_capacity(targets.len());
        let mut renamed_ids: HashSet<String> = HashSet::new();

        for item in &mut list {
            if !targets.contains(item.id.as_str()) {
                continue;
            }
            let old_id = item.id.clone();
            let mut per_record_patch = template_patch.clone();
            per_record_patch.id = old_id.clone();
            let updated = per_record_patch.apply_to(item)?;
            if updated.id != old_id {
                renamed_ids.insert(old_id);
            }
            *item = updated.clone();
            updated_records.push(updated);
        }

        if updated_records.is_empty() {
            return Err("No matching proxy IDs found in pool".to_string());
        }

        let mut seen = HashSet::with_capacity(list.len());
        for p in &list {
            if !seen.insert(p.id.as_str()) {
                return Err(format!(
                    "Batch update would create duplicate proxy ID '{}'",
                    p.id
                ));
            }
        }

        if updated_records.len() == 1 && renamed_ids.is_empty() {
            self.storage.upsert_proxy(&updated_records[0], &list)?;
        } else {
            self.storage.save_proxies(&list)?;
        }

        if template_patch.reset_health {
            if let Ok(seq) = self.storage.bump_health_reset_seq() {
                self.last_health_reset_seq.store(seq, Ordering::Relaxed);
            }
        }
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        if !renamed_ids.is_empty() {
            if let Ok(mut sessions) = self.sticky_sessions.write() {
                sessions.retain(|_, v| !renamed_ids.contains(&v.proxy_id));
            }
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(updated_records)
    }

    pub(super) fn apply_proxy_updates_batch_impl(
        &self,
        patches: &[UpstreamProxyUpdate],
    ) -> Result<Vec<UpstreamProxy>, String> {
        if patches.is_empty() {
            return Err("Missing proxy updates in 'updates' array".to_string());
        }
        let mut by_id: std::collections::HashMap<&str, &UpstreamProxyUpdate> =
            std::collections::HashMap::with_capacity(patches.len());
        for patch in patches {
            let trimmed = patch.id.trim();
            if trimmed.is_empty() {
                return Err("Each update entry must include a non-empty 'id'".to_string());
            }
            by_id.insert(trimmed, patch);
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        let mut updated_records = Vec::with_capacity(by_id.len());
        let mut renamed_ids: HashSet<String> = HashSet::new();
        let mut any_reset_health = false;

        for item in &mut list {
            let Some(patch) = by_id.get(item.id.as_str()).copied() else {
                continue;
            };
            let old_id = item.id.clone();
            if patch.reset_health {
                any_reset_health = true;
            }
            let updated = patch.apply_to(item)?;
            if updated.id != old_id {
                renamed_ids.insert(old_id);
            }
            *item = updated.clone();
            updated_records.push(updated);
        }

        if updated_records.is_empty() {
            return Err("No matching proxy IDs found in pool".to_string());
        }

        let mut seen = HashSet::with_capacity(list.len());
        for p in &list {
            if !seen.insert(p.id.as_str()) {
                return Err(format!(
                    "Batch update would create duplicate proxy ID '{}'",
                    p.id
                ));
            }
        }

        if updated_records.len() == 1 && renamed_ids.is_empty() {
            self.storage.upsert_proxy(&updated_records[0], &list)?;
        } else {
            self.storage.save_proxies(&list)?;
        }

        if any_reset_health {
            if let Ok(seq) = self.storage.bump_health_reset_seq() {
                self.last_health_reset_seq.store(seq, Ordering::Relaxed);
            }
        }
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        if !renamed_ids.is_empty() {
            if let Ok(mut sessions) = self.sticky_sessions.write() {
                sessions.retain(|_, v| !renamed_ids.contains(&v.proxy_id));
            }
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(updated_records)
    }

    pub(super) fn restore_unhealthy_proxies_impl(&self) -> Result<usize, String> {
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let now_secs = now_epoch_secs();
        let dirty_health = self.dirty_health_count.load(Ordering::Relaxed);
        let disk = self.storage.load_proxies();
        let in_mem_guard = self.proxies.read().ok();

        // Merge in-memory live health/quarantine state onto disk records so recent daemon
        // counters or local failures/407s are not discarded during batch restoration.
        let mut list = if dirty_health > 0
            && in_mem_guard
                .as_ref()
                .is_some_and(|mem| !mem.is_empty() && !proxies_config_changed(mem, &disk))
        {
            in_mem_guard.as_deref().cloned().unwrap_or_default()
        } else {
            let mut merged = disk;
            if let Some(in_mem) = in_mem_guard.as_ref() {
                for p in &mut merged {
                    if let Some(live) = in_mem.iter().find(|m| m.id == p.id) {
                        if live.success_count > p.success_count {
                            p.success_count = live.success_count;
                        }
                        if live.failure_count > p.failure_count {
                            p.failure_count = live.failure_count;
                        }
                        if live.is_auth_quarantined(now_secs) && !p.is_auth_quarantined(now_secs) {
                            p.quarantined_until_epoch_secs = live.quarantined_until_epoch_secs;
                        }
                        if live.is_in_cooldown(now_secs) && !p.is_in_cooldown(now_secs) {
                            p.cooldown_until_epoch_secs = live.cooldown_until_epoch_secs;
                        }
                        if p.last_error.is_none() && live.last_error.is_some() {
                            p.last_error = live.last_error.clone();
                            p.last_error_at = live.last_error_at.clone();
                        }
                    }
                }
            }
            merged
        };
        drop(in_mem_guard);

        let mut restored = 0usize;
        for p in &mut list {
            if p.failure_count > 0
                || p.is_auth_quarantined(now_secs)
                || p.cooldown_until_epoch_secs.is_some()
                || p.last_error.is_some()
            {
                p.failure_count = 0;
                p.quarantined_until_epoch_secs = None;
                p.cooldown_until_epoch_secs = None;
                p.last_error = None;
                p.last_error_at = None;
                restored += 1;
            }
        }
        self.bandit_ewma.reset_all();
        self.dirty_bandit_ewma.store(0, Ordering::Relaxed);
        let _ = self
            .storage
            .save_bandit_ewma_snapshot(&crate::domain::BanditEwmaSnapshot::default());
        if restored > 0 {
            self.storage.save_proxy_health(&list)?;
            if let Ok(seq) = self.storage.bump_health_reset_seq() {
                self.last_health_reset_seq.store(seq, Ordering::Relaxed);
            }
            if let Ok(mut write_lock) = self.proxies.write() {
                *write_lock = list;
            }
            self.dirty_health_count.store(0, Ordering::Relaxed);
            self.last_pool_sync_secs.store(now_secs, Ordering::Relaxed);
        }
        Ok(restored)
    }
}
