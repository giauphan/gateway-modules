//! Runtime Settings, Concurrency Slots, Allowlist & Auth Password Helpers for `ProxyPool`.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::identity::{now_epoch_secs, RATE_LIMIT_COOLDOWN_TTL_SECS};
use super::{ProxyPool, DAEMON_HEALTH_PERSIST_BATCH};
use crate::domain::{
    extract_inline_session_token_from_id, normalize_client_preferred_countries,
    normalize_provider_preferred_countries, normalize_resi_allowed_providers, parse_provider_entry,
    resolve_wildcard_preferred_countries, ProxyRotationStrategy, ProxySelectionQuery,
    ResiRotationStateSnapshot,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;

pub(super) fn normalize_allowlist(entries: Vec<String>) -> Vec<String> {
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        let trimmed = entry.trim();
        if !trimmed.is_empty() && !normalized.iter().any(|e: &String| e == trimmed) {
            normalized.push(trimmed.to_string());
        }
    }
    normalized
}

pub(super) fn normalize_verify_clean_providers_list(entries: Vec<String>) -> Vec<String> {
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = if trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
            "*".to_string()
        } else if let Ok(Some(parsed)) = parse_provider_entry(trimmed) {
            parsed
        } else {
            continue;
        };
        if !normalized.iter().any(|e: &String| e == &key) {
            normalized.push(key);
        }
    }
    normalized
}

fn validate_verify_clean_probe_entry(
    raw_key: &str,
    raw_url: &str,
) -> Result<(String, String), String> {
    let key_trimmed = raw_key.trim();
    if key_trimmed == "*" || key_trimmed.eq_ignore_ascii_case("all") {
        return Err(
            "Wildcard '*' is not allowed in verify_clean_probe_urls; specify an explicit provider such as 'sheerid'"
                .to_string(),
        );
    }
    let prov = parse_provider_entry(key_trimmed)?
        .ok_or_else(|| "Provider key in verify_clean_probe_urls cannot be empty".to_string())?;
    let trimmed_url = raw_url.trim();
    if trimmed_url.is_empty() {
        return Err(format!(
            "verify_clean_probe_urls for '{prov}' cannot be empty"
        ));
    }
    if trimmed_url.len() > 512 {
        return Err(format!(
            "verify_clean_probe_urls for '{prov}' exceeds max length of 512 characters"
        ));
    }
    let (is_https, _, _, _) = crate::proxy_server::probe::validate_probe_target_url(trimmed_url)?;
    if !is_https {
        return Err(format!(
            "verify_clean_probe_urls for '{prov}' must use https:// (got '{trimmed_url}')"
        ));
    }
    Ok((prov, trimmed_url.to_string()))
}

pub(crate) fn normalize_verify_clean_probe_urls(
    entries: BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut normalized = BTreeMap::new();
    for (raw_key, raw_url) in entries {
        let (prov, url) = validate_verify_clean_probe_entry(&raw_key, &raw_url)?;
        normalized.insert(prov, url);
    }
    Ok(normalized)
}

pub(super) fn load_sanitized_verify_clean_probe_urls(
    raw: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut sanitized = BTreeMap::new();
    for (raw_key, raw_url) in raw {
        if let Ok((prov, url)) = validate_verify_clean_probe_entry(&raw_key, &raw_url) {
            sanitized.insert(prov, url);
        }
    }
    sanitized
}

impl ProxyPool {
    pub(super) fn resolve_preferred_countries_for_query(
        &self,
        query: &ProxySelectionQuery,
    ) -> Vec<String> {
        let client_guard = self.client_preferred_countries.read().ok();
        let provider_guard = self.provider_preferred_countries.read().ok();
        let empty = BTreeMap::new();
        let cmap = client_guard.as_deref().unwrap_or(&empty);
        let pmap = provider_guard.as_deref().unwrap_or(&empty);
        resolve_wildcard_preferred_countries(query, cmap, pmap)
    }

    pub(super) fn rotate_dirty_resi_session_impl(
        &self,
        session_id: Option<&str>,
        bad_proxy_id: Option<&str>,
        bad_exit_ip: Option<&str>,
    ) -> Option<String> {
        if let Some(persisted) = self.storage.load_resi_rotation_state() {
            self.resi_quarantine.merge_snapshot(&persisted);
        }
        let next_seed = self
            .resi_quarantine
            .rotate_session(session_id, bad_proxy_id, bad_exit_ip);
        if let Some(pid) = bad_proxy_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.exit_ip_cache.invalidate(pid, session_id);
            if let Some(inline_tok) = extract_inline_session_token_from_id(pid) {
                self.exit_ip_cache.invalidate(pid, Some(inline_tok));
            }
        }
        if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
            let suffix = format!(":{sid}");
            if let Ok(mut sessions) = self.sticky_sessions.write() {
                sessions.retain(|k, _| !k.ends_with(&suffix) && k != sid);
            }
        }
        self.persist_resi_rotation_if_due(true);
        next_seed
    }

    pub(super) fn quarantine_resi_exit_ip_impl(&self, exit_ip: &str, ttl_secs: u64) -> bool {
        if let Some(persisted) = self.storage.load_resi_rotation_state() {
            self.resi_quarantine.merge_snapshot(&persisted);
        }
        let added = self.resi_quarantine.quarantine_exit_ip(exit_ip, ttl_secs);
        if added {
            self.persist_resi_rotation_if_due(true);
        }
        added
    }

    pub(super) fn persist_resi_rotation_if_due(&self, immediate: bool) {
        let dirty = self.dirty_resi_rotation.fetch_add(1, Ordering::Relaxed) + 1;
        let in_daemon = self.batch_daemon_mode.load(Ordering::Relaxed);
        if immediate || !in_daemon || dirty >= 8 {
            if let Some(persisted) = self.storage.load_resi_rotation_state() {
                self.resi_quarantine.merge_snapshot(&persisted);
            }
            let snap = self.resi_quarantine.export_snapshot();
            if self.storage.save_resi_rotation_state(&snap).is_ok() {
                self.dirty_resi_rotation.store(0, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn set_client_preferred_countries_impl(
        &self,
        entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        let normalized = normalize_client_preferred_countries(entries)?;
        self.storage.save_client_preferred_countries(&normalized)?;
        if let Ok(mut guard) = self.client_preferred_countries.write() {
            *guard = normalized;
        }
        if let Ok(mut sessions) = self.sticky_sessions.write() {
            sessions.clear();
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn set_provider_preferred_countries_impl(
        &self,
        entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        let normalized = normalize_provider_preferred_countries(entries)?;
        self.storage
            .save_provider_preferred_countries(&normalized)?;
        if let Ok(mut guard) = self.provider_preferred_countries.write() {
            *guard = normalized;
        }
        if let Ok(mut sessions) = self.sticky_sessions.write() {
            sessions.clear();
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn set_verify_clean_providers_impl(
        &self,
        entries: Vec<String>,
    ) -> Result<(), String> {
        let normalized = normalize_verify_clean_providers_list(entries);
        self.storage.save_verify_clean_providers(&normalized)?;
        if let Ok(mut guard) = self.verify_clean_providers.write() {
            *guard = normalized;
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn set_verify_clean_max_latency_ms_impl(&self, max_ms: u64) -> Result<(), String> {
        let clamped = max_ms.clamp(300, 15_000);
        self.storage.save_verify_clean_max_latency_ms(clamped)?;
        self.verify_clean_max_latency_ms
            .store(clamped, Ordering::Relaxed);
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn set_verify_clean_probe_urls_impl(
        &self,
        entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        let normalized = normalize_verify_clean_probe_urls(entries)?;
        self.storage.save_verify_clean_probe_urls(&normalized)?;
        if let Ok(mut guard) = self.verify_clean_probe_urls.write() {
            *guard = normalized;
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn active_slots_snapshot(
        &self,
        max_concurrent: usize,
        include_load: bool,
    ) -> HashMap<String, usize> {
        if max_concurrent == 0 && !include_load {
            return HashMap::new();
        }
        self.active_slots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub(super) fn persist_bandit_ewma_if_due(&self, immediate: bool) {
        let dirty = self.dirty_bandit_ewma.fetch_add(1, Ordering::Relaxed) + 1;
        let in_daemon = self.batch_daemon_mode.load(Ordering::Relaxed);
        if immediate || !in_daemon || dirty >= 16 {
            if let Some(persisted) = self.storage.load_bandit_ewma_snapshot() {
                self.bandit_ewma.merge_snapshot(&persisted);
            }
            let snap = self.bandit_ewma.export_snapshot();
            if self.storage.save_bandit_ewma_snapshot(&snap).is_ok() {
                self.dirty_bandit_ewma.store(0, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn flush_pending_pool_state(&self) {
        if self.dirty_health_count.load(Ordering::Relaxed) > 0 {
            if let Ok(list) = self.proxies.read() {
                let snapshot = list.clone();
                drop(list);
                if self.storage.save_proxy_health(&snapshot).is_ok() {
                    self.dirty_health_count.store(0, Ordering::Relaxed);
                }
            }
        }
        if self.dirty_provider_health.load(Ordering::Relaxed) > 0 {
            let records = self.provider_dist.export_health_records();
            if self.storage.save_provider_health(&records).is_ok() {
                self.dirty_provider_health.store(0, Ordering::Relaxed);
            }
        }
        if self.dirty_bandit_ewma.load(Ordering::Relaxed) > 0 {
            if let Some(persisted) = self.storage.load_bandit_ewma_snapshot() {
                self.bandit_ewma.merge_snapshot(&persisted);
            }
            let snap = self.bandit_ewma.export_snapshot();
            if self.storage.save_bandit_ewma_snapshot(&snap).is_ok() {
                self.dirty_bandit_ewma.store(0, Ordering::Relaxed);
            }
        }
        if self.dirty_resi_rotation.load(Ordering::Relaxed) > 0 {
            if let Some(persisted) = self.storage.load_resi_rotation_state() {
                self.resi_quarantine.merge_snapshot(&persisted);
            }
            let snap = self.resi_quarantine.export_snapshot();
            if self.storage.save_resi_rotation_state(&snap).is_ok() {
                self.dirty_resi_rotation.store(0, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn persist_provider_health_if_due(&self, urgent: bool) {
        let dirty = self.dirty_provider_health.fetch_add(1, Ordering::Relaxed) + 1;
        let flush_now = urgent
            || !self.batch_daemon_mode.load(Ordering::Relaxed)
            || dirty >= DAEMON_HEALTH_PERSIST_BATCH;
        if flush_now {
            let records = self.provider_dist.export_health_records();
            if let Err(e) = self.storage.save_provider_health(&records) {
                eprintln!("[proxy-guard] Warning: Failed to persist provider health: {e}");
            } else {
                self.dirty_provider_health.store(0, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn restore_all_unhealthy_impl(&self) -> Result<usize, String> {
        self.client_ip_blocks.clear_all();
        self.provider_dist.clear_cooldowns();
        self.resi_quarantine.clear_all();
        self.dirty_resi_rotation.store(0, Ordering::Relaxed);
        let _ = self
            .storage
            .save_resi_rotation_state(&ResiRotationStateSnapshot::default());
        self.dirty_provider_health.store(0, Ordering::Relaxed);
        self.storage.clear_provider_cooldowns()?;
        if let Ok(mut map) = self.group_unhealthy_hosts.write() {
            map.clear();
        }
        let restored = self.restore_unhealthy_proxies_impl()?;
        if restored == 0 {
            if let Ok(seq) = self.storage.bump_health_reset_seq() {
                self.last_health_reset_seq.store(seq, Ordering::Relaxed);
            }
        }
        Ok(restored)
    }

    pub(super) fn record_rate_limit_cooldown_impl(
        &self,
        id: &str,
        status_code: u16,
        reason: Option<&str>,
    ) {
        let default_reason = match status_code {
            429 => format!(
                "HTTP 429 Too Many Requests (Cooldown {}s)",
                RATE_LIMIT_COOLDOWN_TTL_SECS
            ),
            403 => format!(
                "HTTP 403 Forbidden / Anti-Bot (Cooldown {}s)",
                RATE_LIMIT_COOLDOWN_TTL_SECS
            ),
            code => format!(
                "HTTP {code} Rate-Limited (Cooldown {}s)",
                RATE_LIMIT_COOLDOWN_TTL_SECS
            ),
        };
        let effective_reason = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_reason);
        self.apply_health_update(
            id,
            false,
            1,
            None,
            Some(RATE_LIMIT_COOLDOWN_TTL_SECS),
            Some(effective_reason),
        );
    }

    pub(super) fn set_client_ip_allowlist_impl(&self, entries: Vec<String>) -> Result<(), String> {
        let normalized = normalize_allowlist(entries);
        self.storage.save_client_ip_allowlist(&normalized)?;
        self.allowlist_env_override.store(false, Ordering::Relaxed);
        if let Ok(mut guard) = self.client_ip_allowlist.write() {
            *guard = normalized;
        }
        Ok(())
    }

    pub(super) fn set_runtime_client_ip_allowlist_impl(&self, entries: Vec<String>) {
        let normalized = normalize_allowlist(entries);
        self.allowlist_env_override.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.client_ip_allowlist.write() {
            *guard = normalized;
        }
    }

    pub(super) fn set_resi_allowed_providers_impl(
        &self,
        entries: Vec<String>,
    ) -> Result<(), String> {
        let normalized = normalize_resi_allowed_providers(entries);
        self.storage.save_resi_allowed_providers(&normalized)?;
        self.resi_providers_env_override
            .store(false, Ordering::Relaxed);
        if let Ok(mut guard) = self.resi_allowed_providers.write() {
            *guard = normalized;
        }
        Ok(())
    }

    pub(super) fn set_runtime_resi_allowed_providers_impl(&self, entries: Vec<String>) {
        let normalized = normalize_resi_allowed_providers(entries);
        self.resi_providers_env_override
            .store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.resi_allowed_providers.write() {
            *guard = normalized;
        }
    }

    pub(super) fn set_max_concurrent_per_proxy_impl(&self, limit: usize) -> Result<(), String> {
        self.storage.save_max_concurrent_per_proxy(limit)?;
        self.max_concurrent_env_override
            .store(false, Ordering::Relaxed);
        self.max_concurrent_per_proxy
            .store(limit, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn set_runtime_max_concurrent_per_proxy_impl(&self, limit: usize) {
        self.max_concurrent_env_override
            .store(true, Ordering::Relaxed);
        self.max_concurrent_per_proxy
            .store(limit, Ordering::Relaxed);
    }

    pub(super) fn try_acquire_proxy_slot_impl(&self, id: &str) -> bool {
        let limit = self.max_concurrent_per_proxy.load(Ordering::Relaxed);
        let Ok(mut slots) = self.active_slots.lock() else {
            return true;
        };
        let entry = slots.entry(id.to_string()).or_insert(0);
        if limit == 0 || *entry < limit {
            *entry = entry.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub(super) fn release_proxy_slot_impl(&self, id: &str) {
        if let Ok(mut slots) = self.active_slots.lock() {
            if let Some(cur) = slots.get_mut(id) {
                *cur = cur.saturating_sub(1);
                if *cur == 0 {
                    slots.remove(id);
                }
            }
        }
    }

    pub(super) fn active_proxy_connections_impl(&self, id: &str) -> usize {
        self.active_slots
            .lock()
            .ok()
            .and_then(|slots| slots.get(id).copied())
            .unwrap_or(0)
    }

    pub(super) fn set_strategy_impl(&self, strategy: ProxyRotationStrategy) -> Result<(), String> {
        self.storage.save_strategy(strategy)?;
        let mut changed = false;
        {
            let mut lock = self
                .strategy
                .write()
                .map_err(|e| format!("Strategy lock acquisition error: {e}"))?;
            if *lock != strategy {
                *lock = strategy;
                changed = true;
            }
        }
        if changed {
            if let Ok(mut sessions) = self.sticky_sessions.write() {
                sessions.clear();
            }
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn sync_from_storage_if_due_impl(&self) {
        let now = now_epoch_secs();
        let last = self.last_pool_sync_secs.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 2
            && self
                .last_pool_sync_secs
                .compare_exchange(last, now, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
        {
            self.sync_pool_state_from_storage();
        }
    }

    pub(super) fn get_proxy_auth_password_impl(&self) -> Option<String> {
        if !self.auth_pw_env_override.load(Ordering::Relaxed) {
            let now = now_epoch_secs();
            let last = self.last_auth_pw_sync_secs.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= 2
                && self
                    .last_auth_pw_sync_secs
                    .compare_exchange(last, now, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
            {
                let loaded = self.storage.load_proxy_auth_password();
                if let Ok(mut guard) = self.proxy_auth_password.write() {
                    *guard = loaded;
                }
            }
        }
        self.proxy_auth_password.read().ok().and_then(|g| g.clone())
    }

    pub(super) fn set_proxy_auth_password_impl(
        &self,
        password: Option<String>,
    ) -> Result<(), String> {
        let normalized = password
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.storage
            .save_proxy_auth_password(normalized.as_deref())?;
        self.auth_pw_env_override.store(false, Ordering::Relaxed);
        self.last_auth_pw_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        if let Ok(mut guard) = self.proxy_auth_password.write() {
            *guard = normalized;
        }
        Ok(())
    }

    pub(super) fn set_runtime_proxy_auth_password_impl(&self, password: Option<String>) {
        let normalized = password
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.auth_pw_env_override
            .store(normalized.is_some(), Ordering::Relaxed);
        if let Ok(mut guard) = self.proxy_auth_password.write() {
            *guard = normalized;
        }
    }
}
