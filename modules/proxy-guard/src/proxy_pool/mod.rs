//! Multi-Proxy Pool Manager and Rotation Engine.
//!
//! Clean Architecture: Application Layer Orchestrator.
//! Manages multiple upstream proxies (residential, datacenter, mobile), health status,
//! rotation strategies (Round-Robin, Sticky Session, Lowest Failures), and automatic failover.

mod client_blocks;
mod group;
mod health_update;
mod identity;
mod lease_affinity;
mod mutations;
mod provider_distribution;
mod selection;
mod sticky;
mod strategy;

use client_blocks::{is_proxy_blocked_for_client_ids, ClientIpBlockStore};
use provider_distribution::{effective_client_key, ProviderDistributionStore};

use crate::domain::{
    countries_match, PlaywrightProxyConfig, ProxyRotationStrategy, ProxySelectionQuery,
    UpstreamProxy, UpstreamProxyUpdate,
};
use crate::ports::{ProxyPoolManagementPort, ProxyPoolStoragePort};
use identity::{
    now_epoch_secs, same_proxy_identity, AUTH_407_QUARANTINE_TTL_SECS,
    RATE_LIMIT_COOLDOWN_TTL_SECS, UNHEALTHY_FAILURE_THRESHOLD,
};
use selection::{
    filter_candidates, is_proxy_saturated, select_fallback_candidate, FallbackContext,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use sticky::StickyAssignment;

const DAEMON_HEALTH_PERSIST_BATCH: usize = 16;

pub struct ProxyPool {
    storage: Arc<dyn ProxyPoolStoragePort>,
    proxies: RwLock<Vec<UpstreamProxy>>,
    strategy: RwLock<ProxyRotationStrategy>,
    rr_counter: AtomicUsize,
    resi_rr_counter: AtomicUsize,
    group_rr_counters: Mutex<HashMap<String, usize>>,
    session_epoch: AtomicU64,
    sticky_sessions: RwLock<HashMap<String, StickyAssignment>>,
    mutation_lock: Mutex<()>,
    batch_daemon_mode: AtomicBool,
    dirty_health_count: AtomicUsize,
    dirty_provider_health: AtomicUsize,
    dirty_rr_count: AtomicUsize,
    proxy_listener_port: AtomicU16,
    detected_public_ip: RwLock<Option<String>>,
    proxy_auth_password: RwLock<Option<String>>,
    auth_pw_env_override: AtomicBool,
    last_auth_pw_sync_secs: AtomicU64,
    last_pool_sync_secs: AtomicU64,
    last_health_reset_seq: AtomicU64,
    active_slots: Mutex<HashMap<String, usize>>,
    max_concurrent_per_proxy: AtomicUsize,
    max_concurrent_env_override: AtomicBool,
    client_ip_allowlist: RwLock<Vec<String>>,
    allowlist_env_override: AtomicBool,
    client_ip_blocks: ClientIpBlockStore,
    provider_dist: ProviderDistributionStore,
    group_unhealthy_hosts: RwLock<HashMap<String, HashMap<String, u64>>>,
}

fn normalize_allowlist(entries: Vec<String>) -> Vec<String> {
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        let trimmed = entry.trim();
        if !trimmed.is_empty() && !normalized.iter().any(|e: &String| e == trimmed) {
            normalized.push(trimmed.to_string());
        }
    }
    normalized
}

impl ProxyPool {
    pub fn new(
        storage: Arc<dyn ProxyPoolStoragePort>,
        initial_strategy: ProxyRotationStrategy,
    ) -> Self {
        let loaded = storage.load_proxies();
        let initial_rr = storage.load_rr_counter();
        let effective_strategy = storage.load_strategy().unwrap_or(initial_strategy);
        let initial_listener_port = storage.load_proxy_listener_port().unwrap_or(3128);
        let initial_auth_pw = storage.load_proxy_auth_password();
        let initial_reset_seq = storage.load_health_reset_seq();
        let initial_allowlist = normalize_allowlist(storage.load_client_ip_allowlist());
        let initial_max_concurrent = storage.load_max_concurrent_per_proxy().unwrap_or(0);
        let provider_dist = ProviderDistributionStore::new();
        provider_dist.merge_health_records(&storage.load_provider_health());
        Self {
            storage,
            proxies: RwLock::new(loaded),
            strategy: RwLock::new(effective_strategy),
            rr_counter: AtomicUsize::new(initial_rr),
            resi_rr_counter: AtomicUsize::new(0),
            group_rr_counters: Mutex::new(HashMap::new()),
            session_epoch: AtomicU64::new(1),
            sticky_sessions: RwLock::new(HashMap::new()),
            mutation_lock: Mutex::new(()),
            batch_daemon_mode: AtomicBool::new(false),
            dirty_health_count: AtomicUsize::new(0),
            dirty_provider_health: AtomicUsize::new(0),
            dirty_rr_count: AtomicUsize::new(0),
            proxy_listener_port: AtomicU16::new(initial_listener_port),
            detected_public_ip: RwLock::new(None),
            proxy_auth_password: RwLock::new(initial_auth_pw),
            auth_pw_env_override: AtomicBool::new(false),
            last_auth_pw_sync_secs: AtomicU64::new(now_epoch_secs()),
            last_pool_sync_secs: AtomicU64::new(now_epoch_secs()),
            last_health_reset_seq: AtomicU64::new(initial_reset_seq),
            active_slots: Mutex::new(HashMap::new()),
            max_concurrent_per_proxy: AtomicUsize::new(initial_max_concurrent),
            max_concurrent_env_override: AtomicBool::new(false),
            client_ip_allowlist: RwLock::new(initial_allowlist),
            allowlist_env_override: AtomicBool::new(false),
            client_ip_blocks: ClientIpBlockStore::new(),
            provider_dist,
            group_unhealthy_hosts: RwLock::new(HashMap::new()),
        }
    }

    fn active_slots_snapshot(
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

    /// Convenience helper to retrieve next proxy formatted directly for Playwright/Puppeteer tools.
    pub fn get_next_playwright_config(
        &self,
        query: &ProxySelectionQuery,
    ) -> Option<PlaywrightProxyConfig> {
        self.select_proxy(query).map(|p| p.to_playwright_config())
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
}

impl Drop for ProxyPool {
    fn drop(&mut self) {
        if self.dirty_health_count.load(Ordering::Relaxed) > 0 {
            if let Ok(list) = self.proxies.read() {
                let snapshot = list.clone();
                drop(list);
                if let Err(e) = self.storage.save_proxy_health(&snapshot) {
                    eprintln!("[proxy-guard] Warning: Failed to flush proxy health on drop: {e}");
                }
            }
        }
        if self.dirty_provider_health.load(Ordering::Relaxed) > 0 {
            let records = self.provider_dist.export_health_records();
            if let Err(e) = self.storage.save_provider_health(&records) {
                eprintln!("[proxy-guard] Warning: Failed to flush provider health on drop: {e}");
            }
        }
        if self.dirty_rr_count.load(Ordering::Relaxed) > 0 {
            let current = self.rr_counter.load(Ordering::Relaxed);
            if let Err(e) = self.storage.save_rr_counter(current) {
                eprintln!("[proxy-guard] Warning: Failed to flush rr_counter on drop: {e}");
            }
        }
    }
}

impl ProxyPoolManagementPort for ProxyPool {
    fn add_proxy(&self, proxy: UpstreamProxy) -> Result<String, String> {
        self.add_proxy_impl(proxy)
    }

    fn add_proxies_batch(&self, proxies: Vec<UpstreamProxy>) -> Result<Vec<String>, String> {
        self.add_proxies_batch_impl(proxies)
    }

    fn replace_proxies(&self, proxies: Vec<UpstreamProxy>) -> Result<(), String> {
        self.replace_proxies_impl(proxies)
    }

    fn remove_proxy(&self, id: &str) -> Result<(), String> {
        let removed = self.remove_proxies_batch(&[id.to_string()])?;
        if removed.is_empty() {
            Err(format!("Proxy with ID '{id}' not found in pool"))
        } else {
            Ok(())
        }
    }

    fn remove_proxies_batch(&self, ids: &[String]) -> Result<Vec<String>, String> {
        self.remove_proxies_batch_impl(ids)
    }

    fn update_proxy(&self, patch: UpstreamProxyUpdate) -> Result<UpstreamProxy, String> {
        self.update_proxy_impl(patch)
    }

    fn update_proxies_batch(
        &self,
        ids: &[String],
        template_patch: &UpstreamProxyUpdate,
    ) -> Result<Vec<UpstreamProxy>, String> {
        self.update_proxies_batch_impl(ids, template_patch)
    }

    fn apply_proxy_updates_batch(
        &self,
        patches: &[UpstreamProxyUpdate],
    ) -> Result<Vec<UpstreamProxy>, String> {
        self.apply_proxy_updates_batch_impl(patches)
    }

    fn restore_unhealthy_proxies(&self) -> Result<usize, String> {
        self.client_ip_blocks.clear_all();
        self.provider_dist.clear_cooldowns();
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

    fn list_proxies(&self) -> Vec<UpstreamProxy> {
        self.proxies.read().map(|p| p.clone()).unwrap_or_default()
    }

    fn has_proxies(&self) -> bool {
        self.proxies.read().map(|p| !p.is_empty()).unwrap_or(false)
    }

    fn find_proxy_pool(&self, id: &str) -> Option<String> {
        let guard = self.proxies.read().ok()?;
        guard
            .iter()
            .find(|p| p.id == id || id.starts_with(&format!("{}:", p.host)))
            .and_then(|p| p.pool_name.clone())
    }

    fn select_proxy(&self, query: &ProxySelectionQuery) -> Option<UpstreamProxy> {
        let guard = self.proxies.read().ok()?;
        if guard.is_empty() {
            return None;
        }

        let now_secs = now_epoch_secs();
        let strategy = if query.dynamic_clean {
            ProxyRotationStrategy::DynamicClean
        } else {
            query.strategy.unwrap_or_else(|| {
                self.strategy
                    .read()
                    .map(|s| *s)
                    .unwrap_or(ProxyRotationStrategy::RoundRobin)
            })
        };
        let max_concurrent = self.max_concurrent_per_proxy.load(Ordering::Relaxed);
        let caller_key =
            effective_client_key(query.client_ip.as_deref(), query.session_id.as_deref());
        let slots = self.active_slots_snapshot(
            max_concurrent,
            strategy == ProxyRotationStrategy::DynamicClean || !caller_key.is_empty(),
        );
        let blocked_for_client = self
            .client_ip_blocks
            .blocked_ids_for_client(query.client_ip.as_deref(), query.provider.as_deref());
        let provider_snap = self
            .provider_dist
            .snapshot_for_provider(query.provider.as_deref(), &caller_key);

        if let Some(leased_proxy) = self.try_resolve_active_lease(
            &guard,
            query,
            strategy,
            &caller_key,
            &slots,
            max_concurrent,
            &blocked_for_client,
            &provider_snap,
        ) {
            drop(guard);
            let effective_session =
                self.resolve_effective_session_token(&leased_proxy, query, strategy);
            return if let Some(token) = effective_session {
                Some(leased_proxy.with_sticky_session_for(&token, query.country.as_deref()))
            } else {
                Some(leased_proxy)
            };
        }

        let client_cursor = self
            .provider_dist
            .next_cursor(&caller_key, query.provider.as_deref());

        let selected = if let Some(ref pref_id) = query.preferred_id {
            if let Some(found) = guard.iter().find(|p| {
                (p.id == *pref_id || same_proxy_identity(p, pref_id))
                    && query.country.as_deref().is_none_or(|c| {
                        p.country
                            .as_deref()
                            .is_some_and(|pc| countries_match(pc, c))
                    })
                    && p.enabled
                    && !p.has_malformed_auth_username()
                    && !p.is_auth_quarantined(now_secs)
                    && !p.is_in_cooldown(now_secs)
                    && !provider_snap.is_in_provider_cooldown(p)
                    && !is_proxy_saturated(&p.id, &slots, max_concurrent)
                    && !is_proxy_blocked_for_client_ids(p, &blocked_for_client)
                    && !query
                        .exclude_ids
                        .iter()
                        .any(|ex| same_proxy_identity(p, ex))
            }) {
                let preferred = found.clone();
                drop(guard);
                if strategy == ProxyRotationStrategy::StickySession {
                    self.ensure_sticky_preferred_assignment(&preferred, query);
                }
                preferred
            } else {
                let candidates = filter_candidates(
                    &guard,
                    query,
                    strategy,
                    &slots,
                    max_concurrent,
                    &blocked_for_client,
                    &provider_snap,
                );
                let sel = self.apply_strategy(
                    strategy,
                    &candidates,
                    query,
                    &slots,
                    &provider_snap,
                    client_cursor,
                )?;
                drop(guard);
                sel
            }
        } else {
            let candidates = filter_candidates(
                &guard,
                query,
                strategy,
                &slots,
                max_concurrent,
                &blocked_for_client,
                &provider_snap,
            );
            if candidates.is_empty() {
                return None;
            }
            let sel = self.apply_strategy(
                strategy,
                &candidates,
                query,
                &slots,
                &provider_snap,
                client_cursor,
            )?;
            drop(guard);
            sel
        };

        let materialized = self.materialize_selected_proxy(selected, query, strategy);
        self.provider_dist
            .record_lease(&materialized.id, query.provider.as_deref());
        self.record_active_lease_for_proxy(&caller_key, query, &materialized);
        let effective_session =
            self.resolve_effective_session_token(&materialized, query, strategy);
        if let Some(token) = effective_session {
            Some(materialized.with_sticky_session_for(&token, query.country.as_deref()))
        } else {
            Some(materialized)
        }
    }

    fn select_fallback(
        &self,
        failed_id: &str,
        query: &ProxySelectionQuery,
    ) -> Option<UpstreamProxy> {
        let guard = self.proxies.read().ok()?;
        let strategy = if query.dynamic_clean {
            ProxyRotationStrategy::DynamicClean
        } else {
            query.strategy.unwrap_or_else(|| {
                self.strategy
                    .read()
                    .map(|s| *s)
                    .unwrap_or(ProxyRotationStrategy::RoundRobin)
            })
        };
        let max_concurrent = self.max_concurrent_per_proxy.load(Ordering::Relaxed);
        let caller_key =
            effective_client_key(query.client_ip.as_deref(), query.session_id.as_deref());
        let slots = self.active_slots_snapshot(
            max_concurrent,
            strategy == ProxyRotationStrategy::DynamicClean || !caller_key.is_empty(),
        );
        let blocked_for_client = self
            .client_ip_blocks
            .blocked_ids_for_client(query.client_ip.as_deref(), query.provider.as_deref());
        let provider_snap = self
            .provider_dist
            .snapshot_for_provider(query.provider.as_deref(), &caller_key);

        let client_cursor = self
            .provider_dist
            .next_cursor(&caller_key, query.provider.as_deref());
        let fallback_ctx = FallbackContext {
            active_slots: &slots,
            max_concurrent,
            strategy,
            rr_counter: &self.rr_counter,
            resi_rr_counter: &self.resi_rr_counter,
            blocked_for_client: &blocked_for_client,
            provider_snap: &provider_snap,
            client_cursor,
        };
        if let Some(fallback) = select_fallback_candidate(&guard, failed_id, query, &fallback_ctx) {
            drop(guard);
            let mat = self.materialize_selected_proxy(fallback, query, strategy);
            self.provider_dist
                .record_lease(&mat.id, query.provider.as_deref());
            self.record_active_lease_for_proxy(&caller_key, query, &mat);
            return Some(mat);
        }
        // If no distinct proxy is available, rotate to another concrete host inside the same Group Proxy.
        let now_secs = now_epoch_secs();
        let group_match = guard
            .iter()
            .find(|p| {
                same_proxy_identity(p, failed_id)
                    && p.enabled
                    && !p.has_malformed_auth_username()
                    && !p.is_auth_quarantined(now_secs)
                    && !p.is_in_cooldown(now_secs)
                    && !provider_snap.is_in_provider_cooldown(p)
                    && !is_proxy_saturated(&p.id, &slots, max_concurrent)
                    && !is_proxy_blocked_for_client_ids(p, &blocked_for_client)
                    && p.group_size() > 1
            })
            .cloned()?;
        drop(guard);
        let mat =
            self.materialize_selected_proxy(group_match, query, ProxyRotationStrategy::RoundRobin);
        self.provider_dist
            .record_lease(&mat.id, query.provider.as_deref());
        Some(mat)
    }

    fn record_proxy_result(&self, id: &str, success: bool) {
        self.apply_health_update(id, success, 1, None, None, None);
    }

    fn record_proxy_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        self.apply_health_update(id, false, 1, None, None, reason);
    }

    fn record_proxy_auth_failure(&self, id: &str) {
        self.apply_health_update(
            id,
            false,
            UNHEALTHY_FAILURE_THRESHOLD,
            Some(AUTH_407_QUARANTINE_TTL_SECS),
            None,
            Some("HTTP 407 Proxy Authentication Required"),
        );
    }

    fn record_proxy_auth_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        self.apply_health_update(
            id,
            false,
            UNHEALTHY_FAILURE_THRESHOLD,
            Some(AUTH_407_QUARANTINE_TTL_SECS),
            None,
            reason.or(Some("HTTP 407 Proxy Authentication Required")),
        );
    }

    fn record_proxy_rate_limit_cooldown(&self, id: &str, status_code: u16, reason: Option<&str>) {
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

    fn record_proxy_client_failure(
        &self,
        id: &str,
        client_ip: &str,
        provider: Option<&str>,
        _reason: Option<&str>,
    ) {
        self.client_ip_blocks.record_block(client_ip, provider, id);
    }

    fn clear_proxy_client_failure(&self, id: &str, client_ip: &str, provider: Option<&str>) {
        self.client_ip_blocks.clear_block(client_ip, provider, id);
    }

    fn record_group_host_health(&self, group_id: &str, outcomes: &[(String, bool, u64)]) {
        self.record_group_host_health_impl(group_id, outcomes);
    }

    fn is_proxy_blocked_for_client(
        &self,
        id: &str,
        client_ip: &str,
        provider: Option<&str>,
    ) -> bool {
        self.client_ip_blocks.is_blocked(client_ip, provider, id)
    }

    fn record_provider_proxy_outcome(&self, id: &str, provider: &str, success: bool) {
        self.provider_dist
            .record_outcome(id, Some(provider), success, None);
        self.persist_provider_health_if_due(!success);
    }

    fn record_provider_rate_limit_cooldown(&self, id: &str, provider: &str) {
        self.provider_dist
            .record_rate_limit_cooldown(id, Some(provider));
        self.persist_provider_health_if_due(true);
    }

    fn resolve_active_lease_provider(
        &self,
        client_ip: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<String> {
        self.provider_dist
            .resolve_recent_lease_provider(client_ip, session_id)
    }

    fn invalidate_client_provider_lease(
        &self,
        client_ip: Option<&str>,
        session_id: Option<&str>,
        provider: &str,
    ) {
        self.provider_dist
            .invalidate_client_provider_leases(client_ip, session_id, provider);
    }

    fn get_client_ip_allowlist(&self) -> Vec<String> {
        self.client_ip_allowlist
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn set_client_ip_allowlist(&self, entries: Vec<String>) -> Result<(), String> {
        let normalized = normalize_allowlist(entries);
        self.storage.save_client_ip_allowlist(&normalized)?;
        self.allowlist_env_override.store(false, Ordering::Relaxed);
        if let Ok(mut guard) = self.client_ip_allowlist.write() {
            *guard = normalized;
        }
        Ok(())
    }

    fn set_runtime_client_ip_allowlist(&self, entries: Vec<String>) {
        let normalized = normalize_allowlist(entries);
        self.allowlist_env_override
            .store(!normalized.is_empty(), Ordering::Relaxed);
        if let Ok(mut guard) = self.client_ip_allowlist.write() {
            *guard = normalized;
        }
    }

    fn get_max_concurrent_per_proxy(&self) -> usize {
        self.max_concurrent_per_proxy.load(Ordering::Relaxed)
    }

    fn set_max_concurrent_per_proxy(&self, limit: usize) -> Result<(), String> {
        self.storage.save_max_concurrent_per_proxy(limit)?;
        self.max_concurrent_env_override
            .store(false, Ordering::Relaxed);
        self.max_concurrent_per_proxy
            .store(limit, Ordering::Relaxed);
        Ok(())
    }

    fn set_runtime_max_concurrent_per_proxy(&self, limit: usize) {
        self.max_concurrent_env_override
            .store(true, Ordering::Relaxed);
        self.max_concurrent_per_proxy
            .store(limit, Ordering::Relaxed);
    }

    fn try_acquire_proxy_slot(&self, id: &str) -> bool {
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

    fn release_proxy_slot(&self, id: &str) {
        if let Ok(mut slots) = self.active_slots.lock() {
            if let Some(cur) = slots.get_mut(id) {
                *cur = cur.saturating_sub(1);
                if *cur == 0 {
                    slots.remove(id);
                }
            }
        }
    }

    fn active_proxy_connections(&self, id: &str) -> usize {
        self.active_slots
            .lock()
            .ok()
            .and_then(|slots| slots.get(id).copied())
            .unwrap_or(0)
    }

    fn set_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String> {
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

    fn get_strategy(&self) -> ProxyRotationStrategy {
        self.strategy
            .read()
            .map(|s| *s)
            .unwrap_or(ProxyRotationStrategy::RoundRobin)
    }

    fn enable_daemon_batching(&self) {
        self.batch_daemon_mode.store(true, Ordering::Relaxed);
    }

    fn reload_from_storage(&self) {
        self.sync_pool_state_from_storage();
    }

    fn sync_from_storage_if_due(&self) {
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

    fn get_proxy_listener_port(&self) -> u16 {
        self.proxy_listener_port.load(Ordering::Relaxed)
    }

    fn set_proxy_listener_port(&self, port: u16) -> Result<(), String> {
        self.storage.save_proxy_listener_port(port)?;
        self.proxy_listener_port.store(port, Ordering::Relaxed);
        Ok(())
    }

    fn set_runtime_proxy_listener_port(&self, port: u16) {
        self.proxy_listener_port.store(port, Ordering::Relaxed);
    }

    fn get_detected_public_ip(&self) -> Option<String> {
        self.detected_public_ip.read().ok().and_then(|g| g.clone())
    }

    fn set_detected_public_ip(&self, ip: String) {
        if let Ok(mut guard) = self.detected_public_ip.write() {
            *guard = Some(ip);
        }
    }

    fn get_proxy_auth_password(&self) -> Option<String> {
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

    fn set_proxy_auth_password(&self, password: Option<String>) -> Result<(), String> {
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

    fn set_runtime_proxy_auth_password(&self, password: Option<String>) {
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
