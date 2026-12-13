//! Multi-Proxy Pool Manager and Rotation Engine.
//!
//! Clean Architecture: Application Layer Orchestrator.
//! Manages multiple upstream proxies (residential, datacenter, mobile), health status,
//! rotation strategies (Round-Robin, Sticky Session, Lowest Failures), and automatic failover.

mod client_blocks;
mod exit_ip_cache;
mod group;
mod health_update;
mod identity;
mod lease_affinity;
mod mutations;
mod provider_distribution;
mod runtime_settings;
mod selection;
mod sticky;
mod strategy;

use client_blocks::{is_proxy_blocked_for_client_ids, ClientIpBlockStore};
use exit_ip_cache::ExitIpCache;
use provider_distribution::{effective_client_key, ProviderDistributionStore};

use crate::domain::{
    countries_match, extract_country_from_username, extract_inline_session_token_from_id,
    is_proxy_allowed_for_resi_policy, normalize_resi_allowed_providers, PlaywrightProxyConfig,
    ProxyFeedbackSignal, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
    UpstreamProxyUpdate,
};
use crate::ports::{ProxyPoolManagementPort, ProxyPoolStoragePort};
pub(crate) use identity::same_proxy_identity;
use identity::{now_epoch_secs, AUTH_407_QUARANTINE_TTL_SECS, UNHEALTHY_FAILURE_THRESHOLD};
use runtime_settings::normalize_allowlist;
use selection::{
    filter_candidates, is_proxy_saturated, select_fallback_candidate, CandidateFilterContext,
    FallbackContext,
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
    resi_allowed_providers: RwLock<Vec<String>>,
    resi_providers_env_override: AtomicBool,
    client_ip_blocks: ClientIpBlockStore,
    provider_dist: ProviderDistributionStore,
    exit_ip_cache: ExitIpCache,
    group_unhealthy_hosts: RwLock<HashMap<String, HashMap<String, u64>>>,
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
        let initial_resi_providers =
            normalize_resi_allowed_providers(storage.load_resi_allowed_providers());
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
            resi_allowed_providers: RwLock::new(initial_resi_providers),
            resi_providers_env_override: AtomicBool::new(false),
            client_ip_blocks: ClientIpBlockStore::new(),
            provider_dist,
            exit_ip_cache: ExitIpCache::new(),
            group_unhealthy_hosts: RwLock::new(HashMap::new()),
        }
    }

    /// Convenience helper to retrieve next proxy formatted directly for Playwright/Puppeteer tools.
    pub fn get_next_playwright_config(
        &self,
        query: &ProxySelectionQuery,
    ) -> Option<PlaywrightProxyConfig> {
        self.select_proxy(query).map(|p| p.to_playwright_config())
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
        self.restore_all_unhealthy_impl()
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
            .find(|p| p.id == id || same_proxy_identity(p, id))
            .or_else(|| {
                guard
                    .iter()
                    .find(|p| id.starts_with(&format!("{}:", p.host)))
            })
            .and_then(|p| p.pool_name.clone())
    }

    fn select_proxy(&self, query: &ProxySelectionQuery) -> Option<UpstreamProxy> {
        let guard = self.proxies.read().ok()?;
        if guard.is_empty() {
            return None;
        }

        let now_secs = now_epoch_secs();
        let strategy = if query.strategy == Some(ProxyRotationStrategy::CleanStrict) {
            ProxyRotationStrategy::CleanStrict
        } else if query.round_robin {
            ProxyRotationStrategy::RoundRobin
        } else if query.dynamic_clean {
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
        let resi_allowed_providers = self.get_resi_allowed_providers();

        if let Some(leased_proxy) = self.try_resolve_active_lease(
            &guard,
            query,
            strategy,
            &caller_key,
            &slots,
            max_concurrent,
            &blocked_for_client,
            &provider_snap,
            &resi_allowed_providers,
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
        let filter_ctx = CandidateFilterContext {
            strategy,
            active_slots: &slots,
            max_concurrent,
            blocked_for_client: &blocked_for_client,
            provider_snap: &provider_snap,
            resi_allowed_providers: &resi_allowed_providers,
        };

        let preferred = query
            .preferred_id
            .as_deref()
            .filter(|_| !query.round_robin)
            .and_then(|pref_id| {
                guard.iter().find_map(|p| {
                    let eligible = (p.id == pref_id || same_proxy_identity(p, pref_id))
                        && query
                            .pool
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_none_or(|pool| p.matches_pool(pool))
                        && query
                            .tag
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_none_or(|tag| {
                                matches!(
                                    tag.to_ascii_lowercase().as_str(),
                                    "allow_heavy" | "allowheavy" | "allow-heavy" | "unmetered"
                                ) || p.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
                            })
                        && p.enabled
                        && !p.has_malformed_auth_username()
                        && !p.is_auth_quarantined(now_secs)
                        && !p.is_in_cooldown(now_secs)
                        && !provider_snap.is_in_provider_cooldown(p)
                        && provider_snap.satisfies_clean_tier(p, query.clean_tier())
                        && !is_proxy_saturated(&p.id, &slots, max_concurrent)
                        && !is_proxy_blocked_for_client_ids(p, &blocked_for_client)
                        && is_proxy_allowed_for_resi_policy(
                            p,
                            query.provider.as_deref(),
                            &resi_allowed_providers,
                        )
                        && !query
                            .exclude_ids
                            .iter()
                            .any(|ex| same_proxy_identity(p, ex));
                    if !eligible {
                        return None;
                    }
                    let pref_cc = if query.country.is_none() {
                        pref_id
                            .splitn(3, ':')
                            .nth(2)
                            .and_then(extract_country_from_username)
                    } else {
                        None
                    };
                    let eff_cc = query.country.as_deref().or(pref_cc.as_deref());
                    match eff_cc {
                        None => Some(p.clone()),
                        Some(c)
                            if p.country
                                .as_deref()
                                .is_some_and(|pc| countries_match(pc, c)) =>
                        {
                            Some(p.clone())
                        }
                        Some(c) => p
                            .adapt_country(c)
                            .or_else(|| query.country.is_none().then(|| p.clone())),
                    }
                })
            });

        let selected = if let Some(preferred) = preferred {
            drop(guard);
            if strategy == ProxyRotationStrategy::StickySession {
                self.ensure_sticky_preferred_assignment(&preferred, query);
            }
            preferred
        } else {
            let candidates = filter_candidates(&guard, query, &filter_ctx);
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
        let pref_pinned_tok = (!query.round_robin
            && strategy != ProxyRotationStrategy::RoundRobin
            && query.session_id.is_none())
        .then(|| {
            query
                .preferred_id
                .as_deref()
                .and_then(extract_inline_session_token_from_id)
        })
        .flatten();
        if let Some(pin_tok) = pref_pinned_tok {
            let pref_cc = query.country.as_deref().or(materialized.country.as_deref());
            return Some(materialized.with_pinned_session_token(pin_tok, pref_cc));
        }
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
        let strategy = if query.strategy == Some(ProxyRotationStrategy::CleanStrict) {
            ProxyRotationStrategy::CleanStrict
        } else if query.round_robin {
            ProxyRotationStrategy::RoundRobin
        } else if query.dynamic_clean {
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

        let resi_allowed_providers = self.get_resi_allowed_providers();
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
            resi_allowed_providers: &resi_allowed_providers,
        };
        if let Some(fallback) = select_fallback_candidate(&guard, failed_id, query, &fallback_ctx) {
            drop(guard);
            let mat = self.materialize_selected_proxy(fallback, query, strategy);
            self.provider_dist
                .record_lease(&mat.id, query.provider.as_deref());
            self.record_active_lease_for_proxy(&caller_key, query, &mat);
            let effective_session = self.resolve_effective_session_token(&mat, query, strategy);
            return if let Some(token) = effective_session {
                Some(mat.with_sticky_session_for(&token, query.country.as_deref()))
            } else {
                Some(mat)
            };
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
                    && provider_snap.satisfies_clean_tier(p, query.clean_tier())
                    && !is_proxy_saturated(&p.id, &slots, max_concurrent)
                    && !is_proxy_blocked_for_client_ids(p, &blocked_for_client)
                    && is_proxy_allowed_for_resi_policy(
                        p,
                        query.provider.as_deref(),
                        &resi_allowed_providers,
                    )
                    && p.group_size() > 1
            })
            .cloned()?;
        drop(guard);
        let mat =
            self.materialize_selected_proxy(group_match, query, ProxyRotationStrategy::RoundRobin);
        self.provider_dist
            .record_lease(&mat.id, query.provider.as_deref());
        let effective_session = self.resolve_effective_session_token(&mat, query, strategy);
        if let Some(token) = effective_session {
            Some(mat.with_sticky_session_for(&token, query.country.as_deref()))
        } else {
            Some(mat)
        }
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
        self.record_rate_limit_cooldown_impl(id, status_code, reason);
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
        self.set_client_ip_allowlist_impl(entries)
    }

    fn set_runtime_client_ip_allowlist(&self, entries: Vec<String>) {
        self.set_runtime_client_ip_allowlist_impl(entries);
    }

    fn get_resi_allowed_providers(&self) -> Vec<String> {
        self.resi_allowed_providers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn set_resi_allowed_providers(&self, entries: Vec<String>) -> Result<(), String> {
        self.set_resi_allowed_providers_impl(entries)
    }

    fn set_runtime_resi_allowed_providers(&self, entries: Vec<String>) {
        self.set_runtime_resi_allowed_providers_impl(entries);
    }

    fn get_max_concurrent_per_proxy(&self) -> usize {
        self.max_concurrent_per_proxy.load(Ordering::Relaxed)
    }

    fn set_max_concurrent_per_proxy(&self, limit: usize) -> Result<(), String> {
        self.set_max_concurrent_per_proxy_impl(limit)
    }

    fn set_runtime_max_concurrent_per_proxy(&self, limit: usize) {
        self.set_runtime_max_concurrent_per_proxy_impl(limit);
    }

    fn try_acquire_proxy_slot(&self, id: &str) -> bool {
        self.try_acquire_proxy_slot_impl(id)
    }

    fn release_proxy_slot(&self, id: &str) {
        self.release_proxy_slot_impl(id);
    }

    fn active_proxy_connections(&self, id: &str) -> usize {
        self.active_proxy_connections_impl(id)
    }

    fn set_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String> {
        self.set_strategy_impl(strategy)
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
        self.sync_from_storage_if_due_impl();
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
        self.get_proxy_auth_password_impl()
    }

    fn set_proxy_auth_password(&self, password: Option<String>) -> Result<(), String> {
        self.set_proxy_auth_password_impl(password)
    }

    fn set_runtime_proxy_auth_password(&self, password: Option<String>) {
        self.set_runtime_proxy_auth_password_impl(password);
    }

    fn record_proxy_feedback_signal(
        &self,
        id: &str,
        provider: Option<&str>,
        signal: ProxyFeedbackSignal,
        client_ip: Option<&str>,
        session_id: Option<&str>,
    ) -> u8 {
        self.provider_dist
            .record_feedback_signal(id, provider, signal);
        let (delta, cd) = signal.penalty_and_cooldown();
        if delta > 0 {
            if let Some(cip) = client_ip.filter(|s| !s.trim().is_empty()) {
                self.client_ip_blocks.record_block(cip, provider, id);
            }
            if let Some(prov) = provider.filter(|s| !s.trim().is_empty()) {
                self.provider_dist
                    .invalidate_client_provider_leases(client_ip, session_id, prov);
            }
            if cd.is_some() && provider.is_none_or(|p| p.trim().is_empty()) {
                self.record_rate_limit_cooldown_impl(
                    id,
                    429,
                    Some("Client clean-proxy feedback penalty"),
                );
            }
        } else if let Some(cip) = client_ip.filter(|s| !s.trim().is_empty()) {
            self.client_ip_blocks.clear_block(cip, provider, id);
        }
        self.persist_provider_health_if_due(delta > 0);
        if let Ok(guard) = self.proxies.read() {
            if let Some(p) = guard
                .iter()
                .find(|p| p.id == id || same_proxy_identity(p, id))
            {
                let snap = self.provider_dist.snapshot_for_provider(provider, "");
                return snap.clean_score(p);
            }
        }
        if delta > 0 {
            35
        } else {
            90
        }
    }

    fn compute_proxy_clean_score(&self, proxy: &UpstreamProxy, provider: Option<&str>) -> u8 {
        let snap = self.provider_dist.snapshot_for_provider(provider, "");
        snap.clean_score(proxy)
    }

    fn cache_proxy_exit_ip(&self, id: &str, tok: Option<&str>, ip: &str, ttl: Option<u64>) {
        self.exit_ip_cache.record(id, tok, ip, ttl);
    }

    fn get_cached_proxy_exit_ip(&self, id: &str, tok: Option<&str>) -> Option<String> {
        self.exit_ip_cache.get(id, tok)
    }

    fn invalidate_proxy_exit_ip(&self, id: &str, tok: Option<&str>) {
        self.exit_ip_cache.invalidate(id, tok);
    }
}
