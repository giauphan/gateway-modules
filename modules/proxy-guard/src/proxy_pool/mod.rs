//! Multi-Proxy Pool Manager and Rotation Engine.
//!
//! Clean Architecture: Application Layer Orchestrator.

mod bandit_ewma;
mod client_blocks;
mod dedup;
mod dispatch;
mod exit_ip_cache;
mod group;
mod health_update;
mod identity;
mod lease_affinity;
mod mutations;
pub(crate) mod provider_analytics;
mod provider_distribution;
mod provider_rr;
mod provider_snapshot;
mod resi_quarantine;
mod runtime_settings;
mod selection;
mod selection_fallback;
mod sticky;
mod strategy;

use bandit_ewma::BanditEwmaEngine;
use client_blocks::ClientIpBlockStore;
use exit_ip_cache::ExitIpCache;
use provider_distribution::ProviderDistributionStore;
use resi_quarantine::ResiQuarantineEngine;

use crate::domain::{
    normalize_client_preferred_countries, normalize_provider_preferred_countries,
    normalize_resi_allowed_providers, DedupReport, DispatchDecisionEntry, DuplicateEntry,
    PlaywrightProxyConfig, ProxyFeedbackSignal, ProxyRotationStrategy, ProxySelectionQuery,
    UpstreamProxy, UpstreamProxyUpdate, MAX_DISPATCH_DECISIONS,
};
use crate::ports::{ProxyPoolManagementPort, ProxyPoolStoragePort};
pub(crate) use identity::{
    format_dead_ingress_exclusion, is_loopback_proxy_id, same_proxy_identity,
};
use identity::{now_epoch_secs, AUTH_407_QUARANTINE_TTL_SECS, UNHEALTHY_FAILURE_THRESHOLD};
pub(crate) use runtime_settings::normalize_verify_clean_probe_urls;
use runtime_settings::{
    load_sanitized_verify_clean_probe_urls, normalize_allowlist,
    normalize_verify_clean_providers_list,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use sticky::StickyAssignment;

const DAEMON_HEALTH_PERSIST_BATCH: usize = 16;
const DEFAULT_VERIFY_CLEAN_MAX_LATENCY_MS: u64 = 3_500;

pub struct ProxyPool {
    storage: Arc<dyn ProxyPoolStoragePort>,
    proxies: RwLock<Vec<UpstreamProxy>>,
    strategy: RwLock<ProxyRotationStrategy>,
    rr_counter: AtomicUsize,
    resi_rr_counter: AtomicUsize,
    group_rr_counters: Mutex<HashMap<String, usize>>,
    #[allow(dead_code)]
    session_epoch: AtomicU64,
    sticky_sessions: RwLock<HashMap<String, StickyAssignment>>,
    mutation_lock: Mutex<()>,
    batch_daemon_mode: AtomicBool,
    dirty_health_count: AtomicUsize,
    dirty_provider_health: AtomicUsize,
    dirty_bandit_ewma: AtomicUsize,
    dirty_resi_rotation: AtomicUsize,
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
    verify_clean_providers: RwLock<Vec<String>>,
    verify_clean_max_latency_ms: AtomicU64,
    verify_clean_probe_urls: RwLock<BTreeMap<String, String>>,
    client_preferred_countries: RwLock<BTreeMap<String, String>>,
    provider_preferred_countries: RwLock<BTreeMap<String, String>>,
    client_ip_blocks: ClientIpBlockStore,
    provider_dist: ProviderDistributionStore,
    bandit_ewma: BanditEwmaEngine,
    resi_quarantine: ResiQuarantineEngine,
    exit_ip_cache: ExitIpCache,
    group_unhealthy_hosts: RwLock<HashMap<String, HashMap<String, u64>>>,
    dispatch_decisions: RwLock<VecDeque<DispatchDecisionEntry>>,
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
        let initial_detected_ip = storage.load_detected_public_ip();
        let initial_auth_pw = storage.load_proxy_auth_password();
        let initial_reset_seq = storage.load_health_reset_seq();
        let initial_allowlist = normalize_allowlist(storage.load_client_ip_allowlist());
        let initial_resi_providers =
            normalize_resi_allowed_providers(storage.load_resi_allowed_providers());
        let initial_verify_clean_providers =
            normalize_verify_clean_providers_list(storage.load_verify_clean_providers());
        let initial_verify_clean_ms = storage
            .load_verify_clean_max_latency_ms()
            .unwrap_or(DEFAULT_VERIFY_CLEAN_MAX_LATENCY_MS)
            .clamp(300, 15_000);
        let initial_verify_probe_urls =
            load_sanitized_verify_clean_probe_urls(storage.load_verify_clean_probe_urls());
        let initial_client_pref =
            normalize_client_preferred_countries(storage.load_client_preferred_countries())
                .unwrap_or_default();
        let initial_provider_pref =
            normalize_provider_preferred_countries(storage.load_provider_preferred_countries())
                .unwrap_or_default();
        let initial_max_concurrent = storage.load_max_concurrent_per_proxy().unwrap_or(0);
        let provider_dist = ProviderDistributionStore::new();
        provider_dist.merge_health_records(&storage.load_provider_health());
        let bandit_ewma = BanditEwmaEngine::new();
        if let Some(snap) = storage.load_bandit_ewma_snapshot() {
            bandit_ewma.merge_snapshot(&snap);
        }
        let resi_quarantine = ResiQuarantineEngine::new();
        if let Some(rot_snap) = storage.load_resi_rotation_state() {
            resi_quarantine.merge_snapshot(&rot_snap);
        }
        let persisted_decisions: VecDeque<DispatchDecisionEntry> = storage
            .load_dispatch_decisions(None, MAX_DISPATCH_DECISIONS)
            .into_iter()
            .rev()
            .collect();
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
            dirty_bandit_ewma: AtomicUsize::new(0),
            dirty_resi_rotation: AtomicUsize::new(0),
            dirty_rr_count: AtomicUsize::new(0),
            proxy_listener_port: AtomicU16::new(initial_listener_port),
            detected_public_ip: RwLock::new(initial_detected_ip),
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
            verify_clean_providers: RwLock::new(initial_verify_clean_providers),
            verify_clean_max_latency_ms: AtomicU64::new(initial_verify_clean_ms),
            verify_clean_probe_urls: RwLock::new(initial_verify_probe_urls),
            client_preferred_countries: RwLock::new(initial_client_pref),
            provider_preferred_countries: RwLock::new(initial_provider_pref),
            client_ip_blocks: ClientIpBlockStore::new(),
            provider_dist,
            bandit_ewma,
            resi_quarantine,
            exit_ip_cache: ExitIpCache::new(),
            group_unhealthy_hosts: RwLock::new(HashMap::new()),
            dispatch_decisions: RwLock::new(persisted_decisions),
        }
    }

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
        if self.dirty_bandit_ewma.load(Ordering::Relaxed) > 0 {
            let snap = self.bandit_ewma.export_snapshot();
            let _ = self.storage.save_bandit_ewma_snapshot(&snap);
        }
        if self.dirty_resi_rotation.load(Ordering::Relaxed) > 0 {
            if let Some(persisted) = self.storage.load_resi_rotation_state() {
                self.resi_quarantine.merge_snapshot(&persisted);
            }
            let snap = self.resi_quarantine.export_snapshot();
            let _ = self.storage.save_resi_rotation_state(&snap);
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

    fn add_proxy_validated(
        &self,
        proxy: UpstreamProxy,
        allow_duplicates: bool,
    ) -> Result<(String, Vec<DuplicateEntry>), String> {
        self.add_proxy_validated_impl(proxy, allow_duplicates)
    }

    fn add_proxies_batch_validated(
        &self,
        proxies: Vec<UpstreamProxy>,
        allow_duplicates: bool,
    ) -> Result<(Vec<String>, Vec<DuplicateEntry>), String> {
        self.add_proxies_batch_validated_impl(proxies, allow_duplicates)
    }

    fn deduplicate_proxies(
        &self,
        exit_ips_by_id: &BTreeMap<String, String>,
        dry_run: bool,
    ) -> Result<DedupReport, String> {
        self.deduplicate_proxies_impl(exit_ips_by_id, dry_run)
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
        self.select_proxy_impl(query)
    }

    fn select_fallback(
        &self,
        failed_id: &str,
        query: &ProxySelectionQuery,
    ) -> Option<UpstreamProxy> {
        self.select_fallback_impl(failed_id, query)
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
        self.bandit_ewma
            .record_outcome(id, Some(provider), success, 1.0);
        self.persist_bandit_ewma_if_due(!success);
        self.persist_provider_health_if_due(!success);
    }

    fn record_provider_rate_limit_cooldown(&self, id: &str, provider: &str) {
        self.provider_dist
            .record_rate_limit_cooldown(id, Some(provider));
        self.bandit_ewma
            .record_outcome(id, Some(provider), false, 2.5);
        self.persist_bandit_ewma_if_due(true);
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

    fn get_verify_clean_providers(&self) -> Vec<String> {
        self.verify_clean_providers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn set_verify_clean_providers(&self, entries: Vec<String>) -> Result<(), String> {
        self.set_verify_clean_providers_impl(entries)
    }

    fn get_verify_clean_max_latency_ms(&self) -> u64 {
        self.verify_clean_max_latency_ms.load(Ordering::Relaxed)
    }

    fn set_verify_clean_max_latency_ms(&self, max_ms: u64) -> Result<(), String> {
        self.set_verify_clean_max_latency_ms_impl(max_ms)
    }

    fn get_verify_clean_probe_urls(&self) -> BTreeMap<String, String> {
        self.verify_clean_probe_urls
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn set_verify_clean_probe_urls(&self, entries: BTreeMap<String, String>) -> Result<(), String> {
        self.set_verify_clean_probe_urls_impl(entries)
    }

    fn get_client_preferred_countries(&self) -> BTreeMap<String, String> {
        self.client_preferred_countries
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn set_client_preferred_countries(
        &self,
        entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        self.set_client_preferred_countries_impl(entries)
    }

    fn get_provider_preferred_countries(&self) -> BTreeMap<String, String> {
        self.provider_preferred_countries
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn set_provider_preferred_countries(
        &self,
        entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        self.set_provider_preferred_countries_impl(entries)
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
        if let Some(ip) = self.detected_public_ip.read().ok().and_then(|g| g.clone()) {
            return Some(ip);
        }
        let persisted = self.storage.load_detected_public_ip()?;
        if let Ok(mut guard) = self.detected_public_ip.write() {
            *guard = Some(persisted.clone());
        }
        Some(persisted)
    }

    fn set_detected_public_ip(&self, ip: String) {
        let trimmed = ip.trim().to_string();
        if trimmed.is_empty() {
            return;
        }
        let _ = self.storage.save_detected_public_ip(&trimmed);
        if let Ok(mut guard) = self.detected_public_ip.write() {
            *guard = Some(trimmed);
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
        self.record_proxy_feedback_signal_impl(id, provider, signal, client_ip, session_id)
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

    fn cache_verified_proxy_probe(
        &self,
        id: &str,
        tok: Option<&str>,
        ip: Option<&str>,
        url: &str,
        ms: u64,
        ttl: Option<u64>,
    ) {
        self.exit_ip_cache
            .record_verified_probe(id, tok, ip, url, ms, ttl);
    }

    fn get_cached_verified_proxy_probe(
        &self,
        id: &str,
        tok: Option<&str>,
        url: &str,
        max_ms: u64,
    ) -> Option<(Option<String>, u64)> {
        self.exit_ip_cache.get_verified_probe(id, tok, url, max_ms)
    }

    fn get_any_live_exit_ip_for_proxy(&self, id: &str) -> Option<String> {
        self.exit_ip_cache.get_any_live_for_proxy(id)
    }

    fn invalidate_proxy_exit_ip(&self, id: &str, tok: Option<&str>) {
        self.exit_ip_cache.invalidate(id, tok);
    }

    fn record_proxy_latency_us(&self, id: &str, rtt_us: u64, ok: bool) {
        self.bandit_ewma.record_latency_us(id, rtt_us, ok);
        self.persist_bandit_ewma_if_due(!ok);
    }

    fn recommended_hedge_delay_ms(&self, proxy: &UpstreamProxy) -> u64 {
        self.bandit_ewma.recommended_hedge_delay_ms(proxy)
    }

    fn adaptive_concurrency_limit(&self, proxy: &UpstreamProxy) -> usize {
        self.bandit_ewma.adaptive_concurrency_limit(proxy)
    }

    fn is_single_rotating_session_gateway(
        &self,
        proxy: &UpstreamProxy,
        query: &ProxySelectionQuery,
    ) -> bool {
        self.is_single_rotating_session_gateway_impl(proxy, query)
    }

    fn rotate_dirty_resi_session(
        &self,
        session_id: Option<&str>,
        bad_proxy_id: Option<&str>,
        bad_exit_ip: Option<&str>,
    ) -> Option<String> {
        self.rotate_dirty_resi_session_impl(session_id, bad_proxy_id, bad_exit_ip)
    }

    fn quarantine_resi_exit_ip(&self, exit_ip: &str, ttl_secs: u64) -> bool {
        self.quarantine_resi_exit_ip_impl(exit_ip, ttl_secs)
    }

    fn is_resi_exit_ip_quarantined(&self, exit_ip: &str) -> bool {
        self.resi_quarantine.is_exit_ip_quarantined(exit_ip)
    }

    fn flush_pool_state(&self) {
        self.flush_pending_pool_state();
    }

    fn describe_lease_classification(
        &self,
        proxy: &UpstreamProxy,
        query: &ProxySelectionQuery,
        applied_strategy: &str,
        timestamp_utc: String,
    ) -> Value {
        self.describe_lease_classification_impl(proxy, query, applied_strategy, timestamp_utc)
    }

    fn build_provider_analytics(
        &self,
        provider_filter: Option<&str>,
        country_filter: Option<&str>,
        decision_limit: usize,
    ) -> Value {
        self.build_provider_analytics_impl(provider_filter, country_filter, decision_limit)
    }
}
