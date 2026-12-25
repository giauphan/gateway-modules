//! `ProxyPoolManagementPort` delegation & upstream failure policies for `ProxyGuardService`.
//!
//! Clean Architecture: Application Layer (Submodule of `service`).

use super::ProxyGuardService;
use crate::domain::{
    DedupReport, DuplicateEntry, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
    UpstreamProxyUpdate,
};
use crate::ports::ProxyPoolManagementPort;
use std::collections::BTreeMap;

const GROUP_HOST_TLS_QUARANTINE_SECS: u64 = 300;

impl ProxyGuardService {
    /// Application use-case policy for deterministic X.509 / TLS SNI peer-certificate failures:
    /// - For multi-host Group Proxies, isolates only the failing concrete host (`300s`) without
    ///   quarantining healthy sibling IPs in the range.
    /// - For single-host proxies, invalidates exit-IP cache, quarantines globally on the 1st failure,
    ///   and invalidates sticky `(client_ip, session_id, provider)` leases so subsequent requests rotate.
    pub fn record_permanent_tls_cert_failure(
        &self,
        proxy: &UpstreamProxy,
        query: &ProxySelectionQuery,
        reason: &str,
    ) {
        if proxy.is_group_proxy_member() {
            self.record_group_host_health(
                &proxy.id,
                &[(proxy.host.clone(), false, GROUP_HOST_TLS_QUARANTINE_SECS)],
            );
            let concrete_id = proxy.concrete_id();
            if let Some(ref prov) = query.provider {
                if let Some(ref cip) = query.client_ip {
                    self.record_proxy_client_failure(&concrete_id, cip, Some(prov), Some(reason));
                }
                self.record_provider_proxy_outcome(&concrete_id, prov, false);
                self.invalidate_client_provider_lease(
                    query.client_ip.as_deref(),
                    query.session_id.as_deref(),
                    prov,
                );
            }
            return;
        }
        self.record_permanent_tls_cert_failure_by_id(&proxy.id, query, reason);
    }

    /// Applies first-failure global quarantine and sticky-lease invalidation by `proxy_id`.
    pub fn record_permanent_tls_cert_failure_by_id(
        &self,
        proxy_id: &str,
        query: &ProxySelectionQuery,
        reason: &str,
    ) {
        self.invalidate_proxy_exit_ip(proxy_id, None);
        self.record_proxy_auth_failure_with_reason(proxy_id, Some(reason));
        if let Some(ref prov) = query.provider {
            self.invalidate_client_provider_lease(
                query.client_ip.as_deref(),
                query.session_id.as_deref(),
                prov,
            );
        }
    }
}

impl ProxyPoolManagementPort for ProxyGuardService {
    fn add_proxy(&self, proxy: UpstreamProxy) -> Result<String, String> {
        self.proxy_pool.add_proxy(proxy)
    }

    fn add_proxies_batch(&self, proxies: Vec<UpstreamProxy>) -> Result<Vec<String>, String> {
        self.proxy_pool.add_proxies_batch(proxies)
    }

    fn add_proxy_validated(
        &self,
        proxy: UpstreamProxy,
        allow_duplicates: bool,
    ) -> Result<(String, Vec<DuplicateEntry>), String> {
        self.proxy_pool.add_proxy_validated(proxy, allow_duplicates)
    }

    fn add_proxies_batch_validated(
        &self,
        proxies: Vec<UpstreamProxy>,
        allow_duplicates: bool,
    ) -> Result<(Vec<String>, Vec<DuplicateEntry>), String> {
        self.proxy_pool
            .add_proxies_batch_validated(proxies, allow_duplicates)
    }

    fn deduplicate_proxies(
        &self,
        exit_ips_by_id: &BTreeMap<String, String>,
        dry_run: bool,
    ) -> Result<DedupReport, String> {
        self.proxy_pool.deduplicate_proxies(exit_ips_by_id, dry_run)
    }

    fn replace_proxies(&self, proxies: Vec<UpstreamProxy>) -> Result<(), String> {
        self.proxy_pool.replace_proxies(proxies)
    }

    fn remove_proxy(&self, id: &str) -> Result<(), String> {
        self.proxy_pool.remove_proxy(id)
    }

    fn remove_proxies_batch(&self, ids: &[String]) -> Result<Vec<String>, String> {
        self.proxy_pool.remove_proxies_batch(ids)
    }

    fn update_proxy(&self, patch: UpstreamProxyUpdate) -> Result<UpstreamProxy, String> {
        self.proxy_pool.update_proxy(patch)
    }

    fn update_proxies_batch(
        &self,
        ids: &[String],
        template_patch: &UpstreamProxyUpdate,
    ) -> Result<Vec<UpstreamProxy>, String> {
        self.proxy_pool.update_proxies_batch(ids, template_patch)
    }

    fn apply_proxy_updates_batch(
        &self,
        patches: &[UpstreamProxyUpdate],
    ) -> Result<Vec<UpstreamProxy>, String> {
        self.proxy_pool.apply_proxy_updates_batch(patches)
    }

    fn restore_unhealthy_proxies(&self) -> Result<usize, String> {
        self.proxy_pool.restore_unhealthy_proxies()
    }

    fn list_proxies(&self) -> Vec<UpstreamProxy> {
        self.proxy_pool.list_proxies()
    }

    fn has_proxies(&self) -> bool {
        self.proxy_pool.has_proxies()
    }

    fn find_proxy_pool(&self, id: &str) -> Option<String> {
        self.proxy_pool.find_proxy_pool(id)
    }

    fn select_proxy(&self, query: &ProxySelectionQuery) -> Option<UpstreamProxy> {
        self.proxy_pool.select_proxy(query)
    }

    fn select_fallback(
        &self,
        failed_id: &str,
        query: &ProxySelectionQuery,
    ) -> Option<UpstreamProxy> {
        self.proxy_pool.select_fallback(failed_id, query)
    }

    fn record_proxy_result(&self, id: &str, success: bool) {
        self.proxy_pool.record_proxy_result(id, success);
    }

    fn record_proxy_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        self.proxy_pool.record_proxy_failure_with_reason(id, reason);
    }

    fn record_proxy_auth_failure(&self, id: &str) {
        self.proxy_pool.record_proxy_auth_failure(id);
    }

    fn record_proxy_auth_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        self.proxy_pool
            .record_proxy_auth_failure_with_reason(id, reason);
    }

    fn record_proxy_rate_limit_cooldown(&self, id: &str, status_code: u16, reason: Option<&str>) {
        self.proxy_pool
            .record_proxy_rate_limit_cooldown(id, status_code, reason);
    }

    fn record_proxy_client_failure(
        &self,
        id: &str,
        client_ip: &str,
        provider: Option<&str>,
        reason: Option<&str>,
    ) {
        self.proxy_pool
            .record_proxy_client_failure(id, client_ip, provider, reason);
    }

    fn clear_proxy_client_failure(&self, id: &str, client_ip: &str, provider: Option<&str>) {
        self.proxy_pool
            .clear_proxy_client_failure(id, client_ip, provider);
    }

    fn record_group_host_health(&self, group_id: &str, outcomes: &[(String, bool, u64)]) {
        self.proxy_pool.record_group_host_health(group_id, outcomes);
    }

    fn is_proxy_blocked_for_client(
        &self,
        id: &str,
        client_ip: &str,
        provider: Option<&str>,
    ) -> bool {
        self.proxy_pool
            .is_proxy_blocked_for_client(id, client_ip, provider)
    }

    fn record_provider_proxy_outcome(&self, id: &str, provider: &str, success: bool) {
        self.proxy_pool
            .record_provider_proxy_outcome(id, provider, success);
    }

    fn record_provider_rate_limit_cooldown(&self, id: &str, provider: &str) {
        self.proxy_pool
            .record_provider_rate_limit_cooldown(id, provider);
    }

    fn resolve_active_lease_provider(
        &self,
        client_ip: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<String> {
        self.proxy_pool
            .resolve_active_lease_provider(client_ip, session_id)
    }

    fn invalidate_client_provider_lease(
        &self,
        client_ip: Option<&str>,
        session_id: Option<&str>,
        provider: &str,
    ) {
        self.proxy_pool
            .invalidate_client_provider_lease(client_ip, session_id, provider);
    }

    fn get_client_ip_allowlist(&self) -> Vec<String> {
        self.proxy_pool.get_client_ip_allowlist()
    }

    fn set_client_ip_allowlist(&self, entries: Vec<String>) -> Result<(), String> {
        self.proxy_pool.set_client_ip_allowlist(entries)
    }

    fn set_runtime_client_ip_allowlist(&self, entries: Vec<String>) {
        self.proxy_pool.set_runtime_client_ip_allowlist(entries);
    }

    fn get_resi_allowed_providers(&self) -> Vec<String> {
        self.proxy_pool.get_resi_allowed_providers()
    }

    fn set_resi_allowed_providers(&self, entries: Vec<String>) -> Result<(), String> {
        self.proxy_pool.set_resi_allowed_providers(entries)
    }

    fn set_runtime_resi_allowed_providers(&self, entries: Vec<String>) {
        self.proxy_pool.set_runtime_resi_allowed_providers(entries);
    }

    fn get_verify_clean_providers(&self) -> Vec<String> {
        self.proxy_pool.get_verify_clean_providers()
    }

    fn set_verify_clean_providers(&self, entries: Vec<String>) -> Result<(), String> {
        self.proxy_pool.set_verify_clean_providers(entries)
    }

    fn get_verify_clean_max_latency_ms(&self) -> u64 {
        self.proxy_pool.get_verify_clean_max_latency_ms()
    }

    fn set_verify_clean_max_latency_ms(&self, max_ms: u64) -> Result<(), String> {
        self.proxy_pool.set_verify_clean_max_latency_ms(max_ms)
    }

    fn get_verify_clean_probe_urls(&self) -> BTreeMap<String, String> {
        self.proxy_pool.get_verify_clean_probe_urls()
    }

    fn set_verify_clean_probe_urls(&self, entries: BTreeMap<String, String>) -> Result<(), String> {
        self.proxy_pool.set_verify_clean_probe_urls(entries)
    }

    fn get_client_preferred_countries(&self) -> BTreeMap<String, String> {
        self.proxy_pool.get_client_preferred_countries()
    }

    fn set_client_preferred_countries(
        &self,
        entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        self.proxy_pool.set_client_preferred_countries(entries)
    }

    fn get_provider_preferred_countries(&self) -> BTreeMap<String, String> {
        self.proxy_pool.get_provider_preferred_countries()
    }

    fn set_provider_preferred_countries(
        &self,
        entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        self.proxy_pool.set_provider_preferred_countries(entries)
    }

    fn get_max_concurrent_per_proxy(&self) -> usize {
        self.proxy_pool.get_max_concurrent_per_proxy()
    }

    fn set_max_concurrent_per_proxy(&self, limit: usize) -> Result<(), String> {
        self.proxy_pool.set_max_concurrent_per_proxy(limit)
    }

    fn set_runtime_max_concurrent_per_proxy(&self, limit: usize) {
        self.proxy_pool.set_runtime_max_concurrent_per_proxy(limit);
    }

    fn try_acquire_proxy_slot(&self, id: &str) -> bool {
        self.proxy_pool.try_acquire_proxy_slot(id)
    }

    fn release_proxy_slot(&self, id: &str) {
        self.proxy_pool.release_proxy_slot(id);
    }

    fn active_proxy_connections(&self, id: &str) -> usize {
        self.proxy_pool.active_proxy_connections(id)
    }

    fn set_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String> {
        self.proxy_pool.set_strategy(strategy)
    }

    fn get_strategy(&self) -> ProxyRotationStrategy {
        self.proxy_pool.get_strategy()
    }

    fn enable_daemon_batching(&self) {
        self.proxy_pool.enable_daemon_batching();
    }

    fn reload_from_storage(&self) {
        self.proxy_pool.reload_from_storage();
    }

    fn sync_from_storage_if_due(&self) {
        self.proxy_pool.sync_from_storage_if_due();
    }

    fn get_proxy_listener_port(&self) -> u16 {
        self.proxy_pool.get_proxy_listener_port()
    }

    fn set_proxy_listener_port(&self, port: u16) -> Result<(), String> {
        self.proxy_pool.set_proxy_listener_port(port)
    }

    fn set_runtime_proxy_listener_port(&self, port: u16) {
        self.proxy_pool.set_runtime_proxy_listener_port(port);
    }

    fn get_detected_public_ip(&self) -> Option<String> {
        self.proxy_pool.get_detected_public_ip()
    }

    fn set_detected_public_ip(&self, ip: String) {
        self.proxy_pool.set_detected_public_ip(ip);
    }

    fn get_proxy_auth_password(&self) -> Option<String> {
        self.proxy_pool.get_proxy_auth_password()
    }

    fn set_proxy_auth_password(&self, password: Option<String>) -> Result<(), String> {
        self.proxy_pool.set_proxy_auth_password(password)
    }

    fn set_runtime_proxy_auth_password(&self, password: Option<String>) {
        self.proxy_pool.set_runtime_proxy_auth_password(password);
    }

    fn record_proxy_feedback_signal(
        &self,
        id: &str,
        provider: Option<&str>,
        signal: crate::domain::ProxyFeedbackSignal,
        client_ip: Option<&str>,
        session_id: Option<&str>,
    ) -> u8 {
        self.proxy_pool
            .record_proxy_feedback_signal(id, provider, signal, client_ip, session_id)
    }

    fn compute_proxy_clean_score(&self, proxy: &UpstreamProxy, provider: Option<&str>) -> u8 {
        self.proxy_pool.compute_proxy_clean_score(proxy, provider)
    }

    fn cache_proxy_exit_ip(
        &self,
        proxy_id: &str,
        session_token: Option<&str>,
        exit_ip: &str,
        ttl_secs: Option<u64>,
    ) {
        self.proxy_pool
            .cache_proxy_exit_ip(proxy_id, session_token, exit_ip, ttl_secs);
    }

    fn get_cached_proxy_exit_ip(
        &self,
        proxy_id: &str,
        session_token: Option<&str>,
    ) -> Option<String> {
        self.proxy_pool
            .get_cached_proxy_exit_ip(proxy_id, session_token)
    }

    fn cache_verified_proxy_probe(
        &self,
        proxy_id: &str,
        session_token: Option<&str>,
        exit_ip: Option<&str>,
        probe_url: &str,
        latency_ms: u64,
        ttl_secs: Option<u64>,
    ) {
        self.proxy_pool.cache_verified_proxy_probe(
            proxy_id,
            session_token,
            exit_ip,
            probe_url,
            latency_ms,
            ttl_secs,
        );
    }

    fn get_cached_verified_proxy_probe(
        &self,
        proxy_id: &str,
        session_token: Option<&str>,
        probe_url: &str,
        max_latency_ms: u64,
    ) -> Option<(Option<String>, u64)> {
        self.proxy_pool.get_cached_verified_proxy_probe(
            proxy_id,
            session_token,
            probe_url,
            max_latency_ms,
        )
    }

    fn get_any_live_exit_ip_for_proxy(&self, proxy_id: &str) -> Option<String> {
        self.proxy_pool.get_any_live_exit_ip_for_proxy(proxy_id)
    }

    fn invalidate_proxy_exit_ip(&self, proxy_id: &str, session_token: Option<&str>) {
        self.proxy_pool
            .invalidate_proxy_exit_ip(proxy_id, session_token);
    }

    fn record_proxy_latency_us(&self, id: &str, rtt_us: u64, ok: bool) {
        self.proxy_pool.record_proxy_latency_us(id, rtt_us, ok);
    }

    fn recommended_hedge_delay_ms(&self, proxy: &UpstreamProxy) -> u64 {
        self.proxy_pool.recommended_hedge_delay_ms(proxy)
    }

    fn adaptive_concurrency_limit(&self, proxy: &UpstreamProxy) -> usize {
        self.proxy_pool.adaptive_concurrency_limit(proxy)
    }

    fn is_single_rotating_session_gateway(
        &self,
        proxy: &UpstreamProxy,
        query: &ProxySelectionQuery,
    ) -> bool {
        self.proxy_pool
            .is_single_rotating_session_gateway(proxy, query)
    }

    fn rotate_dirty_resi_session(
        &self,
        session_id: Option<&str>,
        bad_proxy_id: Option<&str>,
        bad_exit_ip: Option<&str>,
    ) -> Option<String> {
        self.proxy_pool
            .rotate_dirty_resi_session(session_id, bad_proxy_id, bad_exit_ip)
    }

    fn quarantine_resi_exit_ip(&self, exit_ip: &str, ttl_secs: u64) -> bool {
        self.proxy_pool.quarantine_resi_exit_ip(exit_ip, ttl_secs)
    }

    fn is_resi_exit_ip_quarantined(&self, exit_ip: &str) -> bool {
        self.proxy_pool.is_resi_exit_ip_quarantined(exit_ip)
    }

    fn flush_pool_state(&self) {
        self.proxy_pool.flush_pool_state();
    }

    fn describe_lease_classification(
        &self,
        proxy: &UpstreamProxy,
        query: &ProxySelectionQuery,
        applied_strategy: &str,
        timestamp_utc: String,
    ) -> serde_json::Value {
        self.proxy_pool
            .describe_lease_classification(proxy, query, applied_strategy, timestamp_utc)
    }

    fn build_provider_analytics(
        &self,
        provider_filter: Option<&str>,
        country_filter: Option<&str>,
        decision_limit: usize,
    ) -> serde_json::Value {
        self.proxy_pool
            .build_provider_analytics(provider_filter, country_filter, decision_limit)
    }
}
