//! Proxy Pool Management & Storage Port Trait Definitions.
//!
//! Clean Architecture: Application Layer Boundary Abstractions (`ports::proxy_pool_ports`).

use crate::domain::{
    BanditEwmaSnapshot, DedupReport, DispatchDecisionEntry, DuplicateEntry, ProviderHealthRecord,
    ProxyRotationStrategy, ProxySelectionQuery, ResiRotationStateSnapshot, UpstreamProxy,
    UpstreamProxyUpdate,
};
use std::collections::BTreeMap;

/// Inbound Port: Managing upstream multi-proxy pool and rotation strategies.
pub trait ProxyPoolManagementPort: Send + Sync {
    fn add_proxy(&self, proxy: UpstreamProxy) -> Result<String, String>;

    fn add_proxies_batch(&self, proxies: Vec<UpstreamProxy>) -> Result<Vec<String>, String> {
        let mut ids = Vec::with_capacity(proxies.len());
        for proxy in proxies {
            ids.push(self.add_proxy(proxy)?);
        }
        Ok(ids)
    }

    fn add_proxy_validated(
        &self,
        proxy: UpstreamProxy,
        allow_duplicates: bool,
    ) -> Result<(String, Vec<DuplicateEntry>), String> {
        let _ = allow_duplicates;
        Ok((self.add_proxy(proxy)?, Vec::new()))
    }

    fn add_proxies_batch_validated(
        &self,
        proxies: Vec<UpstreamProxy>,
        allow_duplicates: bool,
    ) -> Result<(Vec<String>, Vec<DuplicateEntry>), String> {
        let _ = allow_duplicates;
        Ok((self.add_proxies_batch(proxies)?, Vec::new()))
    }

    fn deduplicate_proxies(
        &self,
        _exit_ips_by_id: &BTreeMap<String, String>,
        _dry_run: bool,
    ) -> Result<DedupReport, String> {
        let total = self.list_proxies().len();
        Ok(DedupReport {
            total_before: total,
            total_after: total,
            removed_count: 0,
            removed_ids: Vec::new(),
            duplicates: Vec::new(),
        })
    }

    fn replace_proxies(&self, proxies: Vec<UpstreamProxy>) -> Result<(), String>;
    fn remove_proxy(&self, id: &str) -> Result<(), String>;
    fn remove_proxies_batch(&self, ids: &[String]) -> Result<Vec<String>, String>;

    fn update_proxy(&self, patch: UpstreamProxyUpdate) -> Result<UpstreamProxy, String> {
        let _ = patch;
        Err("Proxy editing is not implemented for this pool adapter".to_string())
    }

    fn update_proxies_batch(
        &self,
        ids: &[String],
        template_patch: &UpstreamProxyUpdate,
    ) -> Result<Vec<UpstreamProxy>, String> {
        let _ = (ids, template_patch);
        Err("Batch proxy editing is not implemented for this pool adapter".to_string())
    }

    fn apply_proxy_updates_batch(
        &self,
        patches: &[UpstreamProxyUpdate],
    ) -> Result<Vec<UpstreamProxy>, String> {
        let _ = patches;
        Err("Per-record batch proxy editing is not implemented for this pool adapter".to_string())
    }

    fn list_proxies(&self) -> Vec<UpstreamProxy>;

    fn has_proxies(&self) -> bool {
        !self.list_proxies().is_empty()
    }

    fn find_proxy_pool(&self, id: &str) -> Option<String> {
        self.list_proxies()
            .into_iter()
            .find(|p| p.id == id || id.starts_with(&format!("{}:", p.host)))
            .and_then(|p| p.pool_name)
    }

    fn select_proxy(&self, query: &ProxySelectionQuery) -> Option<UpstreamProxy>;

    fn select_fallback(
        &self,
        failed_id: &str,
        query: &ProxySelectionQuery,
    ) -> Option<UpstreamProxy>;

    fn record_proxy_result(&self, id: &str, success: bool);

    fn record_proxy_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        let _ = reason;
        self.record_proxy_result(id, false);
    }

    fn record_proxy_auth_failure(&self, id: &str) {
        for _ in 0..3 {
            self.record_proxy_result(id, false);
        }
    }

    fn record_proxy_auth_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        let _ = reason;
        self.record_proxy_auth_failure(id);
    }

    fn record_proxy_rate_limit_cooldown(&self, id: &str, status_code: u16, reason: Option<&str>) {
        let _ = status_code;
        self.record_proxy_failure_with_reason(id, reason);
    }

    fn record_proxy_client_failure(
        &self,
        _id: &str,
        _client_ip: &str,
        _provider: Option<&str>,
        _reason: Option<&str>,
    ) {
    }

    fn clear_proxy_client_failure(&self, _id: &str, _client_ip: &str, _provider: Option<&str>) {}
    fn record_group_host_health(&self, _group_id: &str, _outcomes: &[(String, bool, u64)]) {}

    fn is_proxy_blocked_for_client(
        &self,
        _id: &str,
        _client_ip: &str,
        _provider: Option<&str>,
    ) -> bool {
        false
    }

    fn record_provider_proxy_outcome(&self, _id: &str, _provider: &str, _success: bool) {}
    fn record_provider_rate_limit_cooldown(&self, _id: &str, _provider: &str) {}

    fn resolve_active_lease_provider(
        &self,
        _client_ip: Option<&str>,
        _session_id: Option<&str>,
    ) -> Option<String> {
        None
    }

    fn invalidate_client_provider_lease(
        &self,
        _client_ip: Option<&str>,
        _session_id: Option<&str>,
        _provider: &str,
    ) {
    }

    fn get_client_ip_allowlist(&self) -> Vec<String> {
        Vec::new()
    }

    fn set_client_ip_allowlist(&self, _entries: Vec<String>) -> Result<(), String> {
        Ok(())
    }

    fn set_runtime_client_ip_allowlist(&self, _entries: Vec<String>) {}

    fn get_resi_allowed_providers(&self) -> Vec<String> {
        Vec::new()
    }

    fn set_resi_allowed_providers(&self, _entries: Vec<String>) -> Result<(), String> {
        Ok(())
    }

    fn set_runtime_resi_allowed_providers(&self, _entries: Vec<String>) {}

    fn get_verify_clean_providers(&self) -> Vec<String> {
        Vec::new()
    }

    fn set_verify_clean_providers(&self, _entries: Vec<String>) -> Result<(), String> {
        Ok(())
    }

    fn get_verify_clean_max_latency_ms(&self) -> u64 {
        3_500
    }

    fn set_verify_clean_max_latency_ms(&self, _max_ms: u64) -> Result<(), String> {
        Ok(())
    }

    fn get_verify_clean_probe_urls(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn set_verify_clean_probe_urls(
        &self,
        _entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn get_client_preferred_countries(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn set_client_preferred_countries(
        &self,
        _entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn get_provider_preferred_countries(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn set_provider_preferred_countries(
        &self,
        _entries: BTreeMap<String, String>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn get_max_concurrent_per_proxy(&self) -> usize {
        0
    }

    fn set_max_concurrent_per_proxy(&self, _limit: usize) -> Result<(), String> {
        Ok(())
    }

    fn set_runtime_max_concurrent_per_proxy(&self, _limit: usize) {}
    fn try_acquire_proxy_slot(&self, _id: &str) -> bool {
        true
    }
    fn release_proxy_slot(&self, _id: &str) {}
    fn active_proxy_connections(&self, _id: &str) -> usize {
        0
    }

    fn set_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String>;
    fn reload_from_storage(&self) {}
    fn sync_from_storage_if_due(&self) {}
    fn get_strategy(&self) -> ProxyRotationStrategy;
    fn enable_daemon_batching(&self) {}

    fn get_proxy_listener_port(&self) -> u16 {
        3128
    }

    fn set_proxy_listener_port(&self, _port: u16) -> Result<(), String> {
        Ok(())
    }

    fn set_runtime_proxy_listener_port(&self, _port: u16) {}

    fn get_detected_public_ip(&self) -> Option<String> {
        None
    }

    fn set_detected_public_ip(&self, _ip: String) {}

    fn get_proxy_auth_password(&self) -> Option<String> {
        None
    }

    fn set_proxy_auth_password(&self, _password: Option<String>) -> Result<(), String> {
        Ok(())
    }

    fn set_runtime_proxy_auth_password(&self, _password: Option<String>) {}

    fn restore_unhealthy_proxies(&self) -> Result<usize, String> {
        Ok(0)
    }

    fn record_proxy_feedback_signal(
        &self,
        _id: &str,
        _provider: Option<&str>,
        _signal: crate::domain::ProxyFeedbackSignal,
        _client_ip: Option<&str>,
        _session_id: Option<&str>,
    ) -> u8 {
        85
    }

    fn compute_proxy_clean_score(&self, proxy: &UpstreamProxy, _provider: Option<&str>) -> u8 {
        proxy.base_clean_score()
    }

    fn cache_proxy_exit_ip(
        &self,
        _proxy_id: &str,
        _session_token: Option<&str>,
        _exit_ip: &str,
        _ttl_secs: Option<u64>,
    ) {
    }

    fn get_cached_proxy_exit_ip(
        &self,
        _proxy_id: &str,
        _session_token: Option<&str>,
    ) -> Option<String> {
        None
    }

    fn cache_verified_proxy_probe(
        &self,
        _proxy_id: &str,
        _session_token: Option<&str>,
        _exit_ip: Option<&str>,
        _probe_url: &str,
        _latency_ms: u64,
        _ttl_secs: Option<u64>,
    ) {
    }

    fn get_cached_verified_proxy_probe(
        &self,
        _proxy_id: &str,
        _session_token: Option<&str>,
        _probe_url: &str,
        _max_latency_ms: u64,
    ) -> Option<(Option<String>, u64)> {
        None
    }

    fn get_any_live_exit_ip_for_proxy(&self, _proxy_id: &str) -> Option<String> {
        None
    }

    fn invalidate_proxy_exit_ip(&self, _proxy_id: &str, _session_token: Option<&str>) {}
    fn record_proxy_latency_us(&self, _id: &str, _rtt_us: u64, _ok: bool) {}

    fn recommended_hedge_delay_ms(&self, _proxy: &UpstreamProxy) -> u64 {
        600
    }

    fn adaptive_concurrency_limit(&self, _proxy: &UpstreamProxy) -> usize {
        16
    }

    fn is_single_rotating_session_gateway(
        &self,
        _proxy: &UpstreamProxy,
        _query: &ProxySelectionQuery,
    ) -> bool {
        false
    }

    fn rotate_dirty_resi_session(
        &self,
        _session_id: Option<&str>,
        _bad_proxy_id: Option<&str>,
        _bad_exit_ip: Option<&str>,
    ) -> Option<String> {
        None
    }

    fn quarantine_resi_exit_ip(&self, _exit_ip: &str, _ttl_secs: u64) -> bool {
        false
    }

    fn is_resi_exit_ip_quarantined(&self, _exit_ip: &str) -> bool {
        false
    }

    fn flush_pool_state(&self) {}

    fn describe_lease_classification(
        &self,
        proxy: &UpstreamProxy,
        _query: &ProxySelectionQuery,
        _applied_strategy: &str,
        _timestamp_utc: String,
    ) -> serde_json::Value {
        let resi = proxy.is_residential_product();
        serde_json::json!({
            "product_tier": if resi { "residential" } else { "static_ip" },
            "selection_tier": if resi { "residential_fallback" } else { "clean_static" },
            "clean_score": proxy.base_clean_score(),
            "clean_static_available": usize::from(!resi),
            "resi_avoided": !resi,
            "reason": "",
        })
    }

    fn build_provider_analytics(
        &self,
        _provider_filter: Option<&str>,
        _country_filter: Option<&str>,
        _decision_limit: usize,
    ) -> serde_json::Value {
        serde_json::json!({
            "status": "ok",
            "providers_count": 0,
            "providers": [],
            "recent_dispatch_decisions": [],
        })
    }
}

/// Outward Port: Storage abstraction for upstream proxy pool persistence.
pub trait ProxyPoolStoragePort: Send + Sync {
    fn load_proxies(&self) -> Vec<UpstreamProxy>;
    fn save_proxies(&self, proxies: &[UpstreamProxy]) -> Result<(), String>;

    fn upsert_proxy(
        &self,
        _proxy: &UpstreamProxy,
        all_proxies: &[UpstreamProxy],
    ) -> Result<(), String> {
        self.save_proxies(all_proxies)
    }

    fn delete_proxy(&self, _id: &str, remaining_proxies: &[UpstreamProxy]) -> Result<(), String> {
        self.save_proxies(remaining_proxies)
    }

    fn save_proxy_health(&self, proxies: &[UpstreamProxy]) -> Result<(), String> {
        self.save_proxies(proxies)
    }

    fn load_rr_counter(&self) -> usize {
        0
    }

    fn save_rr_counter(&self, _counter: usize) -> Result<(), String> {
        Ok(())
    }

    fn load_strategy(&self) -> Option<ProxyRotationStrategy> {
        None
    }

    fn save_strategy(&self, _strategy: ProxyRotationStrategy) -> Result<(), String> {
        Ok(())
    }

    fn load_proxy_listener_port(&self) -> Option<u16> {
        None
    }

    fn save_proxy_listener_port(&self, _port: u16) -> Result<(), String> {
        Ok(())
    }

    fn load_detected_public_ip(&self) -> Option<String> {
        None
    }

    fn save_detected_public_ip(&self, _ip: &str) -> Result<(), String> {
        Ok(())
    }

    fn load_proxy_auth_password(&self) -> Option<String> {
        None
    }

    fn save_proxy_auth_password(&self, _password: Option<&str>) -> Result<(), String> {
        Ok(())
    }

    fn load_health_reset_seq(&self) -> u64 {
        0
    }

    fn bump_health_reset_seq(&self) -> Result<u64, String> {
        Ok(0)
    }

    fn load_client_ip_allowlist(&self) -> Vec<String> {
        Vec::new()
    }

    fn save_client_ip_allowlist(&self, _entries: &[String]) -> Result<(), String> {
        Ok(())
    }

    fn load_resi_allowed_providers(&self) -> Vec<String> {
        Vec::new()
    }

    fn save_resi_allowed_providers(&self, _entries: &[String]) -> Result<(), String> {
        Ok(())
    }

    fn load_verify_clean_providers(&self) -> Vec<String> {
        Vec::new()
    }

    fn save_verify_clean_providers(&self, _entries: &[String]) -> Result<(), String> {
        Ok(())
    }

    fn load_verify_clean_max_latency_ms(&self) -> Option<u64> {
        None
    }

    fn save_verify_clean_max_latency_ms(&self, _max_ms: u64) -> Result<(), String> {
        Ok(())
    }

    fn load_verify_clean_probe_urls(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn save_verify_clean_probe_urls(
        &self,
        _entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn load_client_preferred_countries(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn save_client_preferred_countries(
        &self,
        _entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn load_provider_preferred_countries(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn save_provider_preferred_countries(
        &self,
        _entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn load_max_concurrent_per_proxy(&self) -> Option<usize> {
        None
    }

    fn save_max_concurrent_per_proxy(&self, _limit: usize) -> Result<(), String> {
        Ok(())
    }

    fn load_provider_health(&self) -> Vec<ProviderHealthRecord> {
        Vec::new()
    }

    fn save_provider_health(&self, _records: &[ProviderHealthRecord]) -> Result<(), String> {
        Ok(())
    }

    fn clear_provider_cooldowns(&self) -> Result<(), String> {
        Ok(())
    }

    fn load_bandit_ewma_snapshot(&self) -> Option<BanditEwmaSnapshot> {
        None
    }

    fn save_bandit_ewma_snapshot(&self, _snapshot: &BanditEwmaSnapshot) -> Result<(), String> {
        Ok(())
    }

    fn load_resi_rotation_state(&self) -> Option<ResiRotationStateSnapshot> {
        None
    }

    fn save_resi_rotation_state(&self, _state: &ResiRotationStateSnapshot) -> Result<(), String> {
        Ok(())
    }

    fn append_dispatch_decision(&self, _entry: &DispatchDecisionEntry) -> Result<(), String> {
        Ok(())
    }

    fn load_dispatch_decisions(
        &self,
        _provider: Option<&str>,
        _limit: usize,
    ) -> Vec<DispatchDecisionEntry> {
        Vec::new()
    }
}
