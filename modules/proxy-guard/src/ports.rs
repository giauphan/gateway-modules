//! Inbound and Outbound Port Trait Definitions.
//!
//! Clean Architecture: Application Layer Boundary Abstractions.
//! Ensures high-level business logic is decoupled from transport, frameworks, and storage.

use crate::domain::{
    BanditEwmaSnapshot, DefaultRoute, DispatchDecisionEntry, FilterDecision, FlowMetrics,
    FlowOptimizationResult, FlowRequestDto, MetricsCheckpoint, ProviderHealthRecord,
    ProxyReportMetrics, ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, Rule,
    RuleCategory, UpstreamProxy, UpstreamProxyUpdate,
};
use crate::http_cache::{CacheLookup, CachedHttpResponse, HttpCacheConfig};
use std::collections::BTreeMap;

/// Inbound Port: Application operations for analyzing and optimizing traffic flows.
pub trait FlowOptimizerPort: Send + Sync {
    fn evaluate_url(&self, url: &str, method: &str, resource_type: Option<&str>) -> FilterDecision;
    fn optimize_flow(&self, requests: &[FlowRequestDto]) -> FlowOptimizationResult;
    fn generate_client_script(&self, target: &str) -> Result<String, String>;
}

/// Inbound Port: Managing filtering rules and whitelist.
pub trait RuleManagementPort: Send + Sync {
    fn get_rules(&self) -> Vec<Rule>;
    fn toggle_category(&self, category: RuleCategory, enabled: bool) -> Result<(), String>;
    fn add_whitelist_domain(&self, domain: &str) -> Result<(), String>;
    fn add_blocked_domain(&self, domain: &str, name: Option<&str>) -> Result<(), String>;
    fn add_direct_bypass_domain(&self, domain: &str, name: Option<&str>) -> Result<(), String>;
    fn add_pool_route_domain(
        &self,
        domain: &str,
        pool: &str,
        name: Option<&str>,
    ) -> Result<(), String>;
    fn set_default_route(&self, route: DefaultRoute) -> Result<(), String>;
    fn get_default_route(&self) -> DefaultRoute;

    fn get_whitelist(&self) -> Vec<String> {
        Vec::new()
    }

    fn remove_whitelist_domain(&self, _domain: &str) -> Result<bool, String> {
        Ok(false)
    }

    fn remove_rule(&self, _id: &str) -> Result<bool, String> {
        Ok(false)
    }

    fn toggle_rule(&self, _id: &str, _enabled: bool) -> Result<bool, String> {
        Ok(false)
    }
}

/// Inbound Port: Tracking and querying bandwidth and cost savings.
pub trait MetricsPort: Send + Sync {
    fn record_decision(&self, decision: &FilterDecision, actual_bytes: Option<u64>);
    fn get_metrics(&self) -> FlowMetrics;
    fn set_cost_per_gb(&self, rate: f64) -> Result<(), String>;
    fn reset_metrics(&self);
    fn log_request(&self, entry: RequestLogEntry);
    fn get_request_logs(&self, limit: usize) -> Vec<RequestLogEntry>;
    fn clear_request_logs(&self);
    fn record_upstream_transfer(&self, pool_key: &str, bytes_tx: u64, bytes_rx: u64);
    fn record_resi_host_transfer(&self, _host_port: &str, _bytes_tx: u64, _bytes_rx: u64) {}
    fn record_cache_hit(&self, bytes_saved: u64);
    fn record_aborted_heavy_stream(&self, _estimated_saved_bytes: u64) {}
    fn record_cache_miss(&self);
    fn record_proxy_report_metrics(&self, _report: &ProxyReportMetrics) {}
}

/// Outward Port: Storage abstraction for persisting and loading rules and configuration.
pub trait RuleRepositoryPort: Send + Sync {
    fn load_rules(&self) -> Vec<Rule>;
    fn save_rules(&self, rules: &[Rule]) -> Result<(), String>;
    fn load_whitelist(&self) -> Vec<String>;
    fn save_whitelist(&self, whitelist: &[String]) -> Result<(), String>;

    fn load_default_route(&self) -> DefaultRoute {
        DefaultRoute::ForwardUpstream
    }

    fn save_default_route(&self, _route: &DefaultRoute) -> Result<(), String>;

    fn load_cache_config(&self) -> HttpCacheConfig {
        HttpCacheConfig::default()
    }

    fn save_cache_config(&self, _config: &HttpCacheConfig) -> Result<(), String>;

    fn load_tombstoned_builtin_rules(&self) -> Vec<String> {
        Vec::new()
    }

    fn save_tombstoned_builtin_rules(&self, _ids: &[String]) -> Result<(), String> {
        Ok(())
    }

    fn state_epochs(&self) -> Option<(u64, u64)> {
        None
    }
}

/// Outward Port: Storage abstraction for cumulative metrics and recent request audit logs.
pub trait MetricsStoragePort: Send + Sync {
    fn load_metrics(&self) -> FlowMetrics;
    fn save_metrics(&self, metrics: &FlowMetrics) -> Result<(), String>;

    fn merge_metrics_delta(&self, delta: &FlowMetrics) -> Result<FlowMetrics, String> {
        let mut base = self
            .reload_metrics_from_disk()
            .unwrap_or_else(|| self.load_metrics());
        base.add_delta(delta);
        self.save_metrics(&base)?;
        Ok(base)
    }

    fn load_request_logs(&self) -> Vec<RequestLogEntry> {
        Vec::new()
    }

    fn save_request_logs(&self, _logs: &[RequestLogEntry]) -> Result<(), String> {
        Ok(())
    }

    fn reload_metrics_from_disk(&self) -> Option<FlowMetrics> {
        None
    }

    fn reload_request_logs_from_disk(&self) -> Option<Vec<RequestLogEntry>> {
        None
    }

    fn load_metrics_checkpoint(&self) -> Option<MetricsCheckpoint> {
        None
    }

    fn save_metrics_checkpoint(
        &self,
        _checkpoint: Option<&MetricsCheckpoint>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn storage_backend_label(&self) -> &'static str {
        "File (.state)"
    }
}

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

/// Outward Port: Bounded HTTP response cache abstraction (DIP boundary).
pub trait HttpCachePort: Send + Sync {
    fn config(&self) -> HttpCacheConfig;
    fn update_config(&self, config: HttpCacheConfig);
    fn clear(&self);
    fn is_request_cacheable(&self, method: &str, url: &str, request_headers: &[u8]) -> bool;
    fn lookup(&self, key: &str) -> CacheLookup;
    fn store(&self, key: &str, url: &str, raw_response: &[u8]) -> bool;
    fn refresh_not_modified(&self, key: &str, url: &str) -> Option<CachedHttpResponse>;
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DebugLogFileInfo {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub compressed: bool,
    pub modified_epoch_secs: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DebugLogConfigSummary {
    pub enabled: bool,
    pub directory: String,
    pub max_file_bytes: u64,
    pub retention_secs: u64,
}

pub trait DebugLogArchivePort: Send + Sync {
    fn append_entry(&self, entry: &RequestLogEntry);
    fn list_files(&self) -> Vec<DebugLogFileInfo>;
    fn prune_expired(&self) -> usize;
    fn config_summary(&self) -> DebugLogConfigSummary;
    fn clear_all(&self) {}
}

#[derive(Debug, Default)]
pub struct NoopDebugLogArchive;

impl DebugLogArchivePort for NoopDebugLogArchive {
    fn append_entry(&self, _entry: &RequestLogEntry) {}

    fn list_files(&self) -> Vec<DebugLogFileInfo> {
        Vec::new()
    }

    fn prune_expired(&self) -> usize {
        0
    }

    fn config_summary(&self) -> DebugLogConfigSummary {
        DebugLogConfigSummary {
            enabled: false,
            directory: String::new(),
            max_file_bytes: 0,
            retention_secs: 0,
        }
    }
}
