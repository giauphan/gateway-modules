//! Inbound and Outbound Port Trait Definitions.
//!
//! Clean Architecture: Application Layer Boundary Abstractions.
//! Ensures high-level business logic is decoupled from transport, frameworks, and storage.

use crate::domain::{
    BanditEwmaSnapshot, DefaultRoute, FilterDecision, FlowMetrics, FlowOptimizationResult,
    FlowRequestDto, MetricsCheckpoint, ProviderHealthRecord, ProxyReportMetrics,
    ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, Rule, RuleCategory, UpstreamProxy,
    UpstreamProxyUpdate,
};
use crate::http_cache::{CacheLookup, CachedHttpResponse, HttpCacheConfig};

/// Inbound Port: Application operations for analyzing and optimizing traffic flows.
pub trait FlowOptimizerPort: Send + Sync {
    /// Evaluates a single URL and returns the filter decision.
    fn evaluate_url(&self, url: &str, method: &str, resource_type: Option<&str>) -> FilterDecision;

    /// Evaluates a batch of requests (e.g. from HAR or browser logs) and calculates savings.
    fn optimize_flow(&self, requests: &[FlowRequestDto]) -> FlowOptimizationResult;

    /// Generates production-ready browser automation interceptor code.
    fn generate_client_script(&self, target: &str) -> Result<String, String>;
}

/// Inbound Port: Managing filtering rules and whitelist.
pub trait RuleManagementPort: Send + Sync {
    /// Returns all currently registered rules.
    fn get_rules(&self) -> Vec<Rule>;

    /// Enables or disables all rules belonging to a category.
    fn toggle_category(&self, category: RuleCategory, enabled: bool) -> Result<(), String>;

    /// Adds a domain to the whitelist.
    fn add_whitelist_domain(&self, domain: &str) -> Result<(), String>;

    /// Adds a domain to the custom blocked list.
    fn add_blocked_domain(&self, domain: &str, name: Option<&str>) -> Result<(), String>;

    /// Adds a domain to the custom direct-bypass (split-routing) list (0 GB paid proxy).
    fn add_direct_bypass_domain(&self, domain: &str, name: Option<&str>) -> Result<(), String>;

    /// Adds a domain split-routing rule directing traffic to a specific named upstream proxy pool.
    fn add_pool_route_domain(
        &self,
        domain: &str,
        pool: &str,
        name: Option<&str>,
    ) -> Result<(), String>;

    /// Sets the default fallback route when no rule matches.
    fn set_default_route(&self, route: DefaultRoute) -> Result<(), String>;

    /// Returns the currently active default fallback route.
    fn get_default_route(&self) -> DefaultRoute;

    /// Returns all explicitly whitelisted domains.
    fn get_whitelist(&self) -> Vec<String> {
        Vec::new()
    }

    /// Removes a domain from the whitelist.
    fn remove_whitelist_domain(&self, _domain: &str) -> Result<bool, String> {
        Ok(false)
    }

    /// Removes a custom rule by ID.
    fn remove_rule(&self, _id: &str) -> Result<bool, String> {
        Ok(false)
    }

    /// Enables or disables a single rule by ID.
    fn toggle_rule(&self, _id: &str, _enabled: bool) -> Result<bool, String> {
        Ok(false)
    }
}

/// Inbound Port: Tracking and querying bandwidth and cost savings.
pub trait MetricsPort: Send + Sync {
    /// Records a decision into the cumulative metrics.
    fn record_decision(&self, decision: &FilterDecision, actual_bytes: Option<u64>);

    /// Returns the current cumulative metrics.
    fn get_metrics(&self) -> FlowMetrics;

    /// Updates the cost rate per GB in USD.
    fn set_cost_per_gb(&self, rate: f64) -> Result<(), String>;

    /// Resets metrics to zero.
    fn reset_metrics(&self);

    /// Appends an intercepted request to the live audit log buffer.
    fn log_request(&self, entry: RequestLogEntry);

    /// Returns recent intercepted request logs up to `limit`.
    fn get_request_logs(&self, limit: usize) -> Vec<RequestLogEntry>;

    /// Clears the request log buffer.
    fn clear_request_logs(&self);

    /// Records actual metered wire bytes transferred for a pool (or `"direct"`).
    fn record_upstream_transfer(&self, pool_key: &str, bytes_tx: u64, bytes_rx: u64);

    /// Attributes metered RESI wire bytes to a destination host for top-consumer analysis.
    fn record_resi_host_transfer(&self, _host_port: &str, _bytes_tx: u64, _bytes_rx: u64) {}

    /// Records a safe HTTP response cache hit and bytes saved.
    fn record_cache_hit(&self, bytes_saved: u64);

    /// Records an aborted heavy/video stream terminated by `TunnelBudgetPolicy` or Layer-2 MIME Guard.
    fn record_aborted_heavy_stream(&self, _estimated_saved_bytes: u64) {}

    /// Records a safe HTTP response cache miss.
    fn record_cache_miss(&self);

    /// Records completion telemetry and pool activity reported by `POST /proxies/report`.
    fn record_proxy_report_metrics(&self, _report: &ProxyReportMetrics) {}
}

/// Outward Port: Storage abstraction for persisting and loading rules and configuration.
pub trait RuleRepositoryPort: Send + Sync {
    /// Loads persisted rules, falling back to builtins.
    fn load_rules(&self) -> Vec<Rule>;

    /// Persists rules to storage.
    fn save_rules(&self, rules: &[Rule]) -> Result<(), String>;

    /// Loads whitelist domains.
    fn load_whitelist(&self) -> Vec<String>;

    /// Persists whitelist domains.
    fn save_whitelist(&self, whitelist: &[String]) -> Result<(), String>;

    /// Loads persisted default fallback route (defaults to `ForwardUpstream`).
    fn load_default_route(&self) -> DefaultRoute {
        DefaultRoute::ForwardUpstream
    }

    /// Persists default fallback route.
    fn save_default_route(&self, _route: &DefaultRoute) -> Result<(), String>;
    /// Loads persisted HTTP response cache configuration.
    fn load_cache_config(&self) -> HttpCacheConfig {
        HttpCacheConfig::default()
    }

    /// Persists HTTP response cache configuration.
    fn save_cache_config(&self, _config: &HttpCacheConfig) -> Result<(), String>;

    /// Loads IDs of built-in rules explicitly deleted by the user so they are not re-inserted.
    fn load_tombstoned_builtin_rules(&self) -> Vec<String> {
        Vec::new()
    }

    /// Persists IDs of built-in rules explicitly deleted by the user.
    fn save_tombstoned_builtin_rules(&self, _ids: &[String]) -> Result<(), String> {
        Ok(())
    }

    /// Optional `(rules_epoch, cache_epoch)` monotonicity tokens for zero-copy reload skipping.
    fn state_epochs(&self) -> Option<(u64, u64)> {
        None
    }
}

/// Outward Port: Storage abstraction for cumulative metrics and recent request audit logs.
pub trait MetricsStoragePort: Send + Sync {
    /// Loads metrics from storage.
    fn load_metrics(&self) -> FlowMetrics;

    /// Persists metrics to storage.
    fn save_metrics(&self, metrics: &FlowMetrics) -> Result<(), String>;

    /// Atomically merges a positive counter `delta` onto the latest persisted metrics and returns
    /// the merged snapshot so concurrent OS processes (`:3128` daemon vs `:20129` HTTP worker)
    /// never overwrite each other's counters.
    fn merge_metrics_delta(&self, delta: &FlowMetrics) -> Result<FlowMetrics, String> {
        let mut base = self
            .reload_metrics_from_disk()
            .unwrap_or_else(|| self.load_metrics());
        base.add_delta(delta);
        self.save_metrics(&base)?;
        Ok(base)
    }

    /// Loads persisted recent request audit logs (up to 100 entries).
    fn load_request_logs(&self) -> Vec<RequestLogEntry> {
        Vec::new()
    }

    /// Persists recent request audit logs to storage.
    fn save_request_logs(&self, _logs: &[RequestLogEntry]) -> Result<(), String> {
        Ok(())
    }

    /// Reloads metrics directly from disk when backed by persistent file storage.
    /// Returns `None` for in-memory adapters or when no persisted file exists yet.
    fn reload_metrics_from_disk(&self) -> Option<FlowMetrics> {
        None
    }

    /// Reloads request logs directly from disk when backed by persistent file storage.
    /// Returns `None` for in-memory adapters or when no persisted file exists yet.
    fn reload_request_logs_from_disk(&self) -> Option<Vec<RequestLogEntry>> {
        None
    }

    /// Loads the persisted non-destructive baseline metrics checkpoint, if set.
    fn load_metrics_checkpoint(&self) -> Option<MetricsCheckpoint> {
        None
    }

    /// Persists or clears (`None`) the non-destructive baseline metrics checkpoint.
    fn save_metrics_checkpoint(
        &self,
        _checkpoint: Option<&MetricsCheckpoint>,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Human-readable storage backend label shown in UI diagnostics.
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

/// Metadata for a single active or zipped debug log cache file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DebugLogFileInfo {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub compressed: bool,
    pub modified_epoch_secs: u64,
}

/// Active configuration summary for the file-backed debug log cache.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DebugLogConfigSummary {
    pub enabled: bool,
    pub directory: String,
    pub max_file_bytes: u64,
    pub retention_secs: u64,
}

/// Outward Port: File-backed debug log cache with size-based ZIP rotation and TTL pruning.
pub trait DebugLogArchivePort: Send + Sync {
    fn append_entry(&self, entry: &RequestLogEntry);
    fn list_files(&self) -> Vec<DebugLogFileInfo>;
    fn prune_expired(&self) -> usize;
    fn config_summary(&self) -> DebugLogConfigSummary;
    fn clear_all(&self) {}
}

/// Default no-op debug log archive used when file logging is disabled (e.g. unit tests).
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
