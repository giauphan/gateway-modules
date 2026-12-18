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
    fn save_default_route(&self, _route: &DefaultRoute) -> Result<(), String> {
        Ok(())
    }

    /// Loads persisted HTTP response cache configuration.
    fn load_cache_config(&self) -> HttpCacheConfig {
        HttpCacheConfig::default()
    }

    /// Persists HTTP response cache configuration.
    fn save_cache_config(&self, _config: &HttpCacheConfig) -> Result<(), String> {
        Ok(())
    }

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
    /// Adds or updates an upstream proxy in the pool.
    fn add_proxy(&self, proxy: UpstreamProxy) -> Result<String, String>;

    /// Adds or updates multiple upstream proxies in a single persistence batch.
    fn add_proxies_batch(&self, proxies: Vec<UpstreamProxy>) -> Result<Vec<String>, String> {
        let mut ids = Vec::with_capacity(proxies.len());
        for proxy in proxies {
            ids.push(self.add_proxy(proxy)?);
        }
        Ok(ids)
    }

    /// Replaces the active proxy pool with a new set of proxies.
    fn replace_proxies(&self, proxies: Vec<UpstreamProxy>) -> Result<(), String>;

    /// Removes an upstream proxy from the pool by ID.
    fn remove_proxy(&self, id: &str) -> Result<(), String>;

    /// Removes multiple upstream proxies by ID in a single atomic batch.
    fn remove_proxies_batch(&self, ids: &[String]) -> Result<Vec<String>, String>;

    /// Updates editable fields on an existing registered upstream proxy record.
    fn update_proxy(&self, patch: UpstreamProxyUpdate) -> Result<UpstreamProxy, String> {
        let _ = patch;
        Err("Proxy editing is not implemented for this pool adapter".to_string())
    }

    /// Updates editable fields across multiple registered upstream proxy records in one atomic batch.
    fn update_proxies_batch(
        &self,
        ids: &[String],
        template_patch: &UpstreamProxyUpdate,
    ) -> Result<Vec<UpstreamProxy>, String> {
        let _ = (ids, template_patch);
        Err("Batch proxy editing is not implemented for this pool adapter".to_string())
    }

    /// Applies heterogeneous per-record updates (e.g. different passwords/fields per ID) in one atomic batch.
    fn apply_proxy_updates_batch(
        &self,
        patches: &[UpstreamProxyUpdate],
    ) -> Result<Vec<UpstreamProxy>, String> {
        let _ = patches;
        Err("Per-record batch proxy editing is not implemented for this pool adapter".to_string())
    }

    /// Lists all registered upstream proxies with their health status.
    fn list_proxies(&self) -> Vec<UpstreamProxy>;

    /// Fast O(1) check indicating whether at least one upstream proxy is configured.
    fn has_proxies(&self) -> bool {
        !self.list_proxies().is_empty()
    }

    /// Resolves the configured pool name for a given proxy ID without cloning the full pool.
    fn find_proxy_pool(&self, id: &str) -> Option<String> {
        self.list_proxies()
            .into_iter()
            .find(|p| p.id == id || id.starts_with(&format!("{}:", p.host)))
            .and_then(|p| p.pool_name)
    }

    /// Selects an upstream proxy from the pool based on criteria (Round-Robin, Sticky, Country, Tag).
    fn select_proxy(&self, query: &ProxySelectionQuery) -> Option<UpstreamProxy>;

    /// Returns a fallback proxy if the primary proxy fails.
    fn select_fallback(
        &self,
        failed_id: &str,
        query: &ProxySelectionQuery,
    ) -> Option<UpstreamProxy>;

    /// Records the success or failure outcome of forwarding through a proxy.
    fn record_proxy_result(&self, id: &str, success: bool);

    /// Records a proxy failure along with a human-readable diagnostic reason.
    fn record_proxy_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        let _ = reason;
        self.record_proxy_result(id, false);
    }

    /// Immediately quarantines a proxy after a hard authentication/quota failure (e.g. HTTP 407).
    fn record_proxy_auth_failure(&self, id: &str) {
        for _ in 0..3 {
            self.record_proxy_result(id, false);
        }
    }

    /// Immediately quarantines a proxy after HTTP 407 with a diagnostic reason.
    fn record_proxy_auth_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        let _ = reason;
        self.record_proxy_auth_failure(id);
    }

    /// Places a proxy into temporary rate-limit/anti-bot cooldown (e.g. HTTP 429/403).
    fn record_proxy_rate_limit_cooldown(&self, id: &str, status_code: u16, reason: Option<&str>) {
        let _ = status_code;
        self.record_proxy_failure_with_reason(id, reason);
    }

    /// Isolates a client-reported failure to `(client_ip, provider)` so other client IPs—and even
    /// the same client IP requesting for a different provider—can still round-robin this proxy.
    fn record_proxy_client_failure(
        &self,
        _id: &str,
        _client_ip: &str,
        _provider: Option<&str>,
        _reason: Option<&str>,
    ) {
    }

    /// Clears any per-`(client_ip, provider)` block for the given proxy ID.
    fn clear_proxy_client_failure(&self, _id: &str, _client_ip: &str, _provider: Option<&str>) {}

    /// Records per-host health for a multi-host group proxy so unhealthy/407 hosts
    /// are excluded from group round-robin and sticky selection.
    /// Each tuple is `(host, healthy, ttl_secs)`.
    fn record_group_host_health(&self, _group_id: &str, _outcomes: &[(String, bool, u64)]) {}

    /// Returns `true` if the proxy is currently isolated/blocked for `(client_ip, provider)`.
    fn is_proxy_blocked_for_client(
        &self,
        _id: &str,
        _client_ip: &str,
        _provider: Option<&str>,
    ) -> bool {
        false
    }

    /// Records a per-provider success/failure outcome for clean-proxy distribution scoring.
    fn record_provider_proxy_outcome(&self, _id: &str, _provider: &str, _success: bool) {}

    /// Places a proxy into a 60s cooldown scoped strictly to `provider` (other providers unaffected).
    fn record_provider_rate_limit_cooldown(&self, _id: &str, _provider: &str) {}

    /// Resolves the most recently active provider for `(client_ip, session_id)` within
    /// the short CAPTCHA inheritance window (30s) so shared CAPTCHA hosts keep the same Exit IP.
    fn resolve_active_lease_provider(
        &self,
        _client_ip: Option<&str>,
        _session_id: Option<&str>,
    ) -> Option<String> {
        None
    }

    /// Invalidates any short-TTL active lease for `(client_ip, session_id, provider)` so the
    /// next failover attempt immediately selects a fresh clean IP.
    fn invalidate_client_provider_lease(
        &self,
        _client_ip: Option<&str>,
        _session_id: Option<&str>,
        _provider: &str,
    ) {
    }

    /// Returns the configured client IP/CIDR allowlist for the inbound proxy listener.
    fn get_client_ip_allowlist(&self) -> Vec<String> {
        Vec::new()
    }

    /// Persists the client IP/CIDR allowlist for the inbound proxy listener.
    fn set_client_ip_allowlist(&self, _entries: Vec<String>) -> Result<(), String> {
        Ok(())
    }

    /// Sets an in-memory runtime client IP allowlist override (e.g. from env var).
    fn set_runtime_client_ip_allowlist(&self, _entries: Vec<String>) {}

    /// Returns the fixed list of providers allowed to use RESI (residential) proxies (`[]` = allow all).
    fn get_resi_allowed_providers(&self) -> Vec<String> {
        Vec::new()
    }

    /// Persists the fixed list of providers allowed to use RESI (residential) proxies (`[]` = allow all).
    fn set_resi_allowed_providers(&self, _entries: Vec<String>) -> Result<(), String> {
        Ok(())
    }

    /// Sets an in-memory runtime override for RESI-allowed providers (e.g. from env var or `config.json`).
    fn set_runtime_resi_allowed_providers(&self, _entries: Vec<String>) {}

    /// Returns the configured maximum concurrent connections per upstream proxy (`0` = unlimited).
    fn get_max_concurrent_per_proxy(&self) -> usize {
        0
    }

    /// Persists the maximum concurrent connections per upstream proxy (`0` = unlimited).
    fn set_max_concurrent_per_proxy(&self, _limit: usize) -> Result<(), String> {
        Ok(())
    }

    /// Sets an in-memory runtime max-concurrent-per-proxy override (e.g. from env var).
    fn set_runtime_max_concurrent_per_proxy(&self, _limit: usize) {}

    /// Attempts to acquire an active connection slot for the given upstream proxy ID.
    fn try_acquire_proxy_slot(&self, _id: &str) -> bool {
        true
    }

    /// Releases an active connection slot for the given upstream proxy ID.
    fn release_proxy_slot(&self, _id: &str) {}

    /// Returns the current number of active in-flight connections for the given upstream proxy ID.
    fn active_proxy_connections(&self, _id: &str) -> usize {
        0
    }

    /// Updates the rotation strategy (e.g. round_robin, random, sticky_session, lowest_failures).
    fn set_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String>;

    /// Reloads persisted proxies and counters from backing storage when idle.
    fn reload_from_storage(&self) {}

    /// Periodically synchronizes strategy, pool membership, and config from storage if stale.
    fn sync_from_storage_if_due(&self) {}

    /// Returns the current rotation strategy.
    fn get_strategy(&self) -> ProxyRotationStrategy;

    /// Enables batched non-blocking health/cursor persistence for long-lived proxy daemons.
    fn enable_daemon_batching(&self) {}

    /// Returns the active local proxy listener port (`0` means explicitly disabled).
    fn get_proxy_listener_port(&self) -> u16 {
        3128
    }

    /// Persists the local proxy listener port (`0` disables auto-start).
    fn set_proxy_listener_port(&self, _port: u16) -> Result<(), String> {
        Ok(())
    }

    /// Updates only the in-memory runtime listener port (used by CLI/env/config.json overrides).
    fn set_runtime_proxy_listener_port(&self, _port: u16) {}

    /// Returns auto-detected public IPv4 of this host when behind Cloudflare/reverse proxy.
    fn get_detected_public_ip(&self) -> Option<String> {
        None
    }

    /// Stores auto-detected public IPv4 of this host cleanly in memory.
    fn set_detected_public_ip(&self, _ip: String) {}

    /// Returns the configured inbound module proxy authentication password, if enabled.
    fn get_proxy_auth_password(&self) -> Option<String> {
        None
    }

    /// Persists the inbound module proxy authentication password (`None` or empty disables auth).
    fn set_proxy_auth_password(&self, _password: Option<String>) -> Result<(), String> {
        Ok(())
    }

    /// Sets an in-memory runtime password override (e.g. from `PROXY_GUARD_PROXY_PASSWORD` env).
    fn set_runtime_proxy_auth_password(&self, _password: Option<String>) {}

    /// Restores all quarantined or failing proxies back to healthy status.
    fn restore_unhealthy_proxies(&self) -> Result<usize, String> {
        Ok(0)
    }

    /// Records an application-layer anti-bot / reputation feedback signal (`CleanOk`, `Captcha`, `Http429`, etc.)
    /// for `(id, provider)` and returns the updated `CleanScore` (`0..=100`).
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

    /// Computes the live `CleanScore` (`0..=100`) of a proxy for an optional target provider.
    fn compute_proxy_clean_score(&self, proxy: &UpstreamProxy, _provider: Option<&str>) -> u8 {
        proxy.base_clean_score()
    }

    /// Caches a verified Exit IP for `(proxy_id, session_token)` (default TTL 15 min) to avoid
    /// redundant external GeoIP lookups on sticky sessions (`LEAK-4`).
    fn cache_proxy_exit_ip(
        &self,
        _proxy_id: &str,
        _session_token: Option<&str>,
        _exit_ip: &str,
        _ttl_secs: Option<u64>,
    ) {
    }

    /// Returns a non-expired cached Exit IP for `(proxy_id, session_token)` when available.
    fn get_cached_proxy_exit_ip(
        &self,
        _proxy_id: &str,
        _session_token: Option<&str>,
    ) -> Option<String> {
        None
    }

    /// Returns any non-expired cached Exit IP for `proxy_id` across sticky sessions,
    /// used exclusively for zero-byte passive health reporting (`POST /proxies/test-all`).
    fn get_any_live_exit_ip_for_proxy(&self, _proxy_id: &str) -> Option<String> {
        None
    }

    /// Invalidates a cached Exit IP for `(proxy_id, session_token)` (or all sessions if `None`).
    fn invalidate_proxy_exit_ip(&self, _proxy_id: &str, _session_token: Option<&str>) {}

    /// Records a live upstream dial/handshake RTT (`rtt_us`) into the Peak-EWMA & Gradient2 engine.
    fn record_proxy_latency_us(&self, _id: &str, _rtt_us: u64, _ok: bool) {}

    /// Recommended Happy-Eyeballs hedge delay (`ms`) derived from `Peak-EWMA` for `proxy`.
    fn recommended_hedge_delay_ms(&self, _proxy: &UpstreamProxy) -> u64 {
        600
    }

    /// Active Netflix `Gradient2` soft concurrency ceiling for `proxy`.
    fn adaptive_concurrency_limit(&self, _proxy: &UpstreamProxy) -> usize {
        16
    }

    /// Returns `true` when `proxy` is the sole rotating-session gateway matching `query`
    /// (so transient exit-peer drops should rotate session tokens rather than poisoning the gateway ID).
    fn is_single_rotating_session_gateway(
        &self,
        _proxy: &UpstreamProxy,
        _query: &ProxySelectionQuery,
    ) -> bool {
        false
    }

    /// Flushes any buffered daemon health, provider health, and Bandit/EWMA snapshots to storage.
    fn flush_pool_state(&self) {}
}

/// Outward Port: Storage abstraction for upstream proxy pool persistence.
pub trait ProxyPoolStoragePort: Send + Sync {
    /// Loads configured upstream proxies from storage.
    fn load_proxies(&self) -> Vec<UpstreamProxy>;

    /// Persists upstream proxies to storage (durable config update).
    fn save_proxies(&self, proxies: &[UpstreamProxy]) -> Result<(), String>;

    /// Persists a single new or updated proxy record without rewriting the entire pool.
    fn upsert_proxy(
        &self,
        _proxy: &UpstreamProxy,
        all_proxies: &[UpstreamProxy],
    ) -> Result<(), String> {
        self.save_proxies(all_proxies)
    }

    /// Deletes a single proxy record by ID without rewriting the entire pool.
    fn delete_proxy(&self, _id: &str, remaining_proxies: &[UpstreamProxy]) -> Result<(), String> {
        self.save_proxies(remaining_proxies)
    }

    /// Persists high-frequency proxy health counters without forced `fsync` stalls.
    fn save_proxy_health(&self, proxies: &[UpstreamProxy]) -> Result<(), String> {
        self.save_proxies(proxies)
    }

    /// Loads persisted round-robin cursor index (defaults to 0).
    fn load_rr_counter(&self) -> usize {
        0
    }

    /// Persists round-robin cursor index so rotation works across process restarts.
    fn save_rr_counter(&self, _counter: usize) -> Result<(), String> {
        Ok(())
    }

    /// Loads persisted rotation strategy, if explicitly configured.
    fn load_strategy(&self) -> Option<ProxyRotationStrategy> {
        None
    }

    /// Persists the active rotation strategy across restarts and sibling processes.
    fn save_strategy(&self, _strategy: ProxyRotationStrategy) -> Result<(), String> {
        Ok(())
    }

    /// Loads persisted local proxy listener port (`Some(0)` disables listener).
    fn load_proxy_listener_port(&self) -> Option<u16> {
        None
    }

    /// Persists the local proxy listener port across restarts.
    fn save_proxy_listener_port(&self, _port: u16) -> Result<(), String> {
        Ok(())
    }

    /// Loads persisted inbound proxy authentication password, if set.
    fn load_proxy_auth_password(&self) -> Option<String> {
        None
    }

    /// Persists inbound proxy authentication password (`None` disables auth).
    fn save_proxy_auth_password(&self, _password: Option<&str>) -> Result<(), String> {
        Ok(())
    }

    /// Loads monotonic counter incremented whenever another process resets proxy health counters.
    fn load_health_reset_seq(&self) -> u64 {
        0
    }

    /// Increments and persists the health reset sequence number across sibling processes.
    fn bump_health_reset_seq(&self) -> Result<u64, String> {
        Ok(0)
    }

    /// Loads persisted client IP/CIDR allowlist entries.
    fn load_client_ip_allowlist(&self) -> Vec<String> {
        Vec::new()
    }

    /// Persists client IP/CIDR allowlist entries.
    fn save_client_ip_allowlist(&self, _entries: &[String]) -> Result<(), String> {
        Ok(())
    }

    /// Loads persisted fixed providers allowed to use RESI (residential) proxies.
    fn load_resi_allowed_providers(&self) -> Vec<String> {
        Vec::new()
    }

    /// Persists fixed providers allowed to use RESI (residential) proxies.
    fn save_resi_allowed_providers(&self, _entries: &[String]) -> Result<(), String> {
        Ok(())
    }

    /// Loads persisted max concurrent connections per upstream proxy (`Some(0)` = unlimited).
    fn load_max_concurrent_per_proxy(&self) -> Option<usize> {
        None
    }

    /// Persists max concurrent connections per upstream proxy (`0` = unlimited).
    fn save_max_concurrent_per_proxy(&self, _limit: usize) -> Result<(), String> {
        Ok(())
    }

    /// Loads persisted per-`(proxy_id, provider)` health and LRU lease state.
    fn load_provider_health(&self) -> Vec<ProviderHealthRecord> {
        Vec::new()
    }

    /// Persists per-`(proxy_id, provider)` health and LRU lease state.
    fn save_provider_health(&self, _records: &[ProviderHealthRecord]) -> Result<(), String> {
        Ok(())
    }

    /// Clears all persisted per-provider cooldowns and failure counts (used by restore-all).
    fn clear_provider_cooldowns(&self) -> Result<(), String> {
        Ok(())
    }

    /// Loads persisted cross-process `BanditEwmaEngine` snapshot from SQLite WAL settings.
    fn load_bandit_ewma_snapshot(&self) -> Option<BanditEwmaSnapshot> {
        None
    }

    /// Persists cross-process `BanditEwmaEngine` snapshot into SQLite WAL settings.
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
