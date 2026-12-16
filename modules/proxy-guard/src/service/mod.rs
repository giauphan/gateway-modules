//! Application Orchestrator Service.
//!
//! Clean Architecture: Application Layer (Use Cases).
//! Orchestrates the domain rules engine, metrics recording, HTTP cache port, and storage ports.

pub mod circuit_breaker;
mod management;
mod pool_delegate;
pub mod quota;
mod report_dedup;
mod telemetry;

pub use circuit_breaker::{Provider403CircuitBreaker, MAX_CONSECUTIVE_403_BEFORE_FAIL_FAST};
pub use quota::SlidingQuotaBucket;

use crate::domain::{
    DefaultRoute, FilterDecision, FlowMetrics, FlowOptimizationResult, FlowRequestDto,
    ProxyReportMetrics, RequestLogEntry, RuleAction,
};
use crate::http_cache::{HttpCacheConfig, HttpResponseCache};
use crate::ports::{
    DebugLogArchivePort, DebugLogConfigSummary, DebugLogFileInfo, FlowOptimizerPort, HttpCachePort,
    MetricsPort, MetricsStoragePort, NoopDebugLogArchive, ProxyPoolManagementPort,
    RuleRepositoryPort,
};
use crate::rules_engine::RulesEngine;
use crate::script_generator::ScriptGenerator;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

const DEFAULT_METRICS_FLUSH_BATCH_THRESHOLD: u64 = 1;
const DEFAULT_METRICS_FLUSH_INTERVAL_MS: u64 = 1_000;
const DAEMON_METRICS_FLUSH_BATCH_THRESHOLD: u64 = 16;
const DAEMON_METRICS_FLUSH_INTERVAL_MS: u64 = 500;
const DAEMON_LOGS_FLUSH_BATCH_THRESHOLD: u64 = 8;

fn current_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct ProxyGuardService {
    pub(super) rule_repo: Arc<dyn RuleRepositoryPort>,
    pub(super) metrics_repo: Arc<dyn MetricsStoragePort>,
    pub(super) proxy_pool: Arc<dyn ProxyPoolManagementPort>,
    pub(super) cost_per_gb_usd: RwLock<f64>,
    pub(super) default_route: RwLock<DefaultRoute>,
    pub(super) cached_engine: RwLock<RulesEngine>,
    pub(super) cached_metrics: RwLock<FlowMetrics>,
    pub(super) dirty_metrics_count: AtomicU64,
    metrics_batch_threshold: AtomicU64,
    metrics_flush_interval_ms: AtomicU64,
    last_metrics_flush: Mutex<Instant>,
    pub(super) request_logs: RwLock<VecDeque<RequestLogEntry>>,
    pub(super) dirty_logs_count: AtomicU64,
    pub(super) logs_batch_threshold: AtomicU64,
    pub(super) last_logs_flush: Mutex<Instant>,
    http_cache: Arc<dyn HttpCachePort>,
    pub(super) debug_log_archive: Arc<dyn DebugLogArchivePort>,
    pub(super) rule_edit_lock: Mutex<()>,
    pub(super) metrics_lock: Mutex<()>,
    pub(super) logs_persist_lock: Mutex<()>,
    last_rules_epoch: AtomicU64,
    last_cache_epoch: AtomicU64,
    last_daemon_rules_sync_secs: AtomicU64,
    next_req_seq: AtomicU64,
    resi_session_quotas: Mutex<std::collections::HashMap<String, Arc<SlidingQuotaBucket>>>,
    resi_session_lifetime_budget_bytes: AtomicU64,
    resi_ip_quotas: Mutex<std::collections::HashMap<String, Arc<SlidingQuotaBucket>>>,
    session_report_watermarks: Mutex<std::collections::HashMap<String, (u64, ProxyReportMetrics)>>,
    family_report_watermarks:
        Mutex<std::collections::HashMap<String, Vec<(u64, ProxyReportMetrics)>>>,
    recent_report_signatures: Mutex<std::collections::HashMap<String, u64>>,
    consecutive_403_by_provider: Provider403CircuitBreaker,
}

impl ProxyGuardService {
    pub fn new(
        rule_repo: Arc<dyn RuleRepositoryPort>,
        metrics_repo: Arc<dyn MetricsStoragePort>,
        proxy_pool: Arc<dyn ProxyPoolManagementPort>,
        cost_per_gb_usd: f64,
    ) -> Self {
        let initial_cache_cfg = rule_repo.load_cache_config();
        let default_cache = Arc::new(HttpResponseCache::new(initial_cache_cfg));
        Self::with_http_cache(
            rule_repo,
            metrics_repo,
            proxy_pool,
            default_cache,
            cost_per_gb_usd,
        )
    }

    /// Dependency-injection constructor allowing a custom `HttpCachePort` implementation.
    pub fn with_http_cache(
        rule_repo: Arc<dyn RuleRepositoryPort>,
        metrics_repo: Arc<dyn MetricsStoragePort>,
        proxy_pool: Arc<dyn ProxyPoolManagementPort>,
        http_cache: Arc<dyn HttpCachePort>,
        cost_per_gb_usd: f64,
    ) -> Self {
        let rules = rule_repo.load_rules();
        let whitelist = rule_repo.load_whitelist();
        let default_route = rule_repo.load_default_route();
        let engine = RulesEngine::with_default_route(rules, whitelist, default_route.clone());
        let mut metrics = metrics_repo.load_metrics();
        metrics.cost_per_gb_usd = cost_per_gb_usd;
        let persisted_logs = metrics_repo.load_request_logs();
        let mut initial_logs = VecDeque::with_capacity(100);
        let skip = persisted_logs.len().saturating_sub(100);
        for entry in persisted_logs.into_iter().skip(skip) {
            initial_logs.push_back(entry);
        }

        let (init_rules_epoch, init_cache_epoch) = rule_repo.state_epochs().unwrap_or((0, 0));
        let initial_req_seq = metrics.total_requests;
        let default_interval = Duration::from_millis(DEFAULT_METRICS_FLUSH_INTERVAL_MS);
        Self {
            rule_repo,
            metrics_repo,
            proxy_pool,
            cost_per_gb_usd: RwLock::new(cost_per_gb_usd),
            default_route: RwLock::new(default_route),
            cached_engine: RwLock::new(engine),
            cached_metrics: RwLock::new(metrics),
            dirty_metrics_count: AtomicU64::new(0),
            metrics_batch_threshold: AtomicU64::new(DEFAULT_METRICS_FLUSH_BATCH_THRESHOLD),
            metrics_flush_interval_ms: AtomicU64::new(DEFAULT_METRICS_FLUSH_INTERVAL_MS),
            last_metrics_flush: Mutex::new(
                Instant::now()
                    .checked_sub(default_interval)
                    .unwrap_or_else(Instant::now),
            ),
            request_logs: RwLock::new(initial_logs),
            dirty_logs_count: AtomicU64::new(0),
            logs_batch_threshold: AtomicU64::new(DEFAULT_METRICS_FLUSH_BATCH_THRESHOLD),
            last_logs_flush: Mutex::new(
                Instant::now()
                    .checked_sub(default_interval)
                    .unwrap_or_else(Instant::now),
            ),
            http_cache,
            debug_log_archive: Arc::new(NoopDebugLogArchive),
            rule_edit_lock: Mutex::new(()),
            metrics_lock: Mutex::new(()),
            logs_persist_lock: Mutex::new(()),
            last_rules_epoch: AtomicU64::new(init_rules_epoch),
            last_cache_epoch: AtomicU64::new(init_cache_epoch),
            last_daemon_rules_sync_secs: AtomicU64::new(current_epoch_secs()),
            next_req_seq: AtomicU64::new(initial_req_seq),
            resi_session_quotas: Mutex::new(std::collections::HashMap::new()),
            resi_session_lifetime_budget_bytes: AtomicU64::new(
                quota::DEFAULT_RESI_SESSION_LIFETIME_BUDGET_BYTES,
            ),
            resi_ip_quotas: Mutex::new(std::collections::HashMap::new()),
            session_report_watermarks: Mutex::new(std::collections::HashMap::new()),
            family_report_watermarks: Mutex::new(std::collections::HashMap::new()),
            recent_report_signatures: Mutex::new(std::collections::HashMap::new()),
            consecutive_403_by_provider: Provider403CircuitBreaker::new(),
        }
    }

    /// Switches metrics, logs, and pool health persistence to batched daemon mode
    /// when serving high-concurrency HTTP/CONNECT traffic on `--proxy-port`.
    pub fn enable_daemon_batching(&self) {
        self.metrics_batch_threshold
            .store(DAEMON_METRICS_FLUSH_BATCH_THRESHOLD, Ordering::Relaxed);
        self.logs_batch_threshold
            .store(DAEMON_LOGS_FLUSH_BATCH_THRESHOLD, Ordering::Relaxed);
        self.metrics_flush_interval_ms
            .store(DAEMON_METRICS_FLUSH_INTERVAL_MS, Ordering::Relaxed);
        self.proxy_pool.enable_daemon_batching();
    }

    pub fn proxy_pool(&self) -> &Arc<dyn ProxyPoolManagementPort> {
        &self.proxy_pool
    }

    pub fn http_cache(&self) -> &Arc<dyn HttpCachePort> {
        &self.http_cache
    }

    /// Returns the active persistence backend label (e.g. `"SQLite (gateway.db)"`).
    pub fn storage_backend_label(&self) -> &'static str {
        self.metrics_repo.storage_backend_label()
    }

    pub fn configure_cache(&self, config: HttpCacheConfig) {
        self.http_cache.update_config(config.clone());
        if let Err(e) = self.rule_repo.save_cache_config(&config) {
            eprintln!("[proxy-guard] Warning: Failed to persist HTTP cache config: {e}");
        }
    }

    fn sync_rules_and_cache_from_storage(&self) {
        if let Some((rules_epoch, cache_epoch)) = self.rule_repo.state_epochs() {
            if cache_epoch != self.last_cache_epoch.load(Ordering::Acquire) {
                self.http_cache
                    .update_config(self.rule_repo.load_cache_config());
                self.last_cache_epoch.store(cache_epoch, Ordering::Release);
            }
            if rules_epoch != self.last_rules_epoch.load(Ordering::Acquire) {
                if let Ok(_guard) = self.rule_edit_lock.try_lock() {
                    let loaded_route = self.rule_repo.load_default_route();
                    if let Ok(mut route_lock) = self.default_route.write() {
                        *route_lock = loaded_route;
                    }
                    self.rebuild_engine_locked();
                    self.last_rules_epoch.store(rules_epoch, Ordering::Release);
                }
            }
        } else {
            self.http_cache
                .update_config(self.rule_repo.load_cache_config());
            if let Ok(_guard) = self.rule_edit_lock.try_lock() {
                let loaded_route = self.rule_repo.load_default_route();
                if let Ok(mut route_lock) = self.default_route.write() {
                    *route_lock = loaded_route;
                }
                self.rebuild_engine_locked();
            }
        }
    }

    /// Synchronizes pool strategy, upstream proxies, auth password, rules, and cache
    /// settings from backing storage at most once every 2 seconds for `:3128` daemon traffic.
    pub fn sync_proxy_daemon_state_if_due(&self) {
        self.proxy_pool.sync_from_storage_if_due();
        let now = current_epoch_secs();
        let last = self.last_daemon_rules_sync_secs.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 2
            && self
                .last_daemon_rules_sync_secs
                .compare_exchange(last, now, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
        {
            self.sync_rules_and_cache_from_storage();
        }
    }

    /// Reloads persisted metrics, logs, proxies, rules, and cache settings from storage
    /// so `/custom/proxy-guard/*` reflects live updates from sibling processes.
    pub fn reload_live_state(&self) {
        if self.dirty_metrics_count.load(Ordering::Relaxed) == 0 {
            if let Some(fresh_metrics) = self.metrics_repo.reload_metrics_from_disk() {
                if let Ok(mut lock) = self.cached_metrics.write() {
                    *lock = fresh_metrics;
                }
            }
        }
        if self.dirty_logs_count.load(Ordering::Relaxed) == 0 {
            if let Some(fresh_logs) = self.metrics_repo.reload_request_logs_from_disk() {
                if let Ok(mut lock) = self.request_logs.write() {
                    lock.clear();
                    let skip = fresh_logs.len().saturating_sub(100);
                    for entry in fresh_logs.into_iter().skip(skip) {
                        lock.push_back(entry);
                    }
                }
            }
        }
        self.proxy_pool.reload_from_storage();
        self.sync_rules_and_cache_from_storage();
        self.last_daemon_rules_sync_secs
            .store(current_epoch_secs(), Ordering::Relaxed);
    }

    pub(super) fn rebuild_engine_locked(&self) {
        let rules = self.rule_repo.load_rules();
        let whitelist = self.rule_repo.load_whitelist();
        let default_route = self
            .default_route
            .read()
            .map(|r| r.clone())
            .unwrap_or_default();
        let new_engine = RulesEngine::with_default_route(rules, whitelist, default_route);
        if let Ok(mut lock) = self.cached_engine.write() {
            *lock = new_engine;
        }
    }
}

pub fn current_utc_time_str() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let hours = (secs / 3600) % 24;
    let minutes = (secs / 60) % 60;
    let seconds = secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02} UTC")
}

impl ProxyGuardService {
    /// Returns the configured lifetime RESI byte budget for named `session_id` buckets (`0` = disabled).
    #[must_use]
    pub fn resi_session_lifetime_budget_bytes(&self) -> u64 {
        self.resi_session_lifetime_budget_bytes
            .load(Ordering::Relaxed)
    }

    /// Updates the lifetime RESI byte budget applied to newly created named `session_id` buckets.
    pub fn set_resi_session_lifetime_budget_bytes(&self, bytes: u64) {
        self.resi_session_lifetime_budget_bytes
            .store(bytes, Ordering::Relaxed);
        if let Ok(mut map) = self.resi_session_quotas.lock() {
            map.retain(|k, _| !k.starts_with("sid:"));
        }
    }

    /// Acquires a rolling 60s sliding-window 25 MiB bandwidth quota bucket for a RESI session/client.
    /// Named `session_id` buckets also enforce a lifetime byte ceiling (default 12 MiB, `R4-5`).
    pub fn resi_session_quota_bucket(
        &self,
        session_id: Option<&str>,
        client_ip: Option<&str>,
    ) -> Arc<SlidingQuotaBucket> {
        let named_session = session_id.map(str::trim).filter(|s| !s.is_empty());
        let (key, lifetime_limit, idle_ttl) = if let Some(s) = named_session {
            let cap = self.resi_session_lifetime_budget_bytes();
            let opt_cap = (cap > 0).then_some(cap);
            (
                format!("sid:{s}"),
                opt_cap,
                quota::RESI_NAMED_SESSION_IDLE_TTL_SECS,
            )
        } else {
            let fallback_key = client_ip
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|ip| format!("ip:{ip}"))
                .unwrap_or_else(|| "global:default".to_string());
            (fallback_key, None, quota::RESI_QUOTA_WINDOW_SECS as u64)
        };
        if let Ok(mut map) = self.resi_session_quotas.lock() {
            if map.len() >= 4096 && !map.contains_key(&key) {
                map.retain(|_, bucket| !bucket.is_idle());
                if map.len() >= 4096 {
                    crate::domain::evict_oldest_by_key(&mut map, 4096, |_, b| {
                        b.last_active_epoch_sec()
                    });
                }
            }
            let entry = map.entry(key).or_insert_with(|| {
                Arc::new(SlidingQuotaBucket::with_lifetime_limit(
                    quota::RESI_SESSION_QUOTA_BYTES,
                    lifetime_limit,
                    idle_ttl,
                ))
            });
            return Arc::clone(entry);
        }
        Arc::new(SlidingQuotaBucket::with_lifetime_limit(
            quota::RESI_SESSION_QUOTA_BYTES,
            lifetime_limit,
            idle_ttl,
        ))
    }

    /// Acquires a rolling 60s sliding-window 50 MiB per-IP ceiling bucket for RESI traffic
    /// so rotating `session_id` values cannot mint unbounded residential bandwidth quota.
    pub fn resi_ip_quota_bucket(&self, client_ip: Option<&str>) -> Option<Arc<SlidingQuotaBucket>> {
        let ip = client_ip.map(str::trim).filter(|s| !s.is_empty())?;
        let key = format!("ip:{ip}");
        if let Ok(mut map) = self.resi_ip_quotas.lock() {
            if map.len() >= 4096 && !map.contains_key(&key) {
                map.retain(|_, bucket| !bucket.is_idle());
                if map.len() >= 4096 {
                    crate::domain::evict_oldest_by_key(&mut map, 4096, |_, b| {
                        b.last_active_epoch_sec()
                    });
                }
            }
            let entry = map
                .entry(key)
                .or_insert_with(|| Arc::new(SlidingQuotaBucket::new(quota::RESI_IP_QUOTA_BYTES)));
            return Some(Arc::clone(entry));
        }
        Some(Arc::new(SlidingQuotaBucket::new(
            quota::RESI_IP_QUOTA_BYTES,
        )))
    }

    /// Records an HTTP 403 outcome for `(provider, caller_scope)` and returns
    /// `(consecutive_403_count, fail_fast_triggered)` (`LEAK-6`).
    pub fn record_provider_403(
        &self,
        provider: Option<&str>,
        caller_scope: Option<&str>,
        proxy_id: Option<&str>,
    ) -> (u32, bool) {
        self.consecutive_403_by_provider
            .record_403(provider, caller_scope, proxy_id)
    }

    /// Resets the consecutive HTTP 403 streak for `(provider, caller_scope)` on success.
    pub fn reset_provider_403(&self, provider: Option<&str>, caller_scope: Option<&str>) {
        self.consecutive_403_by_provider
            .record_success(provider, caller_scope);
    }

    /// Returns the active consecutive HTTP 403 count for `(provider, caller_scope)`.
    pub fn consecutive_403_for_provider(
        &self,
        provider: Option<&str>,
        caller_scope: Option<&str>,
    ) -> u32 {
        self.consecutive_403_by_provider
            .consecutive_count(provider, caller_scope)
    }

    /// Attaches a file-backed rotating/zipping debug log archive to this service.
    pub fn with_debug_log_archive(mut self, archive: Arc<dyn DebugLogArchivePort>) -> Self {
        self.debug_log_archive = archive;
        self
    }

    pub fn list_debug_log_files(&self) -> Vec<DebugLogFileInfo> {
        self.debug_log_archive.list_files()
    }

    pub fn debug_log_config(&self) -> DebugLogConfigSummary {
        self.debug_log_archive.config_summary()
    }

    pub fn prune_debug_logs(&self) -> usize {
        self.debug_log_archive.prune_expired()
    }

    /// Evaluates a live socket request (`:3128` HTTP / CONNECT / SOCKS5) where actual wire bytes
    /// will be metered via `record_upstream_transfer`, avoiding synthetic 10 KB placeholder estimates
    /// or double-counted `BypassDirect` savings.
    /// Evaluates rules for a live socket request without mutating metrics or logs yet,
    /// allowing pre-dial policy checks (`forbid_resi`, `CleanStrict` 503, `502` dial failure)
    /// to complete without inflating `forwarded_requests`.
    #[must_use]
    pub fn preview_url_decision(
        &self,
        url: &str,
        method: &str,
        resource_type: Option<&str>,
    ) -> FilterDecision {
        if let Ok(engine) = self.cached_engine.read() {
            engine.evaluate(url, method, resource_type)
        } else {
            RulesEngine::with_builtin_rules().evaluate(url, method, resource_type)
        }
    }

    /// Commits metrics and audit log for a previously previewed live socket decision.
    pub fn commit_live_proxy_decision(
        &self,
        decision: &FilterDecision,
        client_ip: Option<&str>,
        upstream_proxy: Option<String>,
    ) {
        let size_override = if decision.is_blocked() { None } else { Some(0) };
        self.record_decision(decision, size_override);
        self.append_decision_log(decision, client_ip, upstream_proxy);
    }

    /// Records a zero-byte blocked raw-IP `CONNECT` attempt lacking TLS SNI on a RESI route.
    pub fn record_raw_ip_resi_block(&self, url: &str, client_ip: Option<&str>) {
        let blocked = FilterDecision {
            url: url.to_string(),
            method: "CONNECT".to_string(),
            resource_type: crate::domain::ResourceType::Other,
            action: RuleAction::Block403,
            matched_rule_id: Some("resi-raw-ip-no-sni".to_string()),
            category: Some(crate::domain::RuleCategory::HeavyMedia),
            estimated_bytes_saved: 10_000,
            mock: None,
            reason: "Blocked unverified raw-IP CONNECT without TLS SNI on RESI pool".to_string(),
        };
        self.record_decision(&blocked, None);
        self.append_decision_log(&blocked, client_ip, None);
    }

    fn append_decision_log(
        &self,
        decision: &FilterDecision,
        client_ip: Option<&str>,
        upstream_proxy: Option<String>,
    ) {
        let host = crate::rules_engine::extract_host(&decision.url);
        let action_str = if decision.is_blocked() {
            match decision.action {
                RuleAction::Block204 => "Blocked (204)".to_string(),
                RuleAction::MockScript => "Mocked (JS Stub)".to_string(),
                RuleAction::MockPixel => "Mocked (1x1 Pixel)".to_string(),
                RuleAction::BlockEmptyJson => "Blocked (Empty JSON)".to_string(),
                RuleAction::Block403 => "Blocked (403)".to_string(),
                _ => "Blocked".to_string(),
            }
        } else {
            match decision.action {
                RuleAction::BypassDirect => "Bypassed (Direct)".to_string(),
                RuleAction::RoutePool(ref pool) => format!("Proxied (Pool: {pool})"),
                _ => "Forwarded (Upstream)".to_string(),
            }
        };
        let req_id = format!(
            "req_{}",
            self.next_req_seq.fetch_add(1, Ordering::Relaxed) + 1
        );
        self.log_request(RequestLogEntry {
            id: req_id,
            timestamp: current_utc_time_str(),
            method: decision.method.clone(),
            url: decision.url.clone(),
            host,
            action: action_str,
            category: format!("{:?}", decision.category),
            reason: decision.reason.clone(),
            bytes_saved: decision.estimated_bytes_saved,
            client_ip: client_ip
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            upstream_proxy,
        });
    }

    pub fn evaluate_url_for_live_proxy(
        &self,
        url: &str,
        method: &str,
        resource_type: Option<&str>,
        client_ip: Option<&str>,
    ) -> FilterDecision {
        self.evaluate_url_internal(url, method, resource_type, client_ip, true)
    }

    pub fn evaluate_url_with_client(
        &self,
        url: &str,
        method: &str,
        resource_type: Option<&str>,
        client_ip: Option<&str>,
    ) -> FilterDecision {
        self.evaluate_url_internal(url, method, resource_type, client_ip, false)
    }

    fn evaluate_url_internal(
        &self,
        url: &str,
        method: &str,
        resource_type: Option<&str>,
        client_ip: Option<&str>,
        live_wire_metered: bool,
    ) -> FilterDecision {
        let decision = if let Ok(engine) = self.cached_engine.read() {
            engine.evaluate(url, method, resource_type)
        } else {
            RulesEngine::with_builtin_rules().evaluate(url, method, resource_type)
        };

        let size_override = if live_wire_metered && !decision.is_blocked() {
            Some(0)
        } else {
            None
        };
        self.record_decision(&decision, size_override);

        let host = crate::rules_engine::extract_host(url);

        let action_str = if decision.is_blocked() {
            match decision.action {
                RuleAction::Block204 => "Blocked (204)".to_string(),
                RuleAction::MockScript => "Mocked (JS Stub)".to_string(),
                RuleAction::MockPixel => "Mocked (1x1 Pixel)".to_string(),
                RuleAction::BlockEmptyJson => "Blocked (Empty JSON)".to_string(),
                RuleAction::Block403 => "Blocked (403)".to_string(),
                _ => "Blocked".to_string(),
            }
        } else {
            match decision.action {
                RuleAction::BypassDirect => "Bypassed (Direct)".to_string(),
                RuleAction::RoutePool(ref pool) => format!("Proxied (Pool: {pool})"),
                _ => "Forwarded (Upstream)".to_string(),
            }
        };

        let req_id = format!(
            "req_{}",
            self.next_req_seq.fetch_add(1, Ordering::Relaxed) + 1
        );

        let log_entry = RequestLogEntry {
            id: req_id,
            timestamp: current_utc_time_str(),
            method: method.to_ascii_uppercase(),
            url: url.to_string(),
            host,
            action: action_str,
            category: format!("{:?}", decision.category),
            reason: decision.reason.clone(),
            bytes_saved: decision.estimated_bytes_saved,
            client_ip: client_ip
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            upstream_proxy: None,
        };
        self.log_request(log_entry);

        decision
    }
}

impl FlowOptimizerPort for ProxyGuardService {
    fn evaluate_url(&self, url: &str, method: &str, resource_type: Option<&str>) -> FilterDecision {
        self.evaluate_url_with_client(url, method, resource_type, None)
    }

    fn optimize_flow(&self, requests: &[FlowRequestDto]) -> FlowOptimizationResult {
        let mut decisions = Vec::with_capacity(requests.len());
        let mut recorded_items = Vec::with_capacity(requests.len());
        let mut original_bytes: u64 = 0;
        let mut optimized_bytes: u64 = 0;
        let mut blocked_count: usize = 0;
        let mut forwarded_count: usize = 0;

        for req in requests {
            let method = req.method.as_deref().unwrap_or("GET");
            let r_type = req.resource_type.as_deref();

            let decision = if let Ok(engine) = self.cached_engine.read() {
                engine.evaluate(&req.url, method, r_type)
            } else {
                RulesEngine::with_builtin_rules().evaluate(&req.url, method, r_type)
            };

            let req_size = req
                .size_bytes
                .unwrap_or(decision.resource_type.typical_byte_size());
            original_bytes = original_bytes.saturating_add(req_size);

            if decision.is_blocked() {
                blocked_count = blocked_count.saturating_add(1);
            } else if decision.action == RuleAction::BypassDirect {
                // Split-routed DIRECT: 0 bytes consumed on paid upstream proxy
            } else {
                forwarded_count = forwarded_count.saturating_add(1);
                optimized_bytes = optimized_bytes.saturating_add(req_size);
            }

            recorded_items.push((decision.clone(), req_size));
            decisions.push(decision);
        }

        if let Ok(mut metrics) = self.cached_metrics.write() {
            for (d, sz) in &recorded_items {
                metrics.record_decision(d, Some(*sz));
            }
        }
        self.persist_latest_metrics();
        self.dirty_metrics_count.store(0, Ordering::Relaxed);

        let orig_mb = (original_bytes as f64) / 1_048_576.0;
        let opt_mb = (optimized_bytes as f64) / 1_048_576.0;
        let reduction = if original_bytes > 0 {
            let diff = original_bytes.saturating_sub(optimized_bytes) as f64;
            ((diff / original_bytes as f64) * 100.0 * 10.0).round() / 10.0
        } else {
            0.0
        };

        let saved_bytes = original_bytes.saturating_sub(optimized_bytes);
        let saved_gb = (saved_bytes as f64) / 1_073_741_824.0;
        let rate = self.cost_per_gb_usd.read().map(|r| *r).unwrap_or(3.5);
        let cost_saved = (saved_gb * rate * 10_000.0).round() / 10_000.0;

        FlowOptimizationResult {
            total_flow_requests: requests.len(),
            blocked_requests: blocked_count,
            forwarded_requests: forwarded_count,
            original_estimated_mb: (orig_mb * 100.0).round() / 100.0,
            optimized_estimated_mb: (opt_mb * 100.0).round() / 100.0,
            reduction_percentage: reduction,
            cost_saved_usd: cost_saved,
            decisions,
        }
    }

    fn generate_client_script(&self, target: &str) -> Result<String, String> {
        match target.to_ascii_lowercase().as_str() {
            "playwright_ts" | "playwright" | "playwright-ts" => {
                Ok(ScriptGenerator::playwright_ts())
            }
            "playwright_py" | "playwright-python" => Ok(ScriptGenerator::playwright_py()),
            "puppeteer_ts" | "puppeteer" | "puppeteer-ts" => {
                Ok(ScriptGenerator::puppeteer_ts())
            }
            "mitmproxy_py" | "mitmproxy" | "mitmproxy-addon" => {
                Ok(ScriptGenerator::mitmproxy_py())
            }
            "camoufox_py" | "camoufox" | "camoufox-py" | "camoufox_shared_cache" => {
                Ok(ScriptGenerator::camoufox_py())
            }
            "camoufox_hybrid_py"
            | "camoufox_hybrid"
            | "camoufox-hybrid"
            | "camoufox_hybrid_bootstrap" => Ok(ScriptGenerator::camoufox_hybrid_py()),
            "camoufox_tiered_py"
            | "camoufox_tiered"
            | "camoufox-tiered"
            | "camoufox_tiered_pool" => Ok(ScriptGenerator::camoufox_tiered_py()),
            _ => Err(format!(
                "Unsupported script target '{target}'. Supported: playwright_ts, playwright_py, camoufox_py, camoufox_hybrid_py, camoufox_tiered_py, puppeteer_ts, mitmproxy_py"
            )),
        }
    }
}

impl Drop for ProxyGuardService {
    fn drop(&mut self) {
        if self.dirty_metrics_count.load(Ordering::Relaxed) > 0 {
            if let Err(e) = self.flush_metrics() {
                eprintln!("[proxy-guard] Warning: Failed to flush metrics on shutdown: {e}");
            }
        }
        if self.dirty_logs_count.load(Ordering::Relaxed) > 0 {
            if let Err(e) = self.flush_request_logs() {
                eprintln!("[proxy-guard] Warning: Failed to flush request logs on shutdown: {e}");
            }
        }
    }
}
