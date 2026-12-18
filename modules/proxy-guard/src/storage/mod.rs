//! File and In-Memory Storage Adapter.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.
//! Implements RuleRepositoryPort and MetricsStoragePort with atomic file replacement.

pub(crate) mod config_sync;
pub mod debug_log_cache;
mod io;
pub mod sqlite_db;
mod zip_writer;

pub use debug_log_cache::{
    DebugLogFileCache, DEFAULT_DEBUG_LOG_MAX_BYTES, DEFAULT_DEBUG_LOG_RETENTION_SECS,
};
pub use sqlite_db::{resolve_gateway_db_path, GatewaySqliteStorage};

use crate::domain::{
    DefaultRoute, FlowMetrics, MetricsCheckpoint, ProxyRotationStrategy, RequestLogEntry, Rule,
    UpstreamProxy,
};
use crate::http_cache::HttpCacheConfig;
use crate::ports::{MetricsStoragePort, ProxyPoolStoragePort, RuleRepositoryPort};
use crate::rules_engine::RulesEngine;
use io::atomic_write_file_opts;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

pub struct FileStorageAdapter {
    base_dir: PathBuf,
    rules_cache: RwLock<Vec<Rule>>,
    tombstoned_rules_cache: RwLock<Vec<String>>,
    whitelist_cache: RwLock<Vec<String>>,
    default_route_cache: RwLock<DefaultRoute>,
    cache_config_cache: RwLock<HttpCacheConfig>,
    metrics_cache: RwLock<FlowMetrics>,
    request_logs_cache: RwLock<Vec<RequestLogEntry>>,
    proxies_cache: RwLock<Vec<UpstreamProxy>>,
    rules_corrupted: AtomicBool,
    tombstoned_rules_corrupted: AtomicBool,
    whitelist_corrupted: AtomicBool,
    default_route_corrupted: AtomicBool,
    cache_config_corrupted: AtomicBool,
    metrics_corrupted: AtomicBool,
    request_logs_corrupted: AtomicBool,
    proxies_corrupted: AtomicBool,
}

/// Legacy built-in rules retired in v1.61.0 due to Zero-MITM HTTPS CONNECT conflicts (`BUG-1`).
pub(crate) const RETIRED_CONFLICT_BUILTIN_RULE_IDS: &[&str] =
    &["threatmetrix-profiling", "launchdarkly-app-flags"];

/// Merges newly added built-in rules into a persisted rules list while respecting
/// user-deleted built-in tombstones and inheriting disabled category states identically
/// across File and SQLite storage backends (`BUG-3`).
pub(crate) fn merge_builtin_rules_with_tombstones(
    loaded: &mut Vec<Rule>,
    tombstoned_ids: &HashSet<String>,
) {
    for r in loaded.iter_mut() {
        if (r.id == "fonts-google" || r.id == "fonts-gstatic") && r.priority < 85 {
            r.priority = 85;
        } else if r.id == "media-fbcdn" && r.priority < 86 {
            r.priority = 86;
        } else if (r.id == "split-static-fbcdn" || r.id == "split-static-cdninstagram")
            && r.priority < 83
        {
            r.priority = 83;
        } else if r.id == "posthog" && r.pattern.eq_ignore_ascii_case("app.posthog.com") {
            r.pattern = "posthog.com".to_string();
        } else if r.id == "service-worker" && r.action == crate::domain::RuleAction::Block204 {
            r.action = crate::domain::RuleAction::MockScript;
        }
    }
    let existing_ids: HashSet<String> = loaded.iter().map(|r| r.id.clone()).collect();
    for mut builtin in RulesEngine::builtin_rules() {
        if tombstoned_ids.contains(&builtin.id) || existing_ids.contains(&builtin.id) {
            continue;
        }
        let has_cat = loaded.iter().any(|r| r.category == builtin.category);
        if has_cat
            && loaded
                .iter()
                .filter(|r| r.category == builtin.category)
                .all(|r| !r.enabled)
        {
            builtin.enabled = false;
        }
        loaded.push(builtin);
    }
}

fn normalize_legacy_proxy_ids(loaded: &mut [UpstreamProxy]) {
    for p in loaded {
        if let Some(ref a) = p.auth {
            let expected_id = format!("{}:{}:{}", p.host, p.port, a.username);
            if p.id == format!("{}:{}", p.host, p.port) {
                p.id = expected_id;
            }
        }
    }
}

fn load_json_state<T: DeserializeOwned>(
    path: &Path,
    label: &str,
    cache: &RwLock<T>,
    corrupted_flag: &AtomicBool,
    post_process: impl FnOnce(&mut T),
) {
    match fs::read_to_string(path) {
        Ok(data) => match serde_json::from_str::<T>(&data) {
            Ok(mut loaded) => {
                post_process(&mut loaded);
                if let Ok(mut lock) = cache.write() {
                    *lock = loaded;
                }
            }
            Err(e) => {
                eprintln!("[proxy-guard] ERROR: Failed to parse {label} file {path:?}: {e}");
                corrupted_flag.store(true, Ordering::SeqCst);
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            eprintln!("[proxy-guard] ERROR: Failed to read {label} file {path:?}: {e}");
            corrupted_flag.store(true, Ordering::SeqCst);
        }
    }
}

impl FileStorageAdapter {
    pub fn new(base_dir: &Path) -> Self {
        let state_dir = base_dir.join(".state");
        let _ = fs::create_dir_all(&state_dir);

        let adapter = Self {
            base_dir: base_dir.to_path_buf(),
            rules_cache: RwLock::new(RulesEngine::builtin_rules()),
            tombstoned_rules_cache: RwLock::new(Vec::new()),
            whitelist_cache: RwLock::new(Vec::new()),
            default_route_cache: RwLock::new(DefaultRoute::ForwardUpstream),
            cache_config_cache: RwLock::new(HttpCacheConfig::default()),
            metrics_cache: RwLock::new(FlowMetrics::new(3.5)),
            request_logs_cache: RwLock::new(Vec::new()),
            proxies_cache: RwLock::new(Vec::new()),
            rules_corrupted: AtomicBool::new(false),
            tombstoned_rules_corrupted: AtomicBool::new(false),
            whitelist_corrupted: AtomicBool::new(false),
            default_route_corrupted: AtomicBool::new(false),
            cache_config_corrupted: AtomicBool::new(false),
            metrics_corrupted: AtomicBool::new(false),
            request_logs_corrupted: AtomicBool::new(false),
            proxies_corrupted: AtomicBool::new(false),
        };

        adapter.load_persisted_state();
        adapter
    }

    fn state_file(&self, name: &str) -> PathBuf {
        self.base_dir.join(".state").join(name)
    }

    fn rules_file(&self) -> PathBuf {
        self.state_file("rules.json")
    }

    fn tombstoned_rules_file(&self) -> PathBuf {
        self.state_file("tombstoned_builtin_rules.json")
    }

    fn whitelist_file(&self) -> PathBuf {
        self.state_file("whitelist.json")
    }

    fn default_route_file(&self) -> PathBuf {
        self.state_file("default_route.json")
    }

    fn cache_config_file(&self) -> PathBuf {
        self.state_file("http_cache.json")
    }

    fn metrics_file(&self) -> PathBuf {
        self.state_file("metrics.json")
    }

    fn metrics_checkpoint_file(&self) -> PathBuf {
        self.state_file("metrics_checkpoint.json")
    }

    fn request_logs_file(&self) -> PathBuf {
        self.state_file("request_logs.json")
    }

    fn proxies_file(&self) -> PathBuf {
        self.state_file("proxies.json")
    }

    fn rr_counter_file(&self) -> PathBuf {
        self.state_file("rr_counter.txt")
    }

    fn strategy_file(&self) -> PathBuf {
        self.state_file("rotation_strategy.txt")
    }

    fn proxy_listener_port_file(&self) -> PathBuf {
        self.state_file("proxy_listener_port.txt")
    }

    fn proxy_auth_password_file(&self) -> PathBuf {
        self.state_file("proxy_auth_password.txt")
    }

    fn health_reset_seq_file(&self) -> PathBuf {
        self.state_file("health_reset_seq.txt")
    }

    fn client_ip_allowlist_file(&self) -> PathBuf {
        self.state_file("client_ip_allowlist.json")
    }

    fn resi_allowed_providers_file(&self) -> PathBuf {
        self.state_file("resi_allowed_providers.json")
    }

    fn max_concurrent_per_proxy_file(&self) -> PathBuf {
        self.state_file("max_concurrent_per_proxy.json")
    }

    pub fn config_file(&self) -> PathBuf {
        config_sync::resolve_config_file(&self.base_dir)
    }

    fn load_persisted_state(&self) {
        load_json_state(
            &self.tombstoned_rules_file(),
            "tombstoned_builtin_rules",
            &self.tombstoned_rules_cache,
            &self.tombstoned_rules_corrupted,
            |_| {},
        );
        let tombstones_ok = !self.tombstoned_rules_corrupted.load(Ordering::SeqCst);
        let tombstoned_set: HashSet<String> = if tombstones_ok {
            self.tombstoned_rules_cache
                .read()
                .map(|t| t.iter().cloned().collect())
                .unwrap_or_default()
        } else {
            HashSet::new()
        };
        let retired_marker = self.state_file("retired_conflict_rules_v1_61.done");
        let run_retired_migration = !retired_marker.is_file() && tombstones_ok;
        let mut retired_changed = false;
        let mut rules_loaded_from_disk = false;
        load_json_state(
            &self.rules_file(),
            "rules",
            &self.rules_cache,
            &self.rules_corrupted,
            |loaded: &mut Vec<Rule>| {
                rules_loaded_from_disk = true;
                if run_retired_migration {
                    let before = loaded.len();
                    loaded.retain(|r| !RETIRED_CONFLICT_BUILTIN_RULE_IDS.contains(&r.id.as_str()));
                    if loaded.len() != before {
                        retired_changed = true;
                    }
                }
                if tombstones_ok {
                    merge_builtin_rules_with_tombstones(loaded, &tombstoned_set);
                }
            },
        );
        if !rules_loaded_from_disk
            && !self.rules_corrupted.load(Ordering::SeqCst)
            && tombstones_ok
            && !tombstoned_set.is_empty()
        {
            if let Ok(mut rules) = self.rules_cache.write() {
                rules.clear();
                merge_builtin_rules_with_tombstones(&mut rules, &tombstoned_set);
            }
        }
        if run_retired_migration && !self.rules_corrupted.load(Ordering::SeqCst) {
            let persist_ok = if retired_changed {
                match self
                    .rules_cache
                    .read()
                    .ok()
                    .and_then(|rules| serde_json::to_string_pretty(&*rules).ok())
                {
                    Some(json) => match atomic_write_file_opts(&self.rules_file(), &json, true) {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!(
                                "[proxy-guard] Warning: Failed to persist retired rules migration: {e}"
                            );
                            false
                        }
                    },
                    None => false,
                }
            } else {
                true
            };
            if persist_ok {
                if let Err(e) = atomic_write_file_opts(&retired_marker, "1", true) {
                    eprintln!(
                        "[proxy-guard] Warning: Failed to write retired rules migration marker: {e}"
                    );
                }
            }
        }
        load_json_state(
            &self.whitelist_file(),
            "whitelist",
            &self.whitelist_cache,
            &self.whitelist_corrupted,
            |_| {},
        );
        load_json_state(
            &self.default_route_file(),
            "default_route",
            &self.default_route_cache,
            &self.default_route_corrupted,
            |_| {},
        );
        load_json_state(
            &self.cache_config_file(),
            "http_cache",
            &self.cache_config_cache,
            &self.cache_config_corrupted,
            |_| {},
        );
        load_json_state(
            &self.metrics_file(),
            "metrics",
            &self.metrics_cache,
            &self.metrics_corrupted,
            |loaded: &mut FlowMetrics| loaded.reconcile_upstream_counters(),
        );
        load_json_state(
            &self.request_logs_file(),
            "request_logs",
            &self.request_logs_cache,
            &self.request_logs_corrupted,
            |_| {},
        );
        load_json_state(
            &self.proxies_file(),
            "proxies",
            &self.proxies_cache,
            &self.proxies_corrupted,
            |loaded: &mut Vec<UpstreamProxy>| normalize_legacy_proxy_ids(loaded),
        );

        let cfg_path = self.config_file();
        if cfg_path.is_file() {
            if let Ok(data) = fs::read_to_string(&cfg_path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&data) {
                    self.sync_from_config_json(&data, &val);
                }
            }
        }
    }
}

impl RuleRepositoryPort for FileStorageAdapter {
    fn load_rules(&self) -> Vec<Rule> {
        self.rules_cache
            .read()
            .map(|r| r.clone())
            .unwrap_or_else(|_| RulesEngine::builtin_rules())
    }

    fn save_rules(&self, rules: &[Rule]) -> Result<(), String> {
        if self.rules_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted rules file {:?}; manual recovery required",
                self.rules_file()
            ));
        }
        let mut lock = self
            .rules_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        let json = serde_json::to_string_pretty(rules).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.rules_file(), &json, true)?;
        *lock = rules.to_vec();
        Ok(())
    }

    fn load_whitelist(&self) -> Vec<String> {
        self.whitelist_cache
            .read()
            .map(|w| w.clone())
            .unwrap_or_default()
    }

    fn save_whitelist(&self, whitelist: &[String]) -> Result<(), String> {
        if self.whitelist_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted whitelist file {:?}; manual recovery required",
                self.whitelist_file()
            ));
        }
        let mut lock = self
            .whitelist_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        let json = serde_json::to_string_pretty(whitelist).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.whitelist_file(), &json, true)?;
        *lock = whitelist.to_vec();
        Ok(())
    }

    fn load_default_route(&self) -> DefaultRoute {
        self.default_route_cache
            .read()
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    fn save_default_route(&self, route: &DefaultRoute) -> Result<(), String> {
        if self.default_route_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted default_route file {:?}; manual recovery required",
                self.default_route_file()
            ));
        }
        let mut lock = self
            .default_route_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        let json = serde_json::to_string_pretty(route).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.default_route_file(), &json, true)?;
        *lock = route.clone();
        Ok(())
    }

    fn load_cache_config(&self) -> HttpCacheConfig {
        self.cache_config_cache
            .read()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    fn save_cache_config(&self, config: &HttpCacheConfig) -> Result<(), String> {
        if self.cache_config_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted http_cache file {:?}; manual recovery required",
                self.cache_config_file()
            ));
        }
        let mut lock = self
            .cache_config_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        let json = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.cache_config_file(), &json, true)?;
        *lock = config.clone();
        Ok(())
    }

    fn load_tombstoned_builtin_rules(&self) -> Vec<String> {
        self.tombstoned_rules_cache
            .read()
            .map(|t| t.clone())
            .unwrap_or_default()
    }

    fn save_tombstoned_builtin_rules(&self, ids: &[String]) -> Result<(), String> {
        if self.tombstoned_rules_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted tombstoned rules file {:?}; manual recovery required",
                self.tombstoned_rules_file()
            ));
        }
        let mut lock = self
            .tombstoned_rules_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        let json = serde_json::to_string_pretty(ids).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.tombstoned_rules_file(), &json, true)?;
        *lock = ids.to_vec();
        Ok(())
    }
}

impl MetricsStoragePort for FileStorageAdapter {
    fn load_metrics(&self) -> FlowMetrics {
        self.metrics_cache
            .read()
            .map(|m| m.clone())
            .unwrap_or_default()
    }

    fn save_metrics(&self, metrics: &FlowMetrics) -> Result<(), String> {
        if self.metrics_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted metrics file {:?}; manual recovery required",
                self.metrics_file()
            ));
        }
        let json = serde_json::to_string(metrics).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.metrics_file(), &json, false)?;
        let mut lock = self
            .metrics_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        *lock = metrics.clone();
        Ok(())
    }

    fn load_request_logs(&self) -> Vec<RequestLogEntry> {
        self.request_logs_cache
            .read()
            .map(|l| l.clone())
            .unwrap_or_default()
    }

    fn save_request_logs(&self, logs: &[RequestLogEntry]) -> Result<(), String> {
        if self.request_logs_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted request_logs file {:?}; manual recovery required",
                self.request_logs_file()
            ));
        }
        let json = serde_json::to_string(logs).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.request_logs_file(), &json, false)?;
        let mut lock = self
            .request_logs_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        *lock = logs.to_vec();
        Ok(())
    }

    fn reload_metrics_from_disk(&self) -> Option<FlowMetrics> {
        let data = fs::read_to_string(self.metrics_file()).ok()?;
        let mut loaded = serde_json::from_str::<FlowMetrics>(&data).ok()?;
        loaded.reconcile_upstream_counters();
        if let Ok(mut lock) = self.metrics_cache.write() {
            *lock = loaded.clone();
        }
        Some(loaded)
    }

    fn reload_request_logs_from_disk(&self) -> Option<Vec<RequestLogEntry>> {
        let data = fs::read_to_string(self.request_logs_file()).ok()?;
        let loaded = serde_json::from_str::<Vec<RequestLogEntry>>(&data).ok()?;
        if let Ok(mut lock) = self.request_logs_cache.write() {
            *lock = loaded.clone();
        }
        Some(loaded)
    }

    fn load_metrics_checkpoint(&self) -> Option<MetricsCheckpoint> {
        let data = fs::read_to_string(self.metrics_checkpoint_file()).ok()?;
        serde_json::from_str::<Option<MetricsCheckpoint>>(&data)
            .ok()
            .flatten()
            .or_else(|| serde_json::from_str::<MetricsCheckpoint>(&data).ok())
    }

    fn save_metrics_checkpoint(
        &self,
        checkpoint: Option<&MetricsCheckpoint>,
    ) -> Result<(), String> {
        let path = self.metrics_checkpoint_file();
        match checkpoint {
            Some(cp) => {
                let json = serde_json::to_string_pretty(cp).map_err(|e| e.to_string())?;
                atomic_write_file_opts(&path, &json, true)
            }
            None => match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("Failed to remove checkpoint file {path:?}: {e}")),
            },
        }
    }
}

impl ProxyPoolStoragePort for FileStorageAdapter {
    fn load_proxies(&self) -> Vec<UpstreamProxy> {
        if let Ok(data) = fs::read_to_string(self.proxies_file()) {
            if let Ok(mut loaded) = serde_json::from_str::<Vec<UpstreamProxy>>(&data) {
                normalize_legacy_proxy_ids(&mut loaded);
                if let Ok(mut lock) = self.proxies_cache.write() {
                    *lock = loaded.clone();
                }
                return loaded;
            }
        }
        self.proxies_cache
            .read()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    fn save_proxies(&self, proxies: &[UpstreamProxy]) -> Result<(), String> {
        self.write_proxies_internal(proxies, true)
    }

    fn save_proxy_health(&self, proxies: &[UpstreamProxy]) -> Result<(), String> {
        self.write_proxies_internal(proxies, false)
    }

    fn load_rr_counter(&self) -> usize {
        fs::read_to_string(self.rr_counter_file())
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0)
    }

    fn save_rr_counter(&self, counter: usize) -> Result<(), String> {
        atomic_write_file_opts(&self.rr_counter_file(), &counter.to_string(), false)
    }

    fn load_strategy(&self) -> Option<ProxyRotationStrategy> {
        fs::read_to_string(self.strategy_file())
            .ok()
            .and_then(|s| ProxyRotationStrategy::parse(&s))
    }

    fn save_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String> {
        atomic_write_file_opts(&self.strategy_file(), strategy.as_str(), true)
    }

    fn load_proxy_listener_port(&self) -> Option<u16> {
        fs::read_to_string(self.proxy_listener_port_file())
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
    }

    fn save_proxy_listener_port(&self, port: u16) -> Result<(), String> {
        atomic_write_file_opts(&self.proxy_listener_port_file(), &port.to_string(), true)
    }

    fn load_proxy_auth_password(&self) -> Option<String> {
        fs::read_to_string(self.proxy_auth_password_file())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn save_proxy_auth_password(&self, password: Option<&str>) -> Result<(), String> {
        let normalized = password.map(str::trim).unwrap_or("");
        atomic_write_file_opts(&self.proxy_auth_password_file(), normalized, true)
    }

    fn load_health_reset_seq(&self) -> u64 {
        fs::read_to_string(self.health_reset_seq_file())
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    fn bump_health_reset_seq(&self) -> Result<u64, String> {
        let next = self.load_health_reset_seq().saturating_add(1);
        atomic_write_file_opts(&self.health_reset_seq_file(), &next.to_string(), true)?;
        Ok(next)
    }

    fn load_client_ip_allowlist(&self) -> Vec<String> {
        fs::read_to_string(self.client_ip_allowlist_file())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_client_ip_allowlist(&self, entries: &[String]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.client_ip_allowlist_file(), &json, true)
    }

    fn load_resi_allowed_providers(&self) -> Vec<String> {
        fs::read_to_string(self.resi_allowed_providers_file())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_resi_allowed_providers(&self, entries: &[String]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.resi_allowed_providers_file(), &json, true)
    }

    fn load_client_preferred_countries(&self) -> BTreeMap<String, String> {
        fs::read_to_string(self.state_file("client_preferred_countries.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_client_preferred_countries(
        &self,
        entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(
            &self.state_file("client_preferred_countries.json"),
            &json,
            true,
        )
    }

    fn load_provider_preferred_countries(&self) -> BTreeMap<String, String> {
        fs::read_to_string(self.state_file("provider_preferred_countries.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_provider_preferred_countries(
        &self,
        entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(
            &self.state_file("provider_preferred_countries.json"),
            &json,
            true,
        )
    }

    fn load_max_concurrent_per_proxy(&self) -> Option<usize> {
        fs::read_to_string(self.max_concurrent_per_proxy_file())
            .ok()
            .and_then(|s| {
                serde_json::from_str::<usize>(&s)
                    .ok()
                    .or_else(|| s.trim().parse::<usize>().ok())
            })
    }

    fn save_max_concurrent_per_proxy(&self, limit: usize) -> Result<(), String> {
        let json = serde_json::to_string(&limit).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.max_concurrent_per_proxy_file(), &json, true)
    }
}

impl FileStorageAdapter {
    fn write_proxies_internal(
        &self,
        proxies: &[UpstreamProxy],
        sync_to_disk: bool,
    ) -> Result<(), String> {
        if self.proxies_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted proxies file {:?}; manual recovery required",
                self.proxies_file()
            ));
        }
        let json = serde_json::to_string(proxies).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.proxies_file(), &json, sync_to_disk)?;
        let mut lock = self
            .proxies_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        *lock = proxies.to_vec();
        Ok(())
    }
}
