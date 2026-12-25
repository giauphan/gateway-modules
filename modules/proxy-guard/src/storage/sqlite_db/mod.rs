//! Toolcase Gateway SQLite (`gateway.db`) Storage Adapter.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.
//! Persists Proxy Guard rules, metrics, request logs, upstream proxy pool health,
//! dispatch decision audit logs, and cache/routing settings directly inside Toolcase Gateway's
//! SQLite database (`mod_proxy_guard__*` tables registered in `module_tables`).

mod dispatch_decisions;
mod provider_health;
mod queries;

use super::config_sync::{apply_config_json, compute_salted_config_hash, resolve_config_file};
use crate::domain::{
    BanditEwmaSnapshot, DefaultRoute, DispatchDecisionEntry, FlowMetrics, MetricsCheckpoint,
    ProviderHealthRecord, ProxyRotationStrategy, RequestLogEntry, ResiRotationStateSnapshot, Rule,
    UpstreamProxy,
};
use crate::http_cache::HttpCacheConfig;
use crate::ports::{MetricsStoragePort, ProxyPoolStoragePort, RuleRepositoryPort};
use crate::rules_engine::RulesEngine;
use dispatch_decisions::{append_dispatch_decision_conn, load_dispatch_decisions_conn};
use provider_health::{
    clear_provider_cooldowns_conn, load_provider_health_conn, save_provider_health_conn,
};
use queries::{
    bump_setting_epoch, configure_connection_pragmas, delete_proxy_conn, init_gateway_tables,
    load_cache_config_setting, load_default_route_setting, load_logs_conn, load_metrics_conn,
    load_proxies_conn, load_rules_conn, load_setting_conn, load_state_epochs_conn, save_logs_conn,
    save_metrics_conn, save_proxies_conn, save_proxy_health_conn, save_rules_conn,
    save_setting_conn, table_is_empty, upsert_proxy_conn, TBL_LOGS, TBL_METRICS, TBL_PROXIES,
    TBL_RULES, TBL_SETTINGS,
};
use rusqlite::{Connection, TransactionBehavior};
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Resolves the active Toolcase Gateway `gateway.db` path, if running inside or alongside
/// a Toolcase Gateway installation.
pub fn resolve_gateway_db_path(base_dir: &Path) -> Option<PathBuf> {
    for env_key in ["PROXY_GUARD_DB_PATH", "GW_MODULE_DB_PATH"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }

    if let Ok(state_dir) = std::env::var("GW_STATE_DIR") {
        let trimmed = state_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("gateway.db"));
        }
    }

    for start in [
        Some(base_dir.to_path_buf()),
        std::env::current_dir().ok(),
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf)),
    ]
    .into_iter()
    .flatten()
    {
        for ancestor in start.ancestors().take(5) {
            let direct = ancestor.join("gateway.db");
            if direct.is_file() {
                return Some(direct);
            }
            let gw_state = ancestor.join(".gw_state").join("gateway.db");
            if gw_state.is_file() {
                return Some(gw_state);
            }
            if !base_dir.starts_with(std::env::temp_dir()) {
                let sibling_gw = ancestor
                    .join("toolcase-gateway-rs")
                    .join(".gw_state")
                    .join("gateway.db");
                if sibling_gw.is_file() {
                    return Some(sibling_gw);
                }
            }
        }
    }

    None
}

/// Persistent SQLite adapter backed by Toolcase Gateway's shared `gateway.db`.
pub struct GatewaySqliteStorage {
    conn: Mutex<Connection>,
    base_dir: PathBuf,
}

impl GatewaySqliteStorage {
    /// Opens (or initializes) Proxy Guard tables inside `db_path`, registers schemas in
    /// `module_tables`, imports legacy `.state/*.json` files when tables are empty, and
    /// applies `config.json` overrides.
    pub fn open(db_path: &Path, base_dir: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Failed to create database parent directory {:?}: {e}",
                        parent
                    )
                })?;
            }
        }

        let conn = Connection::open(db_path)
            .map_err(|e| format!("Failed to open gateway database {db_path:?}: {e}"))?;
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(|e| format!("Failed to set SQLite busy_timeout: {e}"))?;
        configure_connection_pragmas(&conn)?;

        init_gateway_tables(&conn)?;

        let storage = Self {
            conn: Mutex::new(conn),
            base_dir: base_dir.to_path_buf(),
        };
        storage.migrate_legacy_state_if_empty()?;
        storage.migrate_retired_conflict_rules()?;
        storage.sync_config_json()?;
        Ok(storage)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn
            .lock()
            .map_err(|e| format!("Gateway SQLite mutex poisoned: {e}"))
    }

    fn read_legacy_json<T: DeserializeOwned>(&self, filename: &str) -> Option<T> {
        let path = self.base_dir.join(".state").join(filename);
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str::<T>(&raw).ok()
    }

    fn migrate_legacy_state_if_empty(&self) -> Result<(), String> {
        let mut conn = self.lock_conn()?;

        if table_is_empty(&conn, TBL_RULES)? {
            let initial_rules = self
                .read_legacy_json::<Vec<Rule>>("rules.json")
                .filter(|r| !r.is_empty())
                .unwrap_or_else(RulesEngine::builtin_rules);
            save_rules_conn(&mut conn, &initial_rules)?;
        }

        if table_is_empty(&conn, TBL_PROXIES)? {
            if let Some(legacy_proxies) =
                self.read_legacy_json::<Vec<UpstreamProxy>>("proxies.json")
            {
                if !legacy_proxies.is_empty() {
                    save_proxies_conn(&mut conn, &legacy_proxies)?;
                }
            }
        }

        if table_is_empty(&conn, TBL_METRICS)? {
            let initial_metrics = self
                .read_legacy_json::<FlowMetrics>("metrics.json")
                .unwrap_or_else(|| FlowMetrics::new(3.5));
            save_metrics_conn(&conn, &initial_metrics)?;
        }

        if table_is_empty(&conn, TBL_LOGS)? {
            if let Some(legacy_logs) =
                self.read_legacy_json::<Vec<RequestLogEntry>>("request_logs.json")
            {
                if !legacy_logs.is_empty() {
                    save_logs_conn(&mut conn, &legacy_logs)?;
                }
            }
        }

        if table_is_empty(&conn, TBL_SETTINGS)? {
            let whitelist = self
                .read_legacy_json::<Vec<String>>("whitelist.json")
                .unwrap_or_default();
            save_setting_conn(&conn, "whitelist", &whitelist)?;

            let default_route = self
                .read_legacy_json::<DefaultRoute>("default_route.json")
                .unwrap_or_default();
            save_setting_conn(&conn, "default_route", &default_route)?;

            let cache_cfg = self
                .read_legacy_json::<HttpCacheConfig>("http_cache.json")
                .unwrap_or_default();
            save_setting_conn(&conn, "http_cache_config", &cache_cfg)?;

            let rr = fs::read_to_string(self.base_dir.join(".state").join("rr_counter.txt"))
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            save_setting_conn(&conn, "rr_counter", &rr)?;

            if let Some(allowlist) =
                self.read_legacy_json::<Vec<String>>("client_ip_allowlist.json")
            {
                save_setting_conn(&conn, "client_ip_allowlist", &allowlist)?;
            }
            if let Some(resi_providers) =
                self.read_legacy_json::<Vec<String>>("resi_allowed_providers.json")
            {
                save_setting_conn(&conn, "resi_allowed_providers", &resi_providers)?;
            }
            if let Some(tombstoned) =
                self.read_legacy_json::<Vec<String>>("tombstoned_builtin_rules.json")
            {
                save_setting_conn(&conn, "tombstoned_builtin_rules", &tombstoned)?;
            }
            if let Some(max_conc) = self.read_legacy_json::<usize>("max_concurrent_per_proxy.json")
            {
                save_setting_conn(&conn, "max_concurrent_per_proxy", &max_conc)?;
            }
        }

        Ok(())
    }

    fn migrate_retired_conflict_rules(&self) -> Result<(), String> {
        const MIGRATION_KEY: &str = "retired_conflict_rules_v1_61_migrated";
        let mut conn = self.lock_conn()?;
        if load_setting_conn::<bool>(&conn, MIGRATION_KEY).unwrap_or(false) {
            return Ok(());
        }
        let mut rules = load_rules_conn(&conn);
        let before = rules.len();
        rules.retain(|r| !super::RETIRED_CONFLICT_BUILTIN_RULE_IDS.contains(&r.id.as_str()));
        if rules.len() != before {
            save_rules_conn(&mut conn, &rules)?;
            bump_setting_epoch(&conn, "rules_epoch")?;
        }
        save_setting_conn(&conn, MIGRATION_KEY, &true)?;
        Ok(())
    }

    fn sync_config_json(&self) -> Result<(), String> {
        let cfg_path = resolve_config_file(&self.base_dir);
        let Ok(raw) = fs::read_to_string(&cfg_path) else {
            return Ok(());
        };
        let cfg_hash = compute_salted_config_hash(&raw);

        let mut conn = self.lock_conn()?;
        if load_setting_conn::<String>(&conn, "config_sync_hash").as_deref()
            == Some(cfg_hash.as_str())
        {
            return Ok(());
        }

        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return Ok(());
        };

        let mut proxies = load_proxies_conn(&conn);
        let mut metrics = load_metrics_conn(&conn).unwrap_or_else(|| FlowMetrics::new(3.5));
        let mut whitelist: Vec<String> = load_setting_conn(&conn, "whitelist").unwrap_or_default();
        let mut rules = load_rules_conn(&conn);
        let mut cache_config = load_cache_config_setting(&conn);
        let mut default_route = load_default_route_setting(&conn);
        let mut resi_providers: Vec<String> =
            load_setting_conn(&conn, "resi_allowed_providers").unwrap_or_default();

        let outcome = apply_config_json(
            &val,
            &mut proxies,
            &mut metrics,
            &mut whitelist,
            &mut rules,
            &mut cache_config,
            &mut default_route,
            &mut resi_providers,
        );

        let mut bump_rules = false;
        if outcome.proxies_changed {
            save_proxies_conn(&mut conn, &proxies)?;
        }
        if outcome.metrics_changed {
            save_metrics_conn(&conn, &metrics)?;
        }
        if outcome.whitelist_changed {
            save_setting_conn(&conn, "whitelist", &whitelist)?;
            bump_rules = true;
        }
        if outcome.rules_changed {
            save_rules_conn(&mut conn, &rules)?;
            bump_rules = true;
        }
        if outcome.default_route_changed {
            save_setting_conn(&conn, "default_route", &default_route)?;
            bump_rules = true;
        }
        if outcome.resi_providers_changed {
            save_setting_conn(&conn, "resi_allowed_providers", &resi_providers)?;
        }
        if bump_rules {
            bump_setting_epoch(&conn, "rules_epoch")?;
        }
        if outcome.cache_changed {
            save_setting_conn(&conn, "http_cache_config", &cache_config)?;
            bump_setting_epoch(&conn, "cache_epoch")?;
        }
        save_setting_conn(&conn, "config_sync_hash", &cfg_hash)?;
        Ok(())
    }
}

impl RuleRepositoryPort for GatewaySqliteStorage {
    fn load_rules(&self) -> Vec<Rule> {
        match self.lock_conn() {
            Ok(conn) => load_rules_conn(&conn),
            Err(_) => RulesEngine::builtin_rules(),
        }
    }

    fn save_rules(&self, rules: &[Rule]) -> Result<(), String> {
        let mut conn = self.lock_conn()?;
        save_rules_conn(&mut conn, rules)?;
        bump_setting_epoch(&conn, "rules_epoch")
    }

    fn load_whitelist(&self) -> Vec<String> {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "whitelist").unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn save_whitelist(&self, whitelist: &[String]) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "whitelist", &whitelist)?;
        bump_setting_epoch(&conn, "rules_epoch")
    }

    fn load_default_route(&self) -> DefaultRoute {
        match self.lock_conn() {
            Ok(conn) => load_default_route_setting(&conn),
            Err(_) => DefaultRoute::default(),
        }
    }

    fn save_default_route(&self, route: &DefaultRoute) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "default_route", route)?;
        bump_setting_epoch(&conn, "rules_epoch")
    }

    fn load_cache_config(&self) -> HttpCacheConfig {
        match self.lock_conn() {
            Ok(conn) => load_cache_config_setting(&conn),
            Err(_) => HttpCacheConfig::default(),
        }
    }

    fn save_cache_config(&self, config: &HttpCacheConfig) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "http_cache_config", config)?;
        bump_setting_epoch(&conn, "cache_epoch")
    }

    fn load_tombstoned_builtin_rules(&self) -> Vec<String> {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "tombstoned_builtin_rules").unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn save_tombstoned_builtin_rules(&self, ids: &[String]) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "tombstoned_builtin_rules", &ids)?;
        bump_setting_epoch(&conn, "rules_epoch")
    }

    fn state_epochs(&self) -> Option<(u64, u64)> {
        let conn = self.lock_conn().ok()?;
        Some(load_state_epochs_conn(&conn))
    }
}

impl MetricsStoragePort for GatewaySqliteStorage {
    fn load_metrics(&self) -> FlowMetrics {
        match self.lock_conn() {
            Ok(conn) => load_metrics_conn(&conn).unwrap_or_else(|| FlowMetrics::new(3.5)),
            Err(_) => FlowMetrics::new(3.5),
        }
    }

    fn save_metrics(&self, metrics: &FlowMetrics) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_metrics_conn(&conn, metrics)
    }

    fn merge_metrics_delta(&self, delta: &FlowMetrics) -> Result<FlowMetrics, String> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("Failed to begin IMMEDIATE metrics transaction: {e}"))?;
        let default_rate = if delta.cost_per_gb_usd > 0.0 {
            delta.cost_per_gb_usd
        } else {
            3.5
        };
        let mut base = load_metrics_conn(&tx).unwrap_or_else(|| FlowMetrics::new(default_rate));
        base.add_delta(delta);
        save_metrics_conn(&tx, &base)?;
        tx.commit()
            .map_err(|e| format!("Failed to commit metrics delta transaction: {e}"))?;
        Ok(base)
    }

    fn load_request_logs(&self) -> Vec<RequestLogEntry> {
        match self.lock_conn() {
            Ok(conn) => load_logs_conn(&conn).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn save_request_logs(&self, logs: &[RequestLogEntry]) -> Result<(), String> {
        let mut conn = self.lock_conn()?;
        save_logs_conn(&mut conn, logs)
    }

    fn reload_metrics_from_disk(&self) -> Option<FlowMetrics> {
        let conn = self.lock_conn().ok()?;
        load_metrics_conn(&conn)
    }

    fn reload_request_logs_from_disk(&self) -> Option<Vec<RequestLogEntry>> {
        let conn = self.lock_conn().ok()?;
        load_logs_conn(&conn)
    }

    fn load_metrics_checkpoint(&self) -> Option<MetricsCheckpoint> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn::<Option<MetricsCheckpoint>>(&conn, "metrics_checkpoint")
            .flatten()
            .or_else(|| load_setting_conn::<MetricsCheckpoint>(&conn, "metrics_checkpoint"))
    }

    fn save_metrics_checkpoint(
        &self,
        checkpoint: Option<&MetricsCheckpoint>,
    ) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "metrics_checkpoint", &checkpoint)
    }

    fn storage_backend_label(&self) -> &'static str {
        "SQLite (gateway.db)"
    }
}

impl ProxyPoolStoragePort for GatewaySqliteStorage {
    fn load_proxies(&self) -> Vec<UpstreamProxy> {
        match self.lock_conn() {
            Ok(conn) => load_proxies_conn(&conn),
            Err(_) => Vec::new(),
        }
    }

    fn save_proxies(&self, proxies: &[UpstreamProxy]) -> Result<(), String> {
        let mut conn = self.lock_conn()?;
        save_proxies_conn(&mut conn, proxies)
    }

    fn upsert_proxy(
        &self,
        proxy: &UpstreamProxy,
        _all_proxies: &[UpstreamProxy],
    ) -> Result<(), String> {
        let conn = self.lock_conn()?;
        upsert_proxy_conn(&conn, proxy)
    }

    fn delete_proxy(&self, id: &str, _remaining_proxies: &[UpstreamProxy]) -> Result<(), String> {
        let conn = self.lock_conn()?;
        delete_proxy_conn(&conn, id)
    }

    fn save_proxy_health(&self, proxies: &[UpstreamProxy]) -> Result<(), String> {
        let mut conn = self.lock_conn()?;
        save_proxy_health_conn(&mut conn, proxies)
    }

    fn load_rr_counter(&self) -> usize {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "rr_counter").unwrap_or(0),
            Err(_) => 0,
        }
    }

    fn save_rr_counter(&self, counter: usize) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "rr_counter", &counter)
    }

    fn load_strategy(&self) -> Option<ProxyRotationStrategy> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn(&conn, "rotation_strategy")
    }

    fn save_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "rotation_strategy", &strategy)
    }

    fn load_proxy_listener_port(&self) -> Option<u16> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn(&conn, "proxy_listener_port")
    }

    fn save_proxy_listener_port(&self, port: u16) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "proxy_listener_port", &port)
    }

    fn load_detected_public_ip(&self) -> Option<String> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn::<String>(&conn, "detected_public_ip")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn save_detected_public_ip(&self, ip: &str) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "detected_public_ip", &ip.trim())
    }

    fn load_proxy_auth_password(&self) -> Option<String> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn::<String>(&conn, "proxy_auth_password")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn save_proxy_auth_password(&self, password: Option<&str>) -> Result<(), String> {
        let conn = self.lock_conn()?;
        let normalized = password.map(str::trim).unwrap_or("");
        save_setting_conn(&conn, "proxy_auth_password", &normalized)
    }

    fn load_health_reset_seq(&self) -> u64 {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "health_reset_seq").unwrap_or(0),
            Err(_) => 0,
        }
    }

    fn bump_health_reset_seq(&self) -> Result<u64, String> {
        let conn = self.lock_conn()?;
        let next = load_setting_conn::<u64>(&conn, "health_reset_seq")
            .unwrap_or(0)
            .saturating_add(1);
        save_setting_conn(&conn, "health_reset_seq", &next)?;
        Ok(next)
    }

    fn load_client_ip_allowlist(&self) -> Vec<String> {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "client_ip_allowlist").unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn save_client_ip_allowlist(&self, entries: &[String]) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "client_ip_allowlist", &entries)
    }

    fn load_resi_allowed_providers(&self) -> Vec<String> {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "resi_allowed_providers").unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn save_resi_allowed_providers(&self, entries: &[String]) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "resi_allowed_providers", &entries)
    }

    fn load_verify_clean_providers(&self) -> Vec<String> {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "verify_clean_providers").unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn save_verify_clean_providers(&self, entries: &[String]) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "verify_clean_providers", &entries)
    }

    fn load_verify_clean_max_latency_ms(&self) -> Option<u64> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn(&conn, "verify_clean_max_latency_ms")
    }

    fn save_verify_clean_max_latency_ms(&self, max_ms: u64) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "verify_clean_max_latency_ms", &max_ms)
    }

    fn load_verify_clean_probe_urls(&self) -> BTreeMap<String, String> {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "verify_clean_probe_urls").unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        }
    }

    fn save_verify_clean_probe_urls(
        &self,
        entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "verify_clean_probe_urls", entries)
    }

    fn load_client_preferred_countries(&self) -> BTreeMap<String, String> {
        match self.lock_conn() {
            Ok(conn) => load_setting_conn(&conn, "client_preferred_countries").unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        }
    }

    fn save_client_preferred_countries(
        &self,
        entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "client_preferred_countries", entries)
    }

    fn load_provider_preferred_countries(&self) -> BTreeMap<String, String> {
        match self.lock_conn() {
            Ok(conn) => {
                load_setting_conn(&conn, "provider_preferred_countries").unwrap_or_default()
            }
            Err(_) => BTreeMap::new(),
        }
    }

    fn save_provider_preferred_countries(
        &self,
        entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "provider_preferred_countries", entries)
    }

    fn load_max_concurrent_per_proxy(&self) -> Option<usize> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn(&conn, "max_concurrent_per_proxy")
    }

    fn save_max_concurrent_per_proxy(&self, limit: usize) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "max_concurrent_per_proxy", &limit)
    }

    fn load_provider_health(&self) -> Vec<ProviderHealthRecord> {
        match self.lock_conn() {
            Ok(conn) => load_provider_health_conn(&conn),
            Err(_) => Vec::new(),
        }
    }

    fn save_provider_health(&self, records: &[ProviderHealthRecord]) -> Result<(), String> {
        let mut conn = self.lock_conn()?;
        save_provider_health_conn(&mut conn, records)
    }

    fn clear_provider_cooldowns(&self) -> Result<(), String> {
        let conn = self.lock_conn()?;
        clear_provider_cooldowns_conn(&conn)
    }

    fn load_bandit_ewma_snapshot(&self) -> Option<BanditEwmaSnapshot> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn(&conn, "bandit_ewma_snapshot_v1")
    }

    fn save_bandit_ewma_snapshot(&self, snapshot: &BanditEwmaSnapshot) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "bandit_ewma_snapshot_v1", snapshot)
    }

    fn load_resi_rotation_state(&self) -> Option<ResiRotationStateSnapshot> {
        let conn = self.lock_conn().ok()?;
        load_setting_conn(&conn, "resi_rotation_state_v1")
    }

    fn save_resi_rotation_state(&self, state: &ResiRotationStateSnapshot) -> Result<(), String> {
        let conn = self.lock_conn()?;
        save_setting_conn(&conn, "resi_rotation_state_v1", state)
    }

    fn append_dispatch_decision(&self, entry: &DispatchDecisionEntry) -> Result<(), String> {
        let conn = self.lock_conn()?;
        append_dispatch_decision_conn(&conn, entry)
    }

    fn load_dispatch_decisions(
        &self,
        provider: Option<&str>,
        limit: usize,
    ) -> Vec<DispatchDecisionEntry> {
        match self.lock_conn() {
            Ok(conn) => load_dispatch_decisions_conn(&conn, provider, limit),
            Err(_) => Vec::new(),
        }
    }
}
