//! Inbound and Outbound Port Trait Definitions.
//!
//! Clean Architecture: Application Layer Boundary Abstractions.
//! Ensures high-level business logic is decoupled from transport, frameworks, and storage.

mod proxy_pool_ports;

pub use proxy_pool_ports::{ProxyPoolManagementPort, ProxyPoolStoragePort};

use crate::domain::{
    DefaultRoute, FilterDecision, FlowMetrics, FlowOptimizationResult, FlowRequestDto,
    MetricsCheckpoint, ProxyReportMetrics, RequestLogEntry, Rule, RuleCategory,
};
use crate::http_cache::{CacheLookup, CachedHttpResponse, HttpCacheConfig};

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
