//! Domain Flow Metrics, Pool Transfer Counters, and Request Log Entries.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).

use super::rules::{FilterDecision, RuleAction};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Per-pool or per-route actual traffic counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolTrafficStats {
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub bytes_tx: u64,
    #[serde(default)]
    pub bytes_rx: u64,
}

/// Cumulative flow optimization metrics and cost savings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowMetrics {
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub forwarded_requests: u64,
    #[serde(default)]
    pub direct_bypassed_requests: u64,
    pub bytes_saved: u64,
    pub upstream_bytes_used: u64,
    #[serde(default)]
    pub bytes_tx: u64,
    #[serde(default)]
    pub bytes_rx: u64,
    #[serde(default)]
    pub pool_stats: HashMap<String, PoolTrafficStats>,
    #[serde(default)]
    pub cache_hits: u64,
    #[serde(default)]
    pub cache_misses: u64,
    #[serde(default)]
    pub cache_bytes_saved: u64,
    pub cost_per_gb_usd: f64,
    pub estimated_cost_saved_usd: f64,
}

impl FlowMetrics {
    pub fn new(cost_per_gb_usd: f64) -> Self {
        Self {
            cost_per_gb_usd,
            ..Default::default()
        }
    }

    pub fn record_decision(&mut self, decision: &FilterDecision, actual_size: Option<u64>) {
        self.total_requests = self.total_requests.saturating_add(1);

        if decision.is_blocked() {
            self.blocked_requests = self.blocked_requests.saturating_add(1);
            let bytes = actual_size.unwrap_or(decision.estimated_bytes_saved);
            self.bytes_saved = self.bytes_saved.saturating_add(bytes);
        } else if decision.action == RuleAction::BypassDirect {
            self.direct_bypassed_requests = self.direct_bypassed_requests.saturating_add(1);
            let bytes = actual_size.unwrap_or(decision.estimated_bytes_saved);
            self.bytes_saved = self.bytes_saved.saturating_add(bytes);
        } else {
            self.forwarded_requests = self.forwarded_requests.saturating_add(1);
            let bytes = actual_size.unwrap_or(decision.resource_type.typical_byte_size());
            self.upstream_bytes_used = self.upstream_bytes_used.saturating_add(bytes);
        }

        self.recompute_cost_saved();
    }

    /// Records actual metered wire bytes transferred for a pool or direct route.
    pub fn record_upstream_transfer(&mut self, pool_key: &str, bytes_tx: u64, bytes_rx: u64) {
        let total = bytes_tx.saturating_add(bytes_rx);
        if pool_key != "direct" {
            self.bytes_tx = self.bytes_tx.saturating_add(bytes_tx);
            self.bytes_rx = self.bytes_rx.saturating_add(bytes_rx);
        }
        let entry = self.pool_stats.entry(pool_key.to_string()).or_default();
        entry.requests = entry.requests.saturating_add(1);
        entry.bytes_tx = entry.bytes_tx.saturating_add(bytes_tx);
        entry.bytes_rx = entry.bytes_rx.saturating_add(bytes_rx);
        if pool_key == "direct" && total > 0 {
            self.bytes_saved = self.bytes_saved.saturating_add(total);
            self.recompute_cost_saved();
        }
    }

    pub fn record_cache_hit(&mut self, bytes_saved: u64) {
        self.cache_hits = self.cache_hits.saturating_add(1);
        self.cache_bytes_saved = self.cache_bytes_saved.saturating_add(bytes_saved);
        self.bytes_saved = self.bytes_saved.saturating_add(bytes_saved);
        self.recompute_cost_saved();
    }

    pub fn record_cache_miss(&mut self) {
        self.cache_misses = self.cache_misses.saturating_add(1);
    }

    fn recompute_cost_saved(&mut self) {
        let saved_gb = (self.bytes_saved as f64) / 1_073_741_824.0;
        self.estimated_cost_saved_usd =
            (saved_gb * self.cost_per_gb_usd * 10_000.0).round() / 10_000.0;
    }
}

/// Summary report after optimizing a flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowOptimizationResult {
    pub total_flow_requests: usize,
    pub blocked_requests: usize,
    pub forwarded_requests: usize,
    pub original_estimated_mb: f64,
    pub optimized_estimated_mb: f64,
    pub reduction_percentage: f64,
    pub cost_saved_usd: f64,
    pub decisions: Vec<FilterDecision>,
}

/// Individual log record for an intercepted request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLogEntry {
    pub id: String,
    pub timestamp: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub action: String,
    pub category: String,
    pub reason: String,
    pub bytes_saved: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<String>,
}
