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

/// Threshold above which a residential pool health report is flagged as heavy upstream usage (`10 MiB`).
pub const HEAVY_RESI_UPSTREAM_REPORT_BYTES: u64 = 10 * 1024 * 1024;
/// Threshold above which a residential pool health report is flagged for excessive forwarded requests
/// (e.g., browser HTTP disk cache disabled by `context.route('**/*')` or unblocked polling/asset storm).
pub const HEAVY_RESI_FORWARDED_REQUESTS: u64 = 250;
/// Conservative per-request byte estimate (`25 KiB`) used only when a client reports `forwarded_requests`
/// without `upstream_bytes_used` / `bytes_tx` / `bytes_rx`.
pub const ESTIMATED_BYTES_PER_UNMETERED_FORWARDED_REQ: u64 = 25 * 1024;

pub fn format_bytes_compact(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Client-supplied or direct-proxy completion report aggregated into [`FlowMetrics`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyReportMetrics {
    pub pool_key: String,
    pub blocked_requests: u64,
    pub forwarded_requests: u64,
    pub direct_bypassed_requests: u64,
    pub bytes_saved: u64,
    pub upstream_bytes_used: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub cache_hits: u64,
    pub cache_bytes_saved: u64,
}

impl ProxyReportMetrics {
    /// Returns `true` when this report targets a pay-per-GB residential pool.
    pub fn is_residential_pool(&self) -> bool {
        super::proxy_types::is_residential_pool_or_tag(&self.pool_key)
    }

    /// Returns the effective metered upstream bytes consumed (explicit `upstream_bytes_used` or `bytes_tx + bytes_rx`).
    pub fn effective_upstream_bytes(&self) -> u64 {
        if self.upstream_bytes_used > 0 {
            self.upstream_bytes_used
        } else {
            self.bytes_tx.saturating_add(self.bytes_rx)
        }
    }

    /// Returns metered upstream bytes when provided, or a conservative estimate when a client
    /// reported `forwarded_requests` without byte counters.
    pub fn estimated_upstream_bytes(&self) -> u64 {
        let metered = self.effective_upstream_bytes();
        if metered > 0 {
            metered
        } else {
            self.forwarded_requests
                .saturating_mul(ESTIMATED_BYTES_PER_UNMETERED_FORWARDED_REQ)
        }
    }

    /// Returns `true` when forwarded requests were reported without metered upstream byte counters.
    pub fn is_upstream_unmetered(&self) -> bool {
        self.effective_upstream_bytes() == 0 && self.forwarded_requests > 0
    }

    /// Returns the reason code if this residential report exhibits heavy upstream bytes or excessive forwarded requests.
    pub fn heavy_residential_reason(&self) -> Option<&'static str> {
        if !self.is_residential_pool() {
            return None;
        }
        if self.effective_upstream_bytes() >= HEAVY_RESI_UPSTREAM_REPORT_BYTES {
            return Some("upstream_bytes_exceeded");
        }
        if self.forwarded_requests >= HEAVY_RESI_FORWARDED_REQUESTS {
            return Some("high_forwarded_requests");
        }
        None
    }

    /// Returns `true` when this report belongs to a residential pool and exceeds byte or forwarded-request thresholds.
    pub fn is_heavy_residential_usage(&self) -> bool {
        self.heavy_residential_reason().is_some()
    }

    /// Returns `true` if any numeric telemetry counter is non-zero.
    pub fn has_any_counters(&self) -> bool {
        self.blocked_requests > 0
            || self.forwarded_requests > 0
            || self.direct_bypassed_requests > 0
            || self.bytes_saved > 0
            || self.upstream_bytes_used > 0
            || self.bytes_tx > 0
            || self.bytes_rx > 0
            || self.cache_hits > 0
            || self.cache_bytes_saved > 0
    }

    /// Returns `true` when `self` looks like a cumulative continuation (or exact replay) of `prev`.
    pub fn is_monotonic_superset_of(&self, prev: &Self) -> bool {
        prev.has_any_counters()
            && self.blocked_requests >= prev.blocked_requests
            && self.forwarded_requests >= prev.forwarded_requests
            && self.direct_bypassed_requests >= prev.direct_bypassed_requests
            && self.bytes_saved >= prev.bytes_saved
            && self.upstream_bytes_used >= prev.upstream_bytes_used
            && self.bytes_tx >= prev.bytes_tx
            && self.bytes_rx >= prev.bytes_rx
            && self.cache_hits >= prev.cache_hits
            && self.cache_bytes_saved >= prev.cache_bytes_saved
    }

    /// Computes the non-negative delta from a prior cumulative watermark `prev`.
    pub fn delta_since(&self, prev: &Self) -> Self {
        Self {
            pool_key: self.pool_key.clone(),
            blocked_requests: self.blocked_requests.saturating_sub(prev.blocked_requests),
            forwarded_requests: self
                .forwarded_requests
                .saturating_sub(prev.forwarded_requests),
            direct_bypassed_requests: self
                .direct_bypassed_requests
                .saturating_sub(prev.direct_bypassed_requests),
            bytes_saved: self.bytes_saved.saturating_sub(prev.bytes_saved),
            upstream_bytes_used: self
                .upstream_bytes_used
                .saturating_sub(prev.upstream_bytes_used),
            bytes_tx: self.bytes_tx.saturating_sub(prev.bytes_tx),
            bytes_rx: self.bytes_rx.saturating_sub(prev.bytes_rx),
            cache_hits: self.cache_hits.saturating_sub(prev.cache_hits),
            cache_bytes_saved: self
                .cache_bytes_saved
                .saturating_sub(prev.cache_bytes_saved),
        }
    }

    /// Formats a concise telemetry breakdown distinguishing saved bytes from actual (or estimated) upstream usage.
    pub fn format_telemetry_summary(&self) -> Option<String> {
        let upstream_used = self.effective_upstream_bytes();
        let mut parts = Vec::with_capacity(6);
        if self.bytes_saved > 0 {
            parts.push(format!("saved {}", format_bytes_compact(self.bytes_saved)));
        }
        if upstream_used > 0 {
            parts.push(format!("upstream {}", format_bytes_compact(upstream_used)));
        } else if self.forwarded_requests > 0 {
            parts.push(format!(
                "~{} est. upstream",
                format_bytes_compact(self.estimated_upstream_bytes())
            ));
        }
        if self.blocked_requests > 0 {
            parts.push(format!("{} blocked", self.blocked_requests));
        }
        if self.forwarded_requests > 0 {
            parts.push(format!("{} fwd", self.forwarded_requests));
        }
        if self.direct_bypassed_requests > 0 {
            parts.push(format!("{} direct", self.direct_bypassed_requests));
        }
        if self.cache_hits > 0 {
            parts.push(format!("{} cache", self.cache_hits));
        }
        if parts.is_empty() {
            return None;
        }
        let mut summary = parts.join(", ");
        match self.heavy_residential_reason() {
            Some("upstream_bytes_exceeded") => summary.push_str(" [Heavy RESI Usage]"),
            Some("high_forwarded_requests") => summary.push_str(" [Heavy RESI Requests]"),
            _ => {}
        }
        Some(summary)
    }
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
    pub aborted_heavy_streams: u64,
    #[serde(default)]
    pub unmetered_forwarded_requests: u64,
    #[serde(default)]
    pub estimated_unmetered_upstream_bytes: u64,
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
            self.upstream_bytes_used = self.upstream_bytes_used.saturating_add(total);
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

    /// Records an aborted heavy/video stream terminated by `TunnelBudgetPolicy` or Layer-2 MIME Guard.
    pub fn record_aborted_heavy_stream(&mut self, estimated_saved_bytes: u64) {
        self.aborted_heavy_streams = self.aborted_heavy_streams.saturating_add(1);
        self.blocked_requests = self.blocked_requests.saturating_add(1);
        self.bytes_saved = self.bytes_saved.saturating_add(estimated_saved_bytes);
        self.recompute_cost_saved();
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

    /// Sums metered wire bytes (`tx + rx`) attributed specifically to residential/mobile pools.
    pub fn residential_upstream_bytes(&self) -> u64 {
        self.pool_stats
            .iter()
            .filter(|(pool, _)| super::proxy_types::is_residential_pool_or_tag(pool))
            .map(|(_, st)| st.bytes_tx.saturating_add(st.bytes_rx))
            .fold(0u64, u64::saturating_add)
    }

    /// Returns the highest consistent metered upstream byte count across
    /// `upstream_bytes_used`, `bytes_tx + bytes_rx`, and non-`direct` `pool_stats`.
    pub fn reconciled_metered_upstream_bytes(&self) -> u64 {
        let non_direct_pool_bytes = self
            .pool_stats
            .iter()
            .filter(|(pool, _)| !pool.eq_ignore_ascii_case("direct"))
            .map(|(_, st)| st.bytes_tx.saturating_add(st.bytes_rx))
            .fold(0u64, u64::saturating_add);
        self.upstream_bytes_used
            .max(self.bytes_tx.saturating_add(self.bytes_rx))
            .max(non_direct_pool_bytes)
    }

    /// Repairs historical or split-counter desync where `upstream_bytes_used` lags behind
    /// `bytes_tx + bytes_rx` or non-`direct` `pool_stats`.
    pub fn reconcile_upstream_counters(&mut self) {
        self.upstream_bytes_used = self.reconciled_metered_upstream_bytes();
    }

    /// Combines metered upstream bytes with conservative estimates for client-reported
    /// `direct-proxy`/unintercepted requests lacking wire byte counters.
    pub fn effective_upstream_bytes_with_estimates(&self) -> u64 {
        self.reconciled_metered_upstream_bytes()
            .saturating_add(self.estimated_unmetered_upstream_bytes)
    }

    /// Aggregates proxy health/run feedback (and optional client-side route-blocking
    /// telemetry) from `POST /proxies/report` into cumulative [`FlowMetrics`].
    pub fn record_client_report(&mut self, report: &ProxyReportMetrics) {
        let explicit_events = report
            .blocked_requests
            .saturating_add(report.forwarded_requests)
            .saturating_add(report.direct_bypassed_requests);
        let pool_name = if report.pool_key.trim().is_empty() {
            "direct-proxy"
        } else {
            report.pool_key.trim()
        };

        let entry = self.pool_stats.entry(pool_name.to_string()).or_default();
        if explicit_events == 0 {
            self.total_requests = self.total_requests.saturating_add(1);
            self.forwarded_requests = self.forwarded_requests.saturating_add(1);
            entry.requests = entry.requests.saturating_add(1);
        } else {
            self.total_requests = self.total_requests.saturating_add(explicit_events);
            self.blocked_requests = self
                .blocked_requests
                .saturating_add(report.blocked_requests);
            self.forwarded_requests = self
                .forwarded_requests
                .saturating_add(report.forwarded_requests);
            self.direct_bypassed_requests = self
                .direct_bypassed_requests
                .saturating_add(report.direct_bypassed_requests);
            entry.requests = entry.requests.saturating_add(explicit_events);
        }

        let transfer_bytes = report.bytes_tx.saturating_add(report.bytes_rx);
        let upstream_used = if report.upstream_bytes_used > 0 {
            report.upstream_bytes_used
        } else {
            transfer_bytes
        };
        self.bytes_saved = self.bytes_saved.saturating_add(report.bytes_saved);
        self.upstream_bytes_used = self.upstream_bytes_used.saturating_add(upstream_used);
        if upstream_used > 0 && transfer_bytes == 0 {
            self.bytes_rx = self.bytes_rx.saturating_add(upstream_used);
            entry.bytes_rx = entry.bytes_rx.saturating_add(upstream_used);
        } else {
            self.bytes_tx = self.bytes_tx.saturating_add(report.bytes_tx);
            self.bytes_rx = self.bytes_rx.saturating_add(report.bytes_rx);
            entry.bytes_tx = entry.bytes_tx.saturating_add(report.bytes_tx);
            entry.bytes_rx = entry.bytes_rx.saturating_add(report.bytes_rx);
        }
        if upstream_used == 0 && report.forwarded_requests > 0 {
            self.unmetered_forwarded_requests = self
                .unmetered_forwarded_requests
                .saturating_add(report.forwarded_requests);
            self.estimated_unmetered_upstream_bytes = self
                .estimated_unmetered_upstream_bytes
                .saturating_add(report.estimated_upstream_bytes());
        }
        self.cache_hits = self.cache_hits.saturating_add(report.cache_hits);
        self.cache_bytes_saved = self
            .cache_bytes_saved
            .saturating_add(report.cache_bytes_saved);

        self.recompute_cost_saved();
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_report_metrics_empty_telemetry_produces_no_summary() {
        let report = ProxyReportMetrics {
            pool_key: "residential".to_string(),
            ..Default::default()
        };
        assert_eq!(report.effective_upstream_bytes(), 0);
        assert!(!report.is_heavy_residential_usage());
        assert_eq!(report.format_telemetry_summary(), None);
    }

    #[test]
    fn test_report_metrics_heavy_residential_threshold_and_pool_scoping() {
        let below_threshold = ProxyReportMetrics {
            pool_key: "residential".to_string(),
            upstream_bytes_used: HEAVY_RESI_UPSTREAM_REPORT_BYTES - 1,
            ..Default::default()
        };
        assert!(!below_threshold.is_heavy_residential_usage());

        let at_threshold_resi = ProxyReportMetrics {
            pool_key: "RESI".to_string(),
            bytes_tx: 2 * 1024 * 1024,
            bytes_rx: 8 * 1024 * 1024,
            ..Default::default()
        };
        assert_eq!(
            at_threshold_resi.effective_upstream_bytes(),
            HEAVY_RESI_UPSTREAM_REPORT_BYTES
        );
        assert!(at_threshold_resi.is_heavy_residential_usage());
        let summary = at_threshold_resi
            .format_telemetry_summary()
            .expect("summary present");
        assert!(summary.contains("upstream 10.00 MB"));
        assert!(summary.contains("[Heavy RESI Usage]"));

        let datacenter_heavy = ProxyReportMetrics {
            pool_key: "surfshark".to_string(),
            upstream_bytes_used: 50 * 1024 * 1024,
            ..Default::default()
        };
        assert!(!datacenter_heavy.is_heavy_residential_usage());
    }

    #[test]
    fn test_report_metrics_formats_all_counters_cleanly() {
        let report = ProxyReportMetrics {
            pool_key: "residential".to_string(),
            bytes_saved: 53_445_918,
            upstream_bytes_used: 512 * 1024,
            blocked_requests: 42,
            forwarded_requests: 8,
            direct_bypassed_requests: 3,
            cache_hits: 5,
            ..Default::default()
        };
        assert!(!report.is_heavy_residential_usage());
        assert_eq!(
            report.format_telemetry_summary().as_deref(),
            Some("saved 50.97 MB, upstream 512.0 KB, 42 blocked, 8 fwd, 3 direct, 5 cache")
        );
    }

    #[test]
    fn test_report_metrics_flags_unmetered_high_forwarded_requests_and_computes_delta() {
        let unmetered = ProxyReportMetrics {
            pool_key: "residential".to_string(),
            bytes_saved: 84_745_912,
            blocked_requests: 1_856,
            forwarded_requests: 598,
            ..Default::default()
        };
        assert!(unmetered.is_upstream_unmetered());
        assert_eq!(
            unmetered.estimated_upstream_bytes(),
            598 * ESTIMATED_BYTES_PER_UNMETERED_FORWARDED_REQ
        );
        assert_eq!(
            unmetered.heavy_residential_reason(),
            Some("high_forwarded_requests")
        );
        let summary = unmetered
            .format_telemetry_summary()
            .expect("summary present");
        assert!(summary.contains("est. upstream"));
        assert!(summary.contains("[Heavy RESI Requests]"));

        let next = ProxyReportMetrics {
            pool_key: "residential".to_string(),
            bytes_saved: 100_000_000,
            blocked_requests: 2_000,
            forwarded_requests: 650,
            ..Default::default()
        };
        assert!(next.is_monotonic_superset_of(&unmetered));
        let delta = next.delta_since(&unmetered);
        assert_eq!(delta.bytes_saved, 15_254_088);
        assert_eq!(delta.blocked_requests, 144);
        assert_eq!(delta.forwarded_requests, 52);
    }

    #[test]
    fn test_flow_metrics_tracks_unmetered_reports_and_residential_pool_split() {
        let mut metrics = FlowMetrics::new(3.5);
        metrics.record_upstream_transfer("residential", 12 * 1024 * 1024, 188 * 1024 * 1024);
        metrics.record_upstream_transfer("surfshark", 2 * 1024 * 1024, 20 * 1024 * 1024);

        assert_eq!(metrics.residential_upstream_bytes(), 200 * 1024 * 1024);
        assert_eq!(metrics.upstream_bytes_used, 222 * 1024 * 1024);

        let unmetered = ProxyReportMetrics {
            pool_key: "residential".to_string(),
            bytes_saved: 134 * 1024 * 1024,
            blocked_requests: 3093,
            forwarded_requests: 1223,
            cache_hits: 6,
            cache_bytes_saved: 4 * 1024,
            ..Default::default()
        };
        metrics.record_client_report(&unmetered);

        assert_eq!(metrics.unmetered_forwarded_requests, 1223);
        assert_eq!(
            metrics.estimated_unmetered_upstream_bytes,
            1223 * ESTIMATED_BYTES_PER_UNMETERED_FORWARDED_REQ
        );
        assert_eq!(
            metrics.effective_upstream_bytes_with_estimates(),
            (222 * 1024 * 1024) + (1223 * ESTIMATED_BYTES_PER_UNMETERED_FORWARDED_REQ)
        );
        assert_eq!(format_bytes_compact(metrics.cache_bytes_saved), "4.0 KB");
    }
}
