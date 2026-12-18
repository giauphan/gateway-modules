//! Non-Destructive Metrics Baseline Checkpoint & Windowed RESI Delta Value Objects.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).

use super::metrics::FlowMetrics;
use serde::{Deserialize, Serialize};

const BYTES_PER_MIB: f64 = 1_048_576.0;
const BYTES_PER_GIB: f64 = 1_073_741_824.0;

fn round_4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

fn round_2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn round_1(val: f64) -> f64 {
    (val * 10.0).round() / 10.0
}

/// Persisted non-destructive baseline snapshot for measuring RESI Used vs. RESI Saved deltas
/// across batch windows (`activate-queue`, `reload-expired`, post-deploy verification) without
/// resetting cumulative lifetime telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsCheckpoint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub created_at_epoch_secs: u64,
    pub created_at_utc: String,
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub forwarded_requests: u64,
    pub direct_bypassed_requests: u64,
    pub resi_requests: u64,
    pub resi_blocked_requests: u64,
    pub resi_bytes_saved: u64,
    pub resi_upstream_bytes: u64,
    pub resi_bytes_tx: u64,
    pub resi_bytes_rx: u64,
    pub metered_upstream_bytes: u64,
    pub non_resi_upstream_bytes: u64,
    pub cache_hits: u64,
    pub cache_bytes_saved: u64,
    pub aborted_heavy_streams: u64,
}

/// Computed delta between [`MetricsCheckpoint`] and current [`FlowMetrics`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsWindowDelta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub since_epoch_secs: u64,
    pub since_utc: String,
    pub elapsed_secs: u64,
    pub reanchored_after_reset: bool,
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub forwarded_requests: u64,
    pub direct_bypassed_requests: u64,
    pub resi_requests: u64,
    pub resi_blocked_requests: u64,
    pub resi_direct_bypassed_requests: u64,
    pub resi_bytes_saved: u64,
    pub mb_resi_saved: f64,
    pub gb_resi_saved: f64,
    pub resi_upstream_bytes: u64,
    pub mb_resi_upstream_used: f64,
    pub gb_resi_upstream_used: f64,
    pub resi_bytes_tx: u64,
    pub resi_bytes_rx: u64,
    pub metered_upstream_bytes: u64,
    pub non_resi_upstream_bytes: u64,
    pub cache_hits: u64,
    pub cache_bytes_saved: u64,
    pub aborted_heavy_streams: u64,
    pub resi_data_reduction_percentage: f64,
    pub resi_cost_saved_usd: f64,
}

impl MetricsCheckpoint {
    /// Captures a baseline checkpoint from `metrics` at `(now_secs, now_utc)`.
    #[must_use]
    pub fn from_metrics(
        metrics: &FlowMetrics,
        label: Option<String>,
        now_secs: u64,
        now_utc: String,
    ) -> Self {
        let metered_upstream_bytes = metrics.reconciled_metered_upstream_bytes();
        let resi_upstream_bytes = metrics.residential_upstream_bytes();
        let (resi_bytes_tx, resi_bytes_rx) = metrics.residential_tx_rx_bytes();
        let clean_label = label
            .map(|s| s.trim().chars().take(120).collect::<String>())
            .filter(|s| !s.is_empty());
        Self {
            label: clean_label,
            created_at_epoch_secs: now_secs,
            created_at_utc: now_utc,
            total_requests: metrics.total_requests,
            blocked_requests: metrics.blocked_requests,
            forwarded_requests: metrics.forwarded_requests,
            direct_bypassed_requests: metrics.direct_bypassed_requests,
            resi_requests: metrics.residential_requests(),
            resi_blocked_requests: metrics.effective_resi_blocked_requests(),
            resi_bytes_saved: metrics.effective_resi_bytes_saved(),
            resi_upstream_bytes,
            resi_bytes_tx,
            resi_bytes_rx,
            metered_upstream_bytes,
            non_resi_upstream_bytes: metered_upstream_bytes.saturating_sub(resi_upstream_bytes),
            cache_hits: metrics.cache_hits,
            cache_bytes_saved: metrics.cache_bytes_saved,
            aborted_heavy_streams: metrics.aborted_heavy_streams,
        }
    }

    /// Returns `true` if cumulative counters decreased because metrics were reset externally.
    #[must_use]
    pub fn needs_reanchor(&self, current: &FlowMetrics) -> bool {
        current.total_requests < self.total_requests
            || current.residential_upstream_bytes() < self.resi_upstream_bytes
            || current.effective_resi_bytes_saved() < self.resi_bytes_saved
    }

    /// Computes the non-negative window delta against `current`, automatically treating the
    /// baseline as post-reset zero if cumulative metrics were reset since checkpoint creation.
    #[must_use]
    pub fn compute_delta(&self, current: &FlowMetrics, now_secs: u64) -> MetricsWindowDelta {
        let reanchored = self.needs_reanchor(current);
        let cur_metered = current.reconciled_metered_upstream_bytes();
        let cur_resi_used = current.residential_upstream_bytes();
        let (cur_resi_tx, cur_resi_rx) = current.residential_tx_rx_bytes();
        let cur_non_resi = cur_metered.saturating_sub(cur_resi_used);
        let cur_resi_saved = current.effective_resi_bytes_saved();
        let cur_resi_blocked = current.effective_resi_blocked_requests();
        let cur_resi_reqs = current.residential_requests();

        let sub = |cur: u64, base: u64| {
            if reanchored {
                cur
            } else {
                cur.saturating_sub(base)
            }
        };

        let resi_bytes_saved = sub(cur_resi_saved, self.resi_bytes_saved);
        let resi_upstream_bytes = sub(cur_resi_used, self.resi_upstream_bytes);
        let direct_bypassed = sub(
            current.direct_bypassed_requests,
            self.direct_bypassed_requests,
        );
        let resi_denom = resi_bytes_saved.saturating_add(resi_upstream_bytes);
        let resi_pct = if resi_denom > 0 {
            round_1((resi_bytes_saved as f64 / resi_denom as f64) * 100.0)
        } else {
            0.0
        };
        let gb_saved_raw = resi_bytes_saved as f64 / BYTES_PER_GIB;

        MetricsWindowDelta {
            label: self.label.clone(),
            since_epoch_secs: self.created_at_epoch_secs,
            since_utc: self.created_at_utc.clone(),
            elapsed_secs: now_secs.saturating_sub(self.created_at_epoch_secs),
            reanchored_after_reset: reanchored,
            total_requests: sub(current.total_requests, self.total_requests),
            blocked_requests: sub(current.blocked_requests, self.blocked_requests),
            forwarded_requests: sub(current.forwarded_requests, self.forwarded_requests),
            direct_bypassed_requests: direct_bypassed,
            resi_requests: sub(cur_resi_reqs, self.resi_requests),
            resi_blocked_requests: sub(cur_resi_blocked, self.resi_blocked_requests),
            resi_direct_bypassed_requests: direct_bypassed,
            resi_bytes_saved,
            mb_resi_saved: round_2(resi_bytes_saved as f64 / BYTES_PER_MIB),
            gb_resi_saved: round_4(gb_saved_raw),
            resi_upstream_bytes,
            mb_resi_upstream_used: round_2(resi_upstream_bytes as f64 / BYTES_PER_MIB),
            gb_resi_upstream_used: round_4(resi_upstream_bytes as f64 / BYTES_PER_GIB),
            resi_bytes_tx: sub(cur_resi_tx, self.resi_bytes_tx),
            resi_bytes_rx: sub(cur_resi_rx, self.resi_bytes_rx),
            metered_upstream_bytes: sub(cur_metered, self.metered_upstream_bytes),
            non_resi_upstream_bytes: sub(cur_non_resi, self.non_resi_upstream_bytes),
            cache_hits: sub(current.cache_hits, self.cache_hits),
            cache_bytes_saved: sub(current.cache_bytes_saved, self.cache_bytes_saved),
            aborted_heavy_streams: sub(current.aborted_heavy_streams, self.aborted_heavy_streams),
            resi_data_reduction_percentage: resi_pct,
            resi_cost_saved_usd: round_4(gb_saved_raw * current.cost_per_gb_usd),
        }
    }
}
