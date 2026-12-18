//! Metrics, checkpointing & request log persistence flushing for `ProxyGuardService`.
//!
//! Clean Architecture: Application Layer (Submodule of `service`).

use super::{current_epoch_secs, current_utc_time_str, ProxyGuardService};
use crate::domain::{FlowMetrics, MetricsCheckpoint, MetricsWindowDelta, RequestLogEntry};
use crate::ports::MetricsPort;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

impl ProxyGuardService {
    /// Returns the persisted non-destructive baseline checkpoint, if active.
    pub fn get_metrics_checkpoint(&self) -> Option<MetricsCheckpoint> {
        self.metrics_repo.load_metrics_checkpoint()
    }

    /// Snapshots and persists a non-destructive baseline checkpoint from live metrics.
    pub fn set_metrics_checkpoint(
        &self,
        label: Option<String>,
    ) -> Result<MetricsCheckpoint, String> {
        let _ = self.flush_dirty_state();
        self.reload_live_state();
        let metrics = self.get_metrics();
        let cp = MetricsCheckpoint::from_metrics(
            &metrics,
            label,
            current_epoch_secs(),
            current_utc_time_str(),
        );
        self.metrics_repo.save_metrics_checkpoint(Some(&cp))?;
        Ok(cp)
    }

    /// Clears any active baseline metrics checkpoint without modifying cumulative metrics.
    pub fn clear_metrics_checkpoint(&self) -> Result<(), String> {
        self.metrics_repo.save_metrics_checkpoint(None)
    }

    /// Re-anchors an existing checkpoint to `blank` when cumulative metrics are reset.
    pub(super) fn reanchor_checkpoint_on_reset(&self, blank: &FlowMetrics) {
        if let Some(prev) = self.metrics_repo.load_metrics_checkpoint() {
            let anchored = MetricsCheckpoint::from_metrics(
                blank,
                prev.label,
                current_epoch_secs(),
                current_utc_time_str(),
            );
            let _ = self.metrics_repo.save_metrics_checkpoint(Some(&anchored));
        }
    }

    /// Computes `(checkpoint, window_delta)` against `current` when a checkpoint is persisted.
    pub fn compute_checkpoint_delta_for(
        &self,
        current: &FlowMetrics,
    ) -> Option<(MetricsCheckpoint, MetricsWindowDelta)> {
        let cp = self.metrics_repo.load_metrics_checkpoint()?;
        let delta = cp.compute_delta(current, current_epoch_secs());
        Some((cp, delta))
    }

    /// Flushes pending in-memory metrics or logs only when mutations actually occurred,
    /// avoiding overwriting newer sibling-process state during read-only invocations.
    pub fn flush_dirty_state(&self) -> Result<(), String> {
        if self.dirty_metrics_count.load(Ordering::Relaxed) > 0 {
            self.flush_metrics()?;
        }
        if self.dirty_logs_count.load(Ordering::Relaxed) > 0 {
            self.flush_request_logs()?;
        }
        Ok(())
    }

    pub fn flush_request_logs(&self) -> Result<(), String> {
        let _persist_guard = self.logs_persist_lock.lock().map_err(|e| e.to_string())?;
        let items: Vec<RequestLogEntry> = self
            .request_logs
            .read()
            .map(|l| l.iter().cloned().collect())
            .map_err(|e| e.to_string())?;
        self.metrics_repo.save_request_logs(&items)?;
        self.dirty_logs_count.store(0, Ordering::Relaxed);
        if let Ok(mut last) = self.last_logs_flush.lock() {
            *last = Instant::now();
        }
        Ok(())
    }

    /// Atomically merges this process's accumulated delta into backing storage (`BEGIN IMMEDIATE`
    /// on SQLite) while preserving any concurrent in-flight increments inside this process.
    fn merge_and_sync_metrics_locked(&self) -> Result<(), String> {
        let cur_snap = self
            .cached_metrics
            .read()
            .map(|m| m.clone())
            .map_err(|e| e.to_string())?;
        let base_snap = self
            .last_persisted_metrics
            .read()
            .map(|m| m.clone())
            .map_err(|e| e.to_string())?;
        let delta = cur_snap.delta_since(&base_snap);
        let merged_db = self.metrics_repo.merge_metrics_delta(&delta)?;
        if let (Ok(mut live), Ok(mut base)) = (
            self.cached_metrics.write(),
            self.last_persisted_metrics.write(),
        ) {
            let in_flight = live.delta_since(&cur_snap);
            *base = merged_db.clone();
            let mut next_live = merged_db;
            next_live.add_delta(&in_flight);
            *live = next_live;
        }
        self.dirty_metrics_count.store(0, Ordering::Relaxed);
        if let Ok(mut last) = self.last_metrics_flush.lock() {
            *last = Instant::now();
        }
        Ok(())
    }

    pub fn flush_metrics(&self) -> Result<(), String> {
        let _guard = self.metrics_lock.lock().map_err(|e| e.to_string())?;
        self.merge_and_sync_metrics_locked()
    }

    /// Marks metrics dirty and persists when either the configured batch threshold
    /// or the max flush interval is reached, so short stdio sessions flush immediately
    /// while high-throughput proxy daemon mode avoids per-request disk I/O contention.
    pub(super) fn mark_metrics_dirty(&self) {
        let count = self.dirty_metrics_count.fetch_add(1, Ordering::Relaxed) + 1;
        let threshold = self.metrics_batch_threshold.load(Ordering::Relaxed).max(1);
        let interval =
            Duration::from_millis(self.metrics_flush_interval_ms.load(Ordering::Relaxed));
        let time_elapsed = count >= threshold
            || self
                .last_metrics_flush
                .lock()
                .map(|t| t.elapsed() >= interval)
                .unwrap_or(false);
        if time_elapsed {
            self.persist_latest_metrics();
        }
    }

    /// Merges the latest in-memory metrics delta under `metrics_lock`, preventing `:3128` daemon
    /// flushes from overwriting sibling `:20129` `POST /proxies/report` updates in SQLite.
    pub(super) fn persist_latest_metrics(&self) {
        if let Ok(_guard) = self.metrics_lock.lock() {
            if let Err(e) = self.merge_and_sync_metrics_locked() {
                eprintln!("[proxy-guard] Warning: Failed to persist metrics delta: {e}");
            }
        }
    }
}
