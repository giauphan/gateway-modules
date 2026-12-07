//! Metrics & request log persistence flushing for `ProxyGuardService`.
//!
//! Clean Architecture: Application Layer (Submodule of `service`).

use super::ProxyGuardService;
use crate::domain::RequestLogEntry;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

impl ProxyGuardService {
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

    pub fn flush_metrics(&self) -> Result<(), String> {
        let _guard = self.metrics_lock.lock().map_err(|e| e.to_string())?;
        let metrics = self
            .cached_metrics
            .read()
            .map(|m| m.clone())
            .map_err(|e| e.to_string())?;
        self.metrics_repo.save_metrics(&metrics)?;
        self.dirty_metrics_count.store(0, Ordering::Relaxed);
        if let Ok(mut last) = self.last_metrics_flush.lock() {
            *last = Instant::now();
        }
        Ok(())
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
            self.dirty_metrics_count.store(0, Ordering::Relaxed);
            self.persist_latest_metrics();
        }
    }

    /// Persists the latest in-memory metrics under the metrics lock, preventing
    /// out-of-order writes or stale snapshots overwriting newer state.
    pub(super) fn persist_latest_metrics(&self) {
        if let Ok(_guard) = self.metrics_lock.lock() {
            if let Ok(metrics) = self.cached_metrics.read() {
                let snapshot = metrics.clone();
                drop(metrics);
                if let Err(e) = self.metrics_repo.save_metrics(&snapshot) {
                    eprintln!("[proxy-guard] Warning: Failed to persist metrics: {e}");
                } else if let Ok(mut last) = self.last_metrics_flush.lock() {
                    *last = Instant::now();
                }
            }
        }
    }
}
