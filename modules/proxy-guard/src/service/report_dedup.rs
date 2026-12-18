//! Lease Report Telemetry Normalization & Cross-Session Cumulative Watermark Dedup.
//!
//! Clean Architecture: Application Layer Submodule (`service::report_dedup`).

use super::{current_epoch_secs, ProxyGuardService};
use crate::domain::ProxyReportMetrics;
use serde_json::Value;

const SESSION_TOKEN_MARKERS: &[&str] = &[
    "-session-",
    "_session_",
    "~session-",
    "-sess-",
    "-sessid-",
    "_sid.",
];

/// Strips rotating sticky-session tokens (`-session-`, `_session_`, `~session-`, `-sess-`,
/// `-sessid-`, `_sid.`) so cross-session duplicate reports for the same proxy family map to one key.
pub(super) fn canonical_proxy_family(proxy_id_lower: &str) -> String {
    for marker in SESSION_TOKEN_MARKERS {
        if let Some(pos) = proxy_id_lower.find(marker) {
            let after_marker = &proxy_id_lower[pos + marker.len()..];
            let token_end = after_marker
                .find(['-', '_', '~', ':', '/'])
                .unwrap_or(after_marker.len());
            let mut out = String::with_capacity(proxy_id_lower.len());
            out.push_str(&proxy_id_lower[..pos]);
            out.push_str(&after_marker[token_end..]);
            return out;
        }
    }
    proxy_id_lower.to_string()
}

/// Returns `true` when the client indicates traffic already flowed through `:3128` (`via_interceptor`).
pub(crate) fn is_via_interceptor_report(body: &Value) -> bool {
    body.get("via_interceptor").and_then(Value::as_bool) == Some(true)
        || body.get("mode").and_then(Value::as_str).is_some_and(|m| {
            matches!(
                m.trim().to_ascii_lowercase().as_str(),
                "intercept" | "guard" | "optimized"
            )
        })
}

/// Returns `true` when the caller explicitly declares per-session (non-cumulative) counters.
pub(crate) fn is_explicit_per_session_report(body: &Value) -> bool {
    body.get("cumulative").and_then(Value::as_bool) == Some(false)
        || body.get("pre_intercept_savings").and_then(Value::as_bool) == Some(true)
        || body
            .get("metrics_mode")
            .and_then(Value::as_str)
            .is_some_and(|m| {
                matches!(
                    m.trim().to_ascii_lowercase().as_str(),
                    "delta" | "session" | "per_session"
                )
            })
}

fn should_preserve_pre_intercept_savings(body: &Value, report: &ProxyReportMetrics) -> bool {
    let explicit_pre_intercept =
        body.get("pre_intercept_savings").and_then(Value::as_bool) == Some(true);
    let zero_wire_counters = report.forwarded_requests == 0
        && report.upstream_bytes_used == 0
        && report.bytes_tx == 0
        && report.bytes_rx == 0;
    let has_savings_counters = report.bytes_saved > 0
        || report.blocked_requests > 0
        || report.direct_bypassed_requests > 0
        || report.cache_hits > 0
        || report.cache_bytes_saved > 0;
    explicit_pre_intercept || (zero_wire_counters && has_savings_counters)
}

impl ProxyGuardService {
    pub(super) fn clear_report_dedup_state(&self) {
        if let Ok(mut map) = self.session_report_watermarks.lock() {
            map.clear();
        }
        if let Ok(mut fam) = self.family_report_watermarks.lock() {
            fam.clear();
        }
        if let Ok(mut sigs) = self.recent_report_signatures.lock() {
            sigs.clear();
        }
    }

    /// Resolves effective report metrics for `POST /proxies/report`:
    /// suppresses client-side wire/forwarded counters when `via_interceptor` is set (already metered on `:3128`),
    /// while preserving pre-`:3128` client-side savings (`pre_intercept_savings: true` or zero-wire savings reports)
    /// and deduplicating cumulative or replayed reports across session/family watermarks.
    /// Returns `(effective_report, delta_applied, skip_metrics_record)`.
    pub fn prepare_report_metrics(
        &self,
        body: &Value,
        proxy_id: &str,
        session_id: Option<&str>,
        explicit_cumulative: bool,
        report: ProxyReportMetrics,
    ) -> (ProxyReportMetrics, bool, bool) {
        let explicit_per_session = !explicit_cumulative && is_explicit_per_session_report(body);
        if is_via_interceptor_report(body) {
            if !should_preserve_pre_intercept_savings(body, &report) {
                let zeroed = ProxyReportMetrics {
                    pool_key: report.pool_key,
                    ..Default::default()
                };
                return (zeroed, false, true);
            }
            let pre_intercept_only = ProxyReportMetrics {
                pool_key: report.pool_key,
                blocked_requests: report.blocked_requests,
                forwarded_requests: 0,
                direct_bypassed_requests: report.direct_bypassed_requests,
                bytes_saved: report.bytes_saved,
                upstream_bytes_used: 0,
                bytes_tx: 0,
                bytes_rx: 0,
                cache_hits: report.cache_hits,
                cache_bytes_saved: report.cache_bytes_saved,
            };
            let (effective, delta_applied) = self.normalize_report_metrics_with_mode(
                proxy_id,
                session_id,
                explicit_cumulative,
                explicit_per_session,
                pre_intercept_only,
            );
            let skip_record = !effective.has_any_counters();
            return (effective, delta_applied, skip_record);
        }
        let (effective, delta_applied) = self.normalize_report_metrics_with_mode(
            proxy_id,
            session_id,
            explicit_cumulative,
            explicit_per_session,
            report,
        );
        let skip_record = delta_applied && !effective.has_any_counters();
        (effective, delta_applied, skip_record)
    }

    /// Deduplicates cumulative or retried `POST /proxies/report` counters for concrete per-session
    /// leases (or callers passing `cumulative: true`) so `FlowMetrics` records only the net delta,
    /// and suppresses identical cross-session replays for the same proxy family within 60 seconds.
    pub fn normalize_report_metrics_for_lease(
        &self,
        proxy_id: &str,
        session_id: Option<&str>,
        explicit_cumulative: bool,
        report: ProxyReportMetrics,
    ) -> (ProxyReportMetrics, bool) {
        self.normalize_report_metrics_with_mode(
            proxy_id,
            session_id,
            explicit_cumulative,
            false,
            report,
        )
    }

    fn normalize_report_metrics_with_mode(
        &self,
        proxy_id: &str,
        session_id: Option<&str>,
        explicit_cumulative: bool,
        explicit_per_session: bool,
        report: ProxyReportMetrics,
    ) -> (ProxyReportMetrics, bool) {
        const REPORT_WATERMARK_TTL_SECS: u64 = 3_600;
        const CROSS_SESSION_REPLAY_WINDOW_SECS: u64 = 60;
        const MAX_WATERMARK_ENTRIES: usize = 512;

        let id_low = proxy_id.to_ascii_lowercase();
        let has_session_token = SESSION_TOKEN_MARKERS.iter().any(|m| id_low.contains(m));
        if !(explicit_cumulative
            || explicit_per_session
            || session_id.is_some()
            || has_session_token)
        {
            return (report, false);
        }

        let now = current_epoch_secs();
        let significant_for_cross_session = !explicit_per_session
            && (report.bytes_saved >= 1024 * 1024
                || report.blocked_requests >= 50
                || report.forwarded_requests >= 50
                || report.effective_upstream_bytes() >= 1024 * 1024);
        if report.has_any_counters() && significant_for_cross_session {
            let family = canonical_proxy_family(&id_low);
            let sig = format!(
                "{family}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                report.bytes_saved,
                report.blocked_requests,
                report.forwarded_requests,
                report.direct_bypassed_requests,
                report.upstream_bytes_used,
                report.bytes_tx,
                report.bytes_rx,
                report.cache_hits,
                report.cache_bytes_saved,
            );
            if let Ok(mut sigs) = self.recent_report_signatures.lock() {
                if sigs.len() >= MAX_WATERMARK_ENTRIES {
                    sigs.retain(|_, ts| now.saturating_sub(*ts) < CROSS_SESSION_REPLAY_WINDOW_SECS);
                    if sigs.len() >= MAX_WATERMARK_ENTRIES {
                        crate::domain::evict_oldest_by_key(
                            &mut sigs,
                            MAX_WATERMARK_ENTRIES,
                            |_, ts| *ts,
                        );
                    }
                }
                if let Some(&prev_ts) = sigs.get(&sig) {
                    if now.saturating_sub(prev_ts) < CROSS_SESSION_REPLAY_WINDOW_SECS {
                        return (
                            ProxyReportMetrics {
                                pool_key: report.pool_key,
                                ..Default::default()
                            },
                            true,
                        );
                    }
                }
                sigs.insert(sig, now);
            }
        }

        let key = format!("{proxy_id}|{}", session_id.unwrap_or(""));
        if let Ok(mut map) = self.session_report_watermarks.lock() {
            if map.len() >= MAX_WATERMARK_ENTRIES {
                map.retain(|_, (ts, _)| now.saturating_sub(*ts) < REPORT_WATERMARK_TTL_SECS);
                if map.len() >= MAX_WATERMARK_ENTRIES {
                    crate::domain::evict_oldest_by_key(
                        &mut map,
                        MAX_WATERMARK_ENTRIES,
                        |_, (ts, _)| *ts,
                    );
                }
            }
            if let Some((prev_ts, prev_metrics)) = map.get(&key) {
                if now.saturating_sub(*prev_ts) < REPORT_WATERMARK_TTL_SECS
                    && (explicit_cumulative || report.is_monotonic_superset_of(prev_metrics))
                {
                    let delta = report.delta_since(prev_metrics);
                    if report.has_any_counters() {
                        map.insert(key, (now, report));
                    }
                    return (delta, true);
                }
            }
            if report.has_any_counters() {
                map.insert(key, (now, report.clone()));
            }
        }

        // Cross-session cumulative worker watermark: long-lived workers that rotate sticky
        // `-session-<hex>` tokens per lease while reporting cumulative lifetime counters
        // (`blocked_requests` / `forwarded_requests` / `bytes_saved`) are normalized per track.
        // Callers declaring `cumulative: false` / `pre_intercept_savings: true` report discrete
        // per-session totals and must NOT be subtracted against prior independent sessions.
        if !explicit_per_session
            && (explicit_cumulative || has_session_token)
            && report.has_any_counters()
        {
            const MAX_TRACKS_PER_FAMILY: usize = 8;
            let family = canonical_proxy_family(&id_low);
            if let Ok(mut fam_map) = self.family_report_watermarks.lock() {
                if fam_map.len() >= MAX_WATERMARK_ENTRIES && !fam_map.contains_key(&family) {
                    fam_map.retain(|_, tracks| {
                        tracks
                            .retain(|(ts, _)| now.saturating_sub(*ts) < REPORT_WATERMARK_TTL_SECS);
                        !tracks.is_empty()
                    });
                    if fam_map.len() >= MAX_WATERMARK_ENTRIES {
                        crate::domain::evict_oldest_by_key(
                            &mut fam_map,
                            MAX_WATERMARK_ENTRIES,
                            |_, tracks| tracks.iter().map(|(ts, _)| *ts).max().unwrap_or(0),
                        );
                    }
                }
                let tracks = fam_map.entry(family).or_default();
                tracks.retain(|(ts, _)| now.saturating_sub(*ts) < REPORT_WATERMARK_TTL_SECS);
                let best_match = tracks
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, prev))| {
                        let cumulative_scale = explicit_cumulative
                            || (prev.blocked_requests >= 500
                                && prev.bytes_saved >= 10 * 1024 * 1024);
                        cumulative_scale && report.is_monotonic_superset_of(prev)
                    })
                    .min_by_key(|(_, (_, prev))| {
                        report
                            .forwarded_requests
                            .saturating_sub(prev.forwarded_requests)
                            .saturating_add(
                                report
                                    .blocked_requests
                                    .saturating_sub(prev.blocked_requests),
                            )
                    })
                    .map(|(idx, _)| idx);

                if let Some(idx) = best_match {
                    let delta = report.delta_since(&tracks[idx].1);
                    tracks[idx] = (now, report);
                    return (delta, true);
                }
                if tracks.len() >= MAX_TRACKS_PER_FAMILY {
                    tracks.remove(0);
                }
                tracks.push((now, report.clone()));
            }
        }
        (report, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canonical_proxy_family_strips_sessid_and_sid_markers() {
        assert_eq!(
            canonical_proxy_family("gw.example.com:8000:user-sessid-abc123-country-us"),
            "gw.example.com:8000:user-country-us"
        );
        assert_eq!(
            canonical_proxy_family("gw.dataimpulse.com:823:di_user_cr.us_sid.deadbeef_ttl.10m"),
            "gw.dataimpulse.com:823:di_user_cr.us_ttl.10m"
        );
    }

    #[test]
    fn test_cross_session_cumulative_worker_tracks_emit_net_deltas() {
        use crate::proxy_pool::ProxyPool;
        use crate::storage::FileStorageAdapter;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("pg_cum_tracks_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let storage = Arc::new(FileStorageAdapter::new(&dir));
        let pool = Arc::new(ProxyPool::new(
            Arc::clone(&storage) as Arc<_>,
            crate::domain::ProxyRotationStrategy::LowestFailures,
        ));
        let svc = ProxyGuardService::new(Arc::clone(&storage) as Arc<_>, storage, pool, 3.5);

        let mk = |saved_mb: u64, blocked: u64, fwd: u64| ProxyReportMetrics {
            pool_key: "residential".to_string(),
            blocked_requests: blocked,
            forwarded_requests: fwd,
            bytes_saved: saved_mb * 1024 * 1024,
            ..Default::default()
        };

        let (_, d_a1) = svc.normalize_report_metrics_for_lease(
            "gw-us.bifrostnetwork.cc:9521:resi.eco-country-jp-session-c152c4ea5a47-ttl-300",
            None,
            false,
            mk(98, 2209, 777),
        );
        assert!(!d_a1);
        let (_, d_b1) = svc.normalize_report_metrics_for_lease(
            "gw-us.bifrostnetwork.cc:9521:resi.eco-country-jp-session-da02215cd3fe-ttl-300",
            None,
            false,
            mk(93, 2134, 1500),
        );
        assert!(!d_b1);

        let (rep_a2, d_a2) = svc.normalize_report_metrics_for_lease(
            "gw-us.bifrostnetwork.cc:9521:resi.eco-country-jp-session-bca5f530ad49-ttl-300",
            None,
            false,
            mk(113, 2556, 939),
        );
        assert!(d_a2);
        assert_eq!(rep_a2.blocked_requests, 347);
        assert_eq!(rep_a2.forwarded_requests, 162);
        assert!(!rep_a2.is_heavy_residential_usage());

        let (rep_b2, d_b2) = svc.normalize_report_metrics_for_lease(
            "gw-us.bifrostnetwork.cc:9521:resi.eco-country-jp-session-04bd9db2dc9e-ttl-300",
            None,
            false,
            mk(119, 2756, 1690),
        );
        assert!(d_b2);
        assert_eq!(rep_b2.blocked_requests, 622);
        assert_eq!(rep_b2.forwarded_requests, 190);
        assert!(!rep_b2.is_heavy_residential_usage());

        let (via_rep, via_delta, via_skip) = svc.prepare_report_metrics(
            &serde_json::json!({ "id": "p1", "success": true, "via_interceptor": true }),
            "p1",
            None,
            false,
            mk(99, 2000, 900),
        );
        assert!(!via_delta);
        assert!(via_skip);
        assert_eq!(via_rep.bytes_saved, 0);
        assert_eq!(via_rep.forwarded_requests, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
