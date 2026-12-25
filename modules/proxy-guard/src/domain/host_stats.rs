//! Per-host residential (RESI) traffic attribution.
//!
//! Clean Architecture: Core Domain Layer.
//! Answers "which destination hosts consume metered RESI bandwidth?" so operators can add
//! targeted `BypassDirect` / block rules. Bounded to [`MAX_RESI_HOST_ENTRIES`] hosts.

use super::metrics::{FlowMetrics, PoolTrafficStats};

/// Upper bound on tracked hosts; least-consuming hosts are evicted first, so ranking is
/// approximate once the map is full (newly seen low-volume hosts may be evicted early).
pub const MAX_RESI_HOST_ENTRIES: usize = 512;

/// One ranked row of per-host RESI usage.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ResiHostUsage<'a> {
    pub host: &'a str,
    pub requests: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub total_bytes: u64,
}

/// Normalizes `host[:port]` / `[v6]:port` into a lowercase hostname without port.
fn normalize_host(host_port: &str) -> Option<String> {
    let trimmed = host_port.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

impl FlowMetrics {
    /// Attributes metered RESI wire bytes to a destination host. Zero-byte transfers are ignored.
    pub fn record_resi_host_transfer(&mut self, host_port: &str, bytes_tx: u64, bytes_rx: u64) {
        if bytes_tx.saturating_add(bytes_rx) == 0 {
            return;
        }
        let Some(host) = normalize_host(host_port) else {
            return;
        };
        if !self.resi_host_stats.contains_key(&host)
            && self.resi_host_stats.len() >= MAX_RESI_HOST_ENTRIES
        {
            self.evict_smallest_resi_hosts();
        }
        let entry = self.resi_host_stats.entry(host).or_default();
        entry.requests = entry.requests.saturating_add(1);
        entry.bytes_tx = entry.bytes_tx.saturating_add(bytes_tx);
        entry.bytes_rx = entry.bytes_rx.saturating_add(bytes_rx);
    }

    /// Drops the lowest-usage quarter of tracked hosts to make room for new ones.
    pub(super) fn evict_smallest_resi_hosts(&mut self) {
        let mut totals: Vec<u64> = self
            .resi_host_stats
            .values()
            .map(|s| s.bytes_tx.saturating_add(s.bytes_rx))
            .collect();
        totals.sort_unstable();
        let cut_idx = totals.len() / 4;
        let threshold = totals.get(cut_idx).copied().unwrap_or(0);
        let mut removed = 0usize;
        self.resi_host_stats.retain(|_, s| {
            let keep =
                removed >= cut_idx.max(1) || s.bytes_tx.saturating_add(s.bytes_rx) > threshold;
            if !keep {
                removed += 1;
            }
            keep
        });
    }

    /// Returns the top `limit` hosts by metered RESI bytes (descending).
    pub fn top_resi_hosts(&self, limit: usize) -> Vec<ResiHostUsage<'_>> {
        let mut rows: Vec<ResiHostUsage<'_>> = self
            .resi_host_stats
            .iter()
            .map(|(host, s): (&String, &PoolTrafficStats)| ResiHostUsage {
                host: host.as_str(),
                requests: s.requests,
                bytes_tx: s.bytes_tx,
                bytes_rx: s.bytes_rx,
                total_bytes: s.bytes_tx.saturating_add(s.bytes_rx),
            })
            .collect();
        rows.sort_unstable_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.host.cmp(b.host)));
        rows.truncate(limit);
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_ranks_normalizes_and_bounds_hosts() {
        let mut m = FlowMetrics::default();
        m.record_resi_host_transfer("WWW.Example.com:443", 100, 900);
        m.record_resi_host_transfer("www.example.com", 0, 500);
        m.record_resi_host_transfer("[2001:db8::1]:443", 10, 10);
        m.record_resi_host_transfer("api.site.io:443", 0, 0);
        let top = m.top_resi_hosts(10);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].host, "www.example.com");
        assert_eq!(top[0].requests, 2);
        assert_eq!(top[0].total_bytes, 1500);
        assert_eq!(top[1].host, "2001:db8::1");

        for i in 0..(MAX_RESI_HOST_ENTRIES + 50) {
            m.record_resi_host_transfer(&format!("h{i}.test:443"), 1, 1);
        }
        assert!(m.resi_host_stats.len() <= MAX_RESI_HOST_ENTRIES);
        assert_eq!(m.top_resi_hosts(1)[0].host, "www.example.com");
    }
}
