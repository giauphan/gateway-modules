//! Bounded 15-Minute Sticky Exit-IP & Verified Probe Cache
//! (`(proxy_id, sticky_session_token) -> (exit_ip, verified_probe)`).
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Eliminates per-session Camoufox `geoip=True` external IP lookup probes over pay-per-GB
//! residential proxies (`LEAK-4`) and caches verified probe metadata (target URL & latency)
//! even when an HTTPS target (such as `https://services.sheerid.com/`) responds without an IP body.

use super::identity::now_epoch_secs;
use crate::domain::evict_oldest_by_key;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

/// Default sticky Exit-IP cache TTL (`15 minutes`, aligned with sticky residential session TTL).
pub const DEFAULT_EXIT_IP_CACHE_TTL_SECS: u64 = 900;
/// Default verified pre-lease probe cache TTL (`3 minutes`, strictly inside 5m sticky TTL).
pub const DEFAULT_VERIFIED_PROBE_TTL_SECS: u64 = 180;
const MAX_EXIT_IP_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone)]
struct VerifiedProbeEntry {
    probe_url: String,
    latency_ms: u64,
    expires_at_epoch_secs: u64,
}

#[derive(Debug, Clone)]
struct ExitIpEntry {
    exit_ip: String,
    expires_at_epoch_secs: u64,
    verified_probe: Option<VerifiedProbeEntry>,
}

fn entry_live_until(entry: &ExitIpEntry) -> u64 {
    let probe_exp = entry
        .verified_probe
        .as_ref()
        .map_or(0, |p| p.expires_at_epoch_secs);
    entry.expires_at_epoch_secs.max(probe_exp)
}

fn norm_proxy_key(proxy_id: &str) -> String {
    proxy_id.trim().to_ascii_lowercase()
}

fn norm_session_key(session_token: Option<&str>) -> String {
    session_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_default()
}

pub(super) struct ExitIpCache {
    entries: RwLock<HashMap<(String, String), ExitIpEntry>>,
}

impl ExitIpCache {
    pub(super) fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    fn make_room(
        map: &mut HashMap<(String, String), ExitIpEntry>,
        key: &(String, String),
        now: u64,
    ) {
        if map.len() >= MAX_EXIT_IP_CACHE_ENTRIES && !map.contains_key(key) {
            map.retain(|_, v| entry_live_until(v) > now);
            if map.len() >= MAX_EXIT_IP_CACHE_ENTRIES {
                evict_oldest_by_key(map, MAX_EXIT_IP_CACHE_ENTRIES, |_, v| entry_live_until(v));
            }
        }
    }

    /// Caches a validated Exit IP for `(proxy_id, session_token)` with bounded TTL (default 15m).
    /// Unprobed updates preserve an existing verified probe ONLY when `exit_ip` matches; fresh
    /// entries carry `verified_probe: None` so passive feedback never spoofs a latency probe.
    pub(super) fn record(
        &self,
        proxy_id: &str,
        session_token: Option<&str>,
        exit_ip: &str,
        ttl_secs: Option<u64>,
    ) {
        let pid = norm_proxy_key(proxy_id);
        let ip_trimmed = exit_ip.trim();
        if pid.is_empty() || ip_trimmed.parse::<IpAddr>().is_err() {
            return;
        }
        let tok = norm_session_key(session_token);
        let now = now_epoch_secs();
        let ttl = ttl_secs
            .unwrap_or(DEFAULT_EXIT_IP_CACHE_TTL_SECS)
            .clamp(30, 86_400);
        let key = (pid, tok);

        if let Ok(mut map) = self.entries.write() {
            Self::make_room(&mut map, &key, now);
            let preserved_probe = map.get(&key).and_then(|existing| {
                if existing.exit_ip == ip_trimmed {
                    existing
                        .verified_probe
                        .as_ref()
                        .filter(|p| p.expires_at_epoch_secs > now)
                        .cloned()
                } else {
                    None
                }
            });
            map.insert(
                key,
                ExitIpEntry {
                    exit_ip: ip_trimmed.to_string(),
                    expires_at_epoch_secs: now.saturating_add(ttl),
                    verified_probe: preserved_probe,
                },
            );
        }
    }

    /// Records a verified pre-lease probe `(probe_url, latency_ms)` with bounded TTL (default 180s),
    /// even when `exit_ip` is `None` (such as HTTPS 301/200 targets without an IP body).
    pub(super) fn record_verified_probe(
        &self,
        proxy_id: &str,
        session_token: Option<&str>,
        exit_ip: Option<&str>,
        probe_url: &str,
        latency_ms: u64,
        ttl_secs: Option<u64>,
    ) {
        let pid = norm_proxy_key(proxy_id);
        let probe_trimmed = probe_url.trim();
        if pid.is_empty() || probe_trimmed.is_empty() {
            return;
        }
        let tok = norm_session_key(session_token);
        let now = now_epoch_secs();
        let verified_ttl = ttl_secs
            .unwrap_or(DEFAULT_VERIFIED_PROBE_TTL_SECS)
            .clamp(15, 300);
        let valid_ip = exit_ip
            .map(str::trim)
            .filter(|ip| !ip.is_empty() && ip.parse::<IpAddr>().is_ok());
        let key = (pid, tok);

        if let Ok(mut map) = self.entries.write() {
            Self::make_room(&mut map, &key, now);
            let (entry_ip, entry_exp) = match valid_ip {
                Some(ip) => {
                    let ip_ttl = ttl_secs
                        .unwrap_or(DEFAULT_EXIT_IP_CACHE_TTL_SECS)
                        .clamp(30, 86_400);
                    (ip.to_string(), now.saturating_add(ip_ttl))
                }
                None => map
                    .get(&key)
                    .filter(|existing| {
                        !existing.exit_ip.is_empty() && existing.expires_at_epoch_secs > now
                    })
                    .map(|existing| (existing.exit_ip.clone(), existing.expires_at_epoch_secs))
                    .unwrap_or_else(|| (String::new(), 0)),
            };
            map.insert(
                key,
                ExitIpEntry {
                    exit_ip: entry_ip,
                    expires_at_epoch_secs: entry_exp,
                    verified_probe: Some(VerifiedProbeEntry {
                        probe_url: probe_trimmed.to_string(),
                        latency_ms,
                        expires_at_epoch_secs: now.saturating_add(verified_ttl),
                    }),
                },
            );
        }
    }

    /// Looks up a non-expired cached Exit IP for `(proxy_id, session_token)`.
    pub(super) fn get(&self, proxy_id: &str, session_token: Option<&str>) -> Option<String> {
        let pid = norm_proxy_key(proxy_id);
        if pid.is_empty() {
            return None;
        }
        let tok = norm_session_key(session_token);
        let now = now_epoch_secs();
        let map = self.entries.read().ok()?;
        let entry = map.get(&(pid, tok))?;
        (!entry.exit_ip.is_empty() && entry.expires_at_epoch_secs > now)
            .then(|| entry.exit_ip.clone())
    }

    /// Looks up a non-expired verified probe matching `expected_probe_url` and
    /// `latency_ms <= max_latency_ms`.
    pub(super) fn get_verified_probe(
        &self,
        proxy_id: &str,
        session_token: Option<&str>,
        expected_probe_url: &str,
        max_latency_ms: u64,
    ) -> Option<(Option<String>, u64)> {
        let pid = norm_proxy_key(proxy_id);
        let expected = expected_probe_url.trim();
        if pid.is_empty() || expected.is_empty() {
            return None;
        }
        let tok = norm_session_key(session_token);
        let now = now_epoch_secs();
        let map = self.entries.read().ok()?;
        let entry = map.get(&(pid, tok))?;
        let probe = entry.verified_probe.as_ref()?;
        if probe.expires_at_epoch_secs <= now
            || probe.probe_url != expected
            || probe.latency_ms > max_latency_ms
        {
            return None;
        }
        let live_ip = (!entry.exit_ip.is_empty() && entry.expires_at_epoch_secs > now)
            .then(|| entry.exit_ip.clone());
        Some((live_ip, probe.latency_ms))
    }

    /// Returns any non-expired cached Exit IP for `proxy_id` across sticky sessions.
    pub(super) fn get_any_live_for_proxy(&self, proxy_id: &str) -> Option<String> {
        let pid = norm_proxy_key(proxy_id);
        if pid.is_empty() {
            return None;
        }
        let now = now_epoch_secs();
        let map = self.entries.read().ok()?;
        if let Some(entry) = map.get(&(pid.clone(), String::new())) {
            if !entry.exit_ip.is_empty() && entry.expires_at_epoch_secs > now {
                return Some(entry.exit_ip.clone());
            }
        }
        map.iter()
            .filter(|((k_pid, _), v)| {
                *k_pid == pid && !v.exit_ip.is_empty() && v.expires_at_epoch_secs > now
            })
            .max_by_key(|(_, v)| v.expires_at_epoch_secs)
            .map(|(_, v)| v.exit_ip.clone())
    }

    /// Invalidates cached Exit IP and verified probe metadata for `(proxy_id, session_token)` —
    /// or all sessions for `proxy_id` when `session_token` is `None`.
    pub(super) fn invalidate(&self, proxy_id: &str, session_token: Option<&str>) {
        let pid = norm_proxy_key(proxy_id);
        if pid.is_empty() {
            return;
        }
        if let Ok(mut map) = self.entries.write() {
            match session_token.map(str::trim).filter(|s| !s.is_empty()) {
                Some(tok) => {
                    map.remove(&(pid, tok.to_string()));
                }
                None => {
                    map.retain(|(k_pid, _), _| *k_pid != pid);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exit_ip_cache_records_isolates_sessions_and_rejects_invalid_ip() {
        let cache = ExitIpCache::new();
        cache.record("proxy-a:9521", Some("sess-1"), "not-an-ip", None);
        assert_eq!(cache.get("proxy-a:9521", Some("sess-1")), None);

        cache.record("proxy-a:9521", Some("sess-1"), "203.0.113.7", Some(900));
        assert_eq!(
            cache.get("proxy-a:9521", Some("sess-1")).as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(cache.get("proxy-a:9521", Some("sess-2")), None);

        cache.invalidate("proxy-a:9521", Some("sess-1"));
        assert_eq!(cache.get("proxy-a:9521", Some("sess-1")), None);
    }

    #[test]
    fn test_verified_probe_without_exit_ip_and_unprobed_feedback_isolation() {
        let cache = ExitIpCache::new();
        let url = "https://services.sheerid.com/";

        // Unprobed record() must never spoof a verified HTTPS probe
        cache.record("proxy-b:9521", Some("s1"), "198.51.100.1", Some(900));
        assert_eq!(
            cache.get_verified_probe("proxy-b:9521", Some("s1"), url, 5_000),
            None
        );

        // Verified probe without IP body preserves existing valid IP and gates by URL & latency
        cache.record_verified_probe("proxy-b:9521", Some("s1"), None, url, 420, Some(180));
        assert_eq!(
            cache.get_verified_probe("proxy-b:9521", Some("s1"), url, 500),
            Some((Some("198.51.100.1".to_string()), 420))
        );
        assert_eq!(
            cache.get_verified_probe("proxy-b:9521", Some("s1"), "http://api.ipify.org", 500),
            None
        );
        assert_eq!(
            cache.get_verified_probe("proxy-b:9521", Some("s1"), url, 350),
            None
        );
    }
}
