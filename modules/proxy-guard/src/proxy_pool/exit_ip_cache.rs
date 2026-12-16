//! Bounded 15-Minute Sticky Exit-IP Cache (`(proxy_id, sticky_session_token) -> exit_ip`).
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).
//! Eliminates per-session Camoufox `geoip=True` external IP lookup probes over pay-per-GB
//! residential proxies by returning a cached verified `exit_ip` directly in `/proxies/lease`
//! and `/proxies/next` responses (`LEAK-4`).

use super::identity::now_epoch_secs;
use crate::domain::evict_oldest_by_key;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

/// Default sticky Exit-IP cache TTL (`15 minutes`, aligned with sticky residential session TTL).
pub const DEFAULT_EXIT_IP_CACHE_TTL_SECS: u64 = 900;
const MAX_EXIT_IP_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone)]
struct ExitIpEntry {
    exit_ip: String,
    expires_at_epoch_secs: u64,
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

    /// Caches a validated Exit IP for `(proxy_id, session_token)` with bounded TTL (default 15m).
    /// Malformed or non-IP strings are rejected (fail closed).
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
            if map.len() >= MAX_EXIT_IP_CACHE_ENTRIES && !map.contains_key(&key) {
                map.retain(|_, v| v.expires_at_epoch_secs > now);
                if map.len() >= MAX_EXIT_IP_CACHE_ENTRIES {
                    evict_oldest_by_key(&mut map, MAX_EXIT_IP_CACHE_ENTRIES, |_, v| {
                        v.expires_at_epoch_secs
                    });
                }
            }
            map.insert(
                key,
                ExitIpEntry {
                    exit_ip: ip_trimmed.to_string(),
                    expires_at_epoch_secs: now.saturating_add(ttl),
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
        (entry.expires_at_epoch_secs > now).then(|| entry.exit_ip.clone())
    }

    /// Returns any non-expired cached Exit IP for `proxy_id` across sticky sessions,
    /// preferring the default unscoped entry and falling back to the freshest active entry.
    /// Used exclusively for zero-byte passive health reporting (`POST /proxies/test-all`).
    pub(super) fn get_any_live_for_proxy(&self, proxy_id: &str) -> Option<String> {
        let pid = norm_proxy_key(proxy_id);
        if pid.is_empty() {
            return None;
        }
        let now = now_epoch_secs();
        let map = self.entries.read().ok()?;
        if let Some(entry) = map.get(&(pid.clone(), String::new())) {
            if entry.expires_at_epoch_secs > now {
                return Some(entry.exit_ip.clone());
            }
        }
        map.iter()
            .filter(|((k_pid, _), v)| *k_pid == pid && v.expires_at_epoch_secs > now)
            .max_by_key(|(_, v)| v.expires_at_epoch_secs)
            .map(|(_, v)| v.exit_ip.clone())
    }

    /// Invalidates cached Exit IP for `(proxy_id, session_token)` — or all sessions for `proxy_id`
    /// when `session_token` is `None`.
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
        // Distinct session must never cross-read another sticky session's Exit IP
        assert_eq!(cache.get("proxy-a:9521", Some("sess-2")), None);

        cache.invalidate("proxy-a:9521", Some("sess-1"));
        assert_eq!(cache.get("proxy-a:9521", Some("sess-1")), None);
    }
}
