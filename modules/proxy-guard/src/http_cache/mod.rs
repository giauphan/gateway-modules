//! Safe Bounded HTTP Response Cache (No MITM).
//!
//! Clean Architecture: Infrastructure Adapter Layer.
//! Caches strictly safe, repeatable plain-HTTP `GET`/`HEAD` responses (e.g. static API metadata,
//! school/organization lookups) with strict opt-in configuration, bounded LRU eviction,
//! `ETag` / `If-None-Match` revalidation, and mandatory bypass rules for auth/write/sensitive flows.

mod headers;

use headers::{
    extract_request_cache_scope, has_auth_or_cookie_header, has_sensitive_path,
    host_matches_domain, is_cacheable_status, is_never_cache_host,
    normalize_cached_response_connection_close, parse_response_cache_headers, request_has_no_store,
    resolve_ttl_secs,
};
pub use headers::{is_cached_response_encoding_compatible, is_not_modified_response};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

fn default_enabled() -> bool {
    true
}

fn default_max_entries() -> usize {
    1024
}

fn default_max_body_bytes() -> usize {
    4_194_304 // 4 MiB
}

fn default_ttl_secs() -> u64 {
    900
}

fn default_domain_ttl_overrides() -> HashMap<String, u64> {
    HashMap::from([
        ("cdn.jsdelivr.net".to_string(), 86_400),
        ("gstatic.com".to_string(), 86_400),
        ("ssl.gstatic.com".to_string(), 86_400),
        ("static.xx.fbcdn.net".to_string(), 86_400),
        ("js.stripe.com".to_string(), 3_600),
        ("content.sheerid.com".to_string(), 86_400),
        ("assets-resources.sheerid.com".to_string(), 86_400),
        ("orgsearch.sheerid.net".to_string(), 3_600),
        ("orgsearch.domain.example".to_string(), 3_600),
    ])
}

/// Configuration for the bounded HTTP response cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpCacheConfig {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_ttl_secs")]
    pub default_ttl_secs: u64,
    #[serde(default = "default_domain_ttl_overrides")]
    pub domain_ttl_overrides: HashMap<String, u64>,
    #[serde(default)]
    pub auth_whitelisted_domains: Vec<String>,
}

impl Default for HttpCacheConfig {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            max_entries: default_max_entries(),
            max_body_bytes: default_max_body_bytes(),
            default_ttl_secs: default_ttl_secs(),
            domain_ttl_overrides: default_domain_ttl_overrides(),
            auth_whitelisted_domains: Vec::new(),
        }
    }
}

impl HttpCacheConfig {
    /// Merges partial JSON updates (e.g. `{"enabled": false}`) onto the current configuration.
    pub fn merge_from_json(&self, patch: &serde_json::Value) -> Result<Self, String> {
        let mut base = serde_json::to_value(self).map_err(|e| e.to_string())?;
        let base_obj = base
            .as_object_mut()
            .ok_or_else(|| "Internal cache serialization error".to_string())?;
        let patch_obj = patch
            .as_object()
            .ok_or_else(|| "Cache config must be a JSON object".to_string())?;
        for (k, v) in patch_obj {
            base_obj.insert(k.clone(), v.clone());
        }
        serde_json::from_value::<Self>(base).map_err(|e| format!("Invalid cache config: {e}"))
    }
}

/// Cached raw HTTP/1.1 response bytes with expiration and optional `ETag`.
#[derive(Debug, Clone)]
pub struct CachedHttpResponse {
    pub raw_response: Arc<Vec<u8>>,
    pub etag: Option<String>,
    pub expires_at: Instant,
}

struct CacheEntry {
    response: CachedHttpResponse,
    last_access_seq: AtomicU64,
}

/// Result of querying the HTTP cache for a request key.
#[derive(Debug, Clone)]
pub enum CacheLookup {
    Hit(CachedHttpResponse),
    Revalidate {
        etag: String,
        entry: CachedHttpResponse,
    },
    Miss,
}

struct CacheState {
    config: HttpCacheConfig,
    entries: HashMap<String, CacheEntry>,
}

/// Thread-safe bounded LRU HTTP response cache.
pub struct HttpResponseCache {
    state: RwLock<CacheState>,
    access_seq: AtomicU64,
}

impl HttpResponseCache {
    pub fn new(config: HttpCacheConfig) -> Self {
        let cap = config.max_entries.min(4096);
        Self {
            state: RwLock::new(CacheState {
                config,
                entries: HashMap::with_capacity(cap),
            }),
            access_seq: AtomicU64::new(0),
        }
    }

    pub fn config(&self) -> HttpCacheConfig {
        self.state
            .read()
            .map(|s| s.config.clone())
            .unwrap_or_default()
    }

    pub fn update_config(&self, config: HttpCacheConfig) {
        if let Ok(mut s) = self.state.write() {
            if !config.enabled {
                s.entries.clear();
            } else {
                evict_to_limit(&mut s.entries, config.max_entries);
            }
            s.config = config;
        }
    }

    pub fn clear(&self) {
        if let Ok(mut s) = self.state.write() {
            s.entries.clear();
        }
    }

    pub fn len(&self) -> usize {
        self.state.read().map(|s| s.entries.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Checks whether a request is eligible for HTTP caching (mandatory safety gates).
    pub fn is_request_cacheable(&self, method: &str, url: &str, request_headers: &[u8]) -> bool {
        let state = match self.state.read() {
            Ok(s) => s,
            Err(_) => return false,
        };
        if !state.config.enabled {
            return false;
        }
        if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
            return false;
        }
        if has_sensitive_path(url) {
            return false;
        }
        let host = crate::rules_engine::extract_host(url);
        if is_never_cache_host(&host) {
            return false;
        }
        if has_auth_or_cookie_header(request_headers) {
            let whitelisted = state
                .config
                .auth_whitelisted_domains
                .iter()
                .any(|d| host_matches_domain(&host, d));
            if !whitelisted {
                return false;
            }
        }
        !request_has_no_store(request_headers)
    }

    /// Builds a deterministic cache key from method and normalized URL (stripping `#fragment`).
    pub fn cache_key(method: &str, url: &str) -> String {
        let clean_url = url.trim().split('#').next().unwrap_or("").trim();
        format!("{}:{}", method.to_ascii_uppercase(), clean_url)
    }

    /// Builds a request-scoped cache key that isolates `Authorization` / `Cookie` credentials
    /// (for `auth_whitelisted_domains`) and non-gzip `Accept-Encoding` preferences.
    pub fn cache_key_for_request(method: &str, url: &str, request_headers: &[u8]) -> String {
        let base = Self::cache_key(method, url);
        match extract_request_cache_scope(request_headers) {
            Some(scope) => format!("{base}|scope={scope}"),
            None => base,
        }
    }

    /// Looks up a cached response, returning `Hit`, `Revalidate` (if expired with ETag), or `Miss`.
    pub fn lookup(&self, key: &str) -> CacheLookup {
        let mut expired_without_etag = false;
        {
            let state = match self.state.read() {
                Ok(s) => s,
                Err(_) => return CacheLookup::Miss,
            };
            if !state.config.enabled {
                return CacheLookup::Miss;
            }
            let now = Instant::now();
            if let Some(entry) = state.entries.get(key) {
                let next_seq = self.access_seq.fetch_add(1, Ordering::Relaxed) + 1;
                entry.last_access_seq.fetch_max(next_seq, Ordering::Relaxed);
                if now < entry.response.expires_at {
                    return CacheLookup::Hit(entry.response.clone());
                }
                if let Some(ref etag) = entry.response.etag {
                    return CacheLookup::Revalidate {
                        etag: etag.clone(),
                        entry: entry.response.clone(),
                    };
                }
                expired_without_etag = true;
            }
        }

        if expired_without_etag {
            if let Ok(mut state) = self.state.write() {
                if let Some(entry) = state.entries.get(key) {
                    if Instant::now() >= entry.response.expires_at && entry.response.etag.is_none()
                    {
                        state.entries.remove(key);
                    }
                }
            }
        }
        CacheLookup::Miss
    }

    /// Stores a raw HTTP response if it satisfies status, completeness, size, and `Cache-Control` safety rules.
    pub fn store(&self, key: &str, url: &str, raw_response: &[u8]) -> bool {
        let mut state = match self.state.write() {
            Ok(s) => s,
            Err(_) => return false,
        };
        if !state.config.enabled || state.config.max_entries == 0 {
            return false;
        }
        let Some(header_end) = crate::proxy_server::utils::find_header_end(raw_response) else {
            return false;
        };
        let header_bytes = &raw_response[..header_end];
        let body_bytes = &raw_response[header_end..];
        let body_len = body_bytes.len();
        if body_len > state.config.max_body_bytes {
            return false;
        }
        let is_head = key.starts_with("HEAD:");
        if !is_head {
            if let Some(expected_len) =
                crate::proxy_server::utils::parse_content_length(header_bytes)
            {
                if body_len < expected_len {
                    return false;
                }
            } else if crate::proxy_server::utils::is_chunked_transfer_encoding(header_bytes)
                && !crate::proxy_server::is_chunked_body_complete(body_bytes)
            {
                return false;
            }
        }
        let Ok(header_str) = std::str::from_utf8(header_bytes) else {
            return false;
        };
        let Some(status_line) = header_str.lines().next() else {
            return false;
        };
        if !is_cacheable_status(status_line) {
            return false;
        }
        let (allow_cache, max_age_opt, etag) = parse_response_cache_headers(header_str);
        if !allow_cache {
            return false;
        }

        let host = crate::rules_engine::extract_host(url);
        let ttl_secs = resolve_ttl_secs(&state.config, &host, max_age_opt);
        if ttl_secs == 0 {
            return false;
        }

        let next_seq = self.access_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let max_entries = state.config.max_entries;
        if state.entries.len() >= max_entries && !state.entries.contains_key(key) {
            evict_to_limit(&mut state.entries, max_entries.saturating_sub(1));
        }

        let normalized_raw = normalize_cached_response_connection_close(header_str, body_bytes);
        state.entries.insert(
            key.to_string(),
            CacheEntry {
                response: CachedHttpResponse {
                    raw_response: Arc::new(normalized_raw),
                    etag,
                    expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                },
                last_access_seq: AtomicU64::new(next_seq),
            },
        );
        true
    }

    /// Refreshes TTL for a cached entry after an upstream `304 Not Modified` response.
    pub fn refresh_not_modified(&self, key: &str, url: &str) -> Option<CachedHttpResponse> {
        let mut state = self.state.write().ok()?;
        let host = crate::rules_engine::extract_host(url);
        let ttl_secs = resolve_ttl_secs(&state.config, &host, None);
        let next_seq = self.access_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let entry = state.entries.get_mut(key)?;
        entry.response.expires_at = Instant::now() + Duration::from_secs(ttl_secs.max(1));
        entry.last_access_seq.store(next_seq, Ordering::Relaxed);
        Some(entry.response.clone())
    }
}

impl crate::ports::HttpCachePort for HttpResponseCache {
    fn config(&self) -> HttpCacheConfig {
        HttpResponseCache::config(self)
    }

    fn update_config(&self, config: HttpCacheConfig) {
        HttpResponseCache::update_config(self, config);
    }

    fn clear(&self) {
        HttpResponseCache::clear(self);
    }

    fn is_request_cacheable(&self, method: &str, url: &str, request_headers: &[u8]) -> bool {
        HttpResponseCache::is_request_cacheable(self, method, url, request_headers)
    }

    fn lookup(&self, key: &str) -> CacheLookup {
        HttpResponseCache::lookup(self, key)
    }

    fn store(&self, key: &str, url: &str, raw_response: &[u8]) -> bool {
        HttpResponseCache::store(self, key, url, raw_response)
    }

    fn refresh_not_modified(&self, key: &str, url: &str) -> Option<CachedHttpResponse> {
        HttpResponseCache::refresh_not_modified(self, key, url)
    }
}

fn evict_to_limit(entries: &mut HashMap<String, CacheEntry>, max_entries: usize) {
    if entries.len() <= max_entries {
        return;
    }
    let remove_count = entries.len() - max_entries;
    if remove_count == 1 {
        let oldest_key = entries
            .iter()
            .min_by_key(|(_, v)| v.last_access_seq.load(Ordering::Relaxed))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest_key {
            entries.remove(&k);
        }
        return;
    }

    let mut ranked: Vec<(u64, String)> = entries
        .iter()
        .map(|(k, v)| (v.last_access_seq.load(Ordering::Relaxed), k.clone()))
        .collect();
    if remove_count < ranked.len() {
        ranked.select_nth_unstable_by_key(remove_count, |(seq, _)| *seq);
    }
    for (_, k) in ranked.into_iter().take(remove_count) {
        entries.remove(&k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_cache_read_lookup_and_multi_eviction() {
        let cfg = HttpCacheConfig {
            enabled: true,
            max_entries: 4,
            ..Default::default()
        };
        let cache = HttpResponseCache::new(cfg);
        let body = b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nETag: \"v1\"\r\nContent-Length: 2\r\n\r\nok";

        for i in 0..4 {
            assert!(cache.store(
                &format!("GET:https://example.com/{i}"),
                "https://example.com/",
                body
            ));
        }
        assert_eq!(cache.len(), 4);

        let expected = b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nETag: \"v1\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        match cache.lookup("GET:https://example.com/0") {
            CacheLookup::Hit(hit) => assert_eq!(&*hit.raw_response, expected),
            other => panic!("expected cache hit, got {other:?}"),
        }

        let keep_alive_resp = b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nCache-Control: public, max-age=60\r\nContent-Length: 4\r\n\r\ntest";
        assert!(cache.store(
            "GET:https://example.com/ka",
            "https://example.com/ka",
            keep_alive_resp
        ));
        match cache.lookup("GET:https://example.com/ka") {
            CacheLookup::Hit(hit) => {
                let s = std::str::from_utf8(&hit.raw_response).expect("utf8");
                assert!(s.contains("Connection: close\r\n"));
                assert!(!s.to_ascii_lowercase().contains("keep-alive"));
                assert!(s.ends_with("\r\n\r\ntest"));
            }
            other => panic!("expected keep-alive hit, got {other:?}"),
        }

        cache.update_config(HttpCacheConfig {
            enabled: true,
            max_entries: 2,
            ..Default::default()
        });
        assert_eq!(cache.len(), 2);
        assert!(matches!(
            cache.lookup("GET:https://example.com/ka"),
            CacheLookup::Hit(_)
        ));
    }
}
