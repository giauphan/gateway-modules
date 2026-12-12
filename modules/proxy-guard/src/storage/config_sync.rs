//! Syncs initial config.json settings into persisted FileStorageAdapter and GatewaySqliteStorage state.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`storage`).

use super::io::atomic_write_file_opts;
use super::FileStorageAdapter;
use crate::domain::{FlowMetrics, Rule, RuleCategory, UpstreamProxy};
use crate::http_cache::HttpCacheConfig;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

#[derive(Default)]
pub(super) struct ConfigSyncOutcome {
    pub proxies_changed: bool,
    pub metrics_changed: bool,
    pub whitelist_changed: bool,
    pub rules_changed: bool,
    pub cache_changed: bool,
}

pub(super) fn resolve_config_file(base_dir: &Path) -> PathBuf {
    if let Ok(env_path) = std::env::var("PROXY_GUARD_CONFIG_PATH") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return p;
        }
    }
    let local_cfg = base_dir.join("config.json");
    if local_cfg.is_file() {
        return local_cfg;
    }
    if let Ok(cwd) = std::env::current_dir() {
        let cwd_cfg = cwd.join("config.json");
        if cwd_cfg.is_file() {
            return cwd_cfg;
        }
    }
    base_dir.join("config.json")
}

pub(super) fn apply_config_json(
    val: &serde_json::Value,
    proxies: &mut Vec<UpstreamProxy>,
    metrics: &mut FlowMetrics,
    whitelist: &mut Vec<String>,
    rules: &mut [Rule],
    cache_config: &mut HttpCacheConfig,
) -> ConfigSyncOutcome {
    let mut outcome = ConfigSyncOutcome::default();
    let mut proxies_to_add = Vec::new();

    if let Some(pool_raw) = val.get("upstream_proxy_pool").and_then(|v| v.as_str()) {
        for line in pool_raw.split(['\n', ',', ';']) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(proxy) = UpstreamProxy::parse(trimmed, None, None, None) {
                    proxies_to_add.push(proxy);
                }
            }
        }
    }

    if let Some(single_url) = val.get("upstream_proxy_url").and_then(|v| v.as_str()) {
        let trimmed = single_url.trim();
        if !trimmed.is_empty() {
            if let Ok(proxy) = UpstreamProxy::parse(trimmed, None, None, None) {
                proxies_to_add.push(proxy);
            }
        }
    }

    if !proxies_to_add.is_empty() {
        for p in &mut *proxies {
            if let Some(ref a) = p.auth {
                let expected_id = format!("{}:{}:{}", p.host, p.port, a.username);
                if p.id == format!("{}:{}", p.host, p.port) {
                    p.id = expected_id;
                    outcome.proxies_changed = true;
                }
            }
        }
        for p in proxies_to_add {
            if !proxies
                .iter()
                .any(|existing| existing.id == p.id || existing.url == p.url)
            {
                proxies.push(p);
                outcome.proxies_changed = true;
            }
        }
    }

    if let Some(cost) = val.get("cost_per_gb_usd").and_then(|v| v.as_f64()) {
        if cost > 0.0 && (metrics.cost_per_gb_usd - cost).abs() > f64::EPSILON {
            metrics.cost_per_gb_usd = cost;
            outcome.metrics_changed = true;
        }
    }

    if let Some(arr) = val.get("whitelist_domains").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(d) = item.as_str() {
                let trimmed = d.trim();
                if !trimmed.is_empty() && !whitelist.iter().any(|w| w == trimmed) {
                    whitelist.push(trimmed.to_string());
                    outcome.whitelist_changed = true;
                }
            }
        }
    }

    let toggles = [
        ("block_analytics", RuleCategory::Analytics),
        ("block_ads", RuleCategory::Advertising),
        ("block_telemetry", RuleCategory::Telemetry),
        ("block_media", RuleCategory::HeavyMedia),
        ("block_fonts", RuleCategory::Font),
    ];
    for (key, cat) in toggles {
        if let Some(enabled) = val.get(key).and_then(|v| v.as_bool()) {
            for r in rules.iter_mut() {
                if r.category == cat && r.enabled != enabled {
                    r.enabled = enabled;
                    outcome.rules_changed = true;
                }
            }
        }
    }

    if let Some(cache_val) = val.get("cache") {
        if let Ok(merged) = cache_config.merge_from_json(cache_val) {
            *cache_config = merged;
            outcome.cache_changed = true;
        }
    }

    outcome
}

impl FileStorageAdapter {
    pub(super) fn sync_from_config_json(&self, raw: &str, val: &serde_json::Value) {
        let digest = Sha256::digest(raw.as_bytes());
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut cfg_hash = String::with_capacity(digest.len() * 2);
        for &b in digest.as_slice() {
            cfg_hash.push(HEX[(b >> 4) as usize] as char);
            cfg_hash.push(HEX[(b & 0x0f) as usize] as char);
        }
        let hash_path = self.base_dir.join(".state").join("config_sync_hash.txt");
        if std::fs::read_to_string(&hash_path)
            .ok()
            .as_deref()
            .map(str::trim)
            == Some(cfg_hash.as_str())
        {
            return;
        }

        let mut proxies = self
            .proxies_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut metrics = self
            .metrics_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut whitelist = self
            .whitelist_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut rules = self.rules_cache.write().unwrap_or_else(|e| e.into_inner());
        let mut cache_config = self
            .cache_config_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());

        let outcome = apply_config_json(
            val,
            &mut proxies,
            &mut metrics,
            &mut whitelist,
            &mut rules,
            &mut cache_config,
        );
        if outcome.proxies_changed && !self.proxies_corrupted.load(Ordering::SeqCst) {
            if let Ok(json) = serde_json::to_string(&*proxies) {
                let _ = atomic_write_file_opts(&self.proxies_file(), &json, true);
            }
        }
        let _ = atomic_write_file_opts(&hash_path, &cfg_hash, false);
    }
}
