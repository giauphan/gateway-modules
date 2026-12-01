//! Syncs initial config.json settings into persisted FileStorageAdapter state.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`storage`).

use super::io::atomic_write_file_opts;
use super::FileStorageAdapter;
use crate::domain::{RuleCategory, UpstreamProxy};
use std::sync::atomic::Ordering;

impl FileStorageAdapter {
    pub(super) fn sync_from_config_json(&self, val: &serde_json::Value) {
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
            if let Ok(mut lock) = self.proxies_cache.write() {
                let mut changed = false;
                for p in &mut *lock {
                    if let Some(ref a) = p.auth {
                        let expected_id = format!("{}:{}:{}", p.host, p.port, a.username);
                        if p.id == format!("{}:{}", p.host, p.port) {
                            p.id = expected_id;
                            changed = true;
                        }
                    }
                }
                for p in proxies_to_add {
                    if !lock
                        .iter()
                        .any(|existing| existing.id == p.id || existing.url == p.url)
                    {
                        lock.push(p);
                        changed = true;
                    }
                }
                if changed && !self.proxies_corrupted.load(Ordering::SeqCst) {
                    if let Ok(json) = serde_json::to_string(&*lock) {
                        let _ = atomic_write_file_opts(&self.proxies_file(), &json, true);
                    }
                }
            }
        }

        if let Some(cost) = val.get("cost_per_gb_usd").and_then(|v| v.as_f64()) {
            if cost > 0.0 {
                if let Ok(mut lock) = self.metrics_cache.write() {
                    lock.cost_per_gb_usd = cost;
                }
            }
        }

        if let Some(arr) = val.get("whitelist_domains").and_then(|v| v.as_array()) {
            if let Ok(mut lock) = self.whitelist_cache.write() {
                for item in arr {
                    if let Some(d) = item.as_str() {
                        let trimmed = d.trim();
                        if !trimmed.is_empty() && !lock.contains(&trimmed.to_string()) {
                            lock.push(trimmed.to_string());
                        }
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
        if let Ok(mut lock) = self.rules_cache.write() {
            for (key, cat) in toggles {
                if let Some(enabled) = val.get(key).and_then(|v| v.as_bool()) {
                    for r in lock.iter_mut() {
                        if r.category == cat {
                            r.enabled = enabled;
                        }
                    }
                }
            }
        }

        if let Some(cache_val) = val.get("cache") {
            if let Ok(mut lock) = self.cache_config_cache.write() {
                if let Ok(merged) = lock.merge_from_json(cache_val) {
                    *lock = merged;
                }
            }
        }
    }
}
