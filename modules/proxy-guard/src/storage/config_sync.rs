//! Syncs initial `config.json` settings (`upstream_proxies`, `routing_rules`, `default_route`,
//! `resi_allowed_providers`, `whitelist_domains`, `custom_blocked_domains`, category toggles,
//! and `cache`) into persisted `FileStorageAdapter` and `GatewaySqliteStorage` state.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`storage`).

use super::io::atomic_write_file_opts;
use super::FileStorageAdapter;
use crate::domain::{
    normalize_resi_allowed_providers, parse_provider_entry, parse_proxy_input_with_mode,
    DefaultRoute, FlowMetrics, PatternType, Rule, RuleAction, RuleCategory, UpstreamProxy,
};
use crate::http_cache::HttpCacheConfig;
use crate::ports::ProxyPoolStoragePort;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

pub(super) const CONFIG_SYNC_SCHEMA_SALT: &str = "v1.70:";

#[derive(Default)]
pub(super) struct ConfigSyncOutcome {
    pub proxies_changed: bool,
    pub metrics_changed: bool,
    pub whitelist_changed: bool,
    pub rules_changed: bool,
    pub cache_changed: bool,
    pub default_route_changed: bool,
    pub resi_providers_changed: bool,
}

pub(super) fn compute_salted_config_hash(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CONFIG_SYNC_SCHEMA_SALT.as_bytes());
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in digest.as_slice() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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

/// Parses a single declarative entry from `routing_rules` into a deterministic [`Rule`].
pub(crate) fn parse_routing_rule_entry(item: &serde_json::Value) -> Option<Rule> {
    let raw_domain = item.get("domain")?.as_str()?.trim().to_ascii_lowercase();
    if raw_domain.is_empty() {
        return None;
    }
    let action_str = item
        .get("action")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "direct".to_string());
    let custom_name = item
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match action_str.as_str() {
        "direct" | "bypass_direct" => {
            let clean = raw_domain
                .strip_prefix("*.")
                .unwrap_or(&raw_domain)
                .trim_end_matches('.')
                .to_string();
            if clean.is_empty() {
                return None;
            }
            let rname = custom_name.unwrap_or(&clean).to_string();
            Some(Rule::new(
                format!("direct:{clean}"),
                rname,
                RuleCategory::Custom,
                PatternType::DomainSuffix,
                clean,
                RuleAction::BypassDirect,
                125,
                "Configured direct-bypass (split-routing) domain",
            ))
        }
        "reject" | "block" | "block_204" | "deny" => {
            let clean = raw_domain
                .strip_prefix("*.")
                .unwrap_or(&raw_domain)
                .trim_end_matches('.')
                .to_string();
            if clean.is_empty() {
                return None;
            }
            let rname = custom_name.unwrap_or(&clean).to_string();
            Some(Rule::new(
                format!("custom:{clean}"),
                rname,
                RuleCategory::Custom,
                PatternType::DomainSuffix,
                clean,
                RuleAction::Block204,
                126,
                "Configured custom blocked domain",
            ))
        }
        "mock_script" => {
            let clean = raw_domain
                .strip_prefix("*.")
                .unwrap_or(&raw_domain)
                .trim_end_matches('.')
                .to_string();
            if clean.is_empty() {
                return None;
            }
            let rname = custom_name.unwrap_or(&clean).to_string();
            Some(Rule::new(
                format!("custom:{clean}"),
                rname,
                RuleCategory::Custom,
                PatternType::DomainSuffix,
                clean,
                RuleAction::MockScript,
                126,
                "Configured custom mocked script domain",
            ))
        }
        "pool" | "route_pool" => {
            let pool = item.get("pool")?.as_str()?.trim();
            if pool.is_empty() {
                return None;
            }
            let (pattern_type, clean, priority, kind_lbl) =
                if let Some(suffix) = raw_domain.strip_prefix("*.") {
                    let s = suffix.trim_end_matches('.').to_string();
                    (PatternType::DomainSuffix, s, 130, "suffix")
                } else {
                    let s = raw_domain.trim_end_matches('.').to_string();
                    (PatternType::ExactDomain, s, 140, "exact")
                };
            if clean.is_empty() {
                return None;
            }
            let rname = custom_name
                .map(str::to_string)
                .unwrap_or_else(|| format!("{clean} -> {pool}"));
            Some(Rule::new(
                format!("pool:{kind_lbl}:{clean}"),
                rname,
                RuleCategory::Custom,
                pattern_type,
                clean,
                RuleAction::RoutePool(pool.to_string()),
                priority,
                "Configured domain split-routing rule to named proxy pool",
            ))
        }
        _ => None,
    }
}

fn upsert_rule_if_changed(rules: &mut Vec<Rule>, next: Rule) -> bool {
    if let Some(existing) = rules.iter_mut().find(|r| r.id == next.id) {
        if existing.pattern != next.pattern
            || existing.action != next.action
            || existing.pattern_type != next.pattern_type
            || existing.priority != next.priority
            || !existing.enabled
        {
            *existing = next;
            return true;
        }
        return false;
    }
    rules.push(next);
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_config_json(
    val: &serde_json::Value,
    proxies: &mut Vec<UpstreamProxy>,
    metrics: &mut FlowMetrics,
    whitelist: &mut Vec<String>,
    rules: &mut Vec<Rule>,
    cache_config: &mut HttpCacheConfig,
    default_route: &mut DefaultRoute,
    resi_allowed_providers: &mut Vec<String>,
) -> ConfigSyncOutcome {
    let mut outcome = ConfigSyncOutcome::default();
    let mut proxies_to_add = Vec::new();

    if let Some(arr) = val.get("upstream_proxies").and_then(|v| v.as_array()) {
        for item in arr {
            if let Ok(parsed_list) = parse_proxy_input_with_mode(item, false) {
                proxies_to_add.extend(parsed_list);
            }
        }
    }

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
            metrics.recompute_cost_saved();
            outcome.metrics_changed = true;
        }
    }

    if let Some(dr_val) = val.get("default_route") {
        if let Ok(parsed_dr) = DefaultRoute::from_json_value(dr_val) {
            if *default_route != parsed_dr {
                *default_route = parsed_dr;
                outcome.default_route_changed = true;
            }
        }
    }

    if resi_allowed_providers.is_empty() {
        if let Some(arr) = val.get("resi_allowed_providers").and_then(|v| v.as_array()) {
            let mut entries = Vec::new();
            for item in arr {
                if let Some(raw) = item.as_str() {
                    if let Ok(Some(norm)) = parse_provider_entry(raw) {
                        entries.push(norm);
                    }
                }
            }
            let normalized = normalize_resi_allowed_providers(entries);
            if !normalized.is_empty() {
                *resi_allowed_providers = normalized;
                outcome.resi_providers_changed = true;
            }
        }
    }

    if let Some(arr) = val.get("whitelist_domains").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(d) = item.as_str() {
                let trimmed = d.trim().to_ascii_lowercase();
                if !trimmed.is_empty()
                    && !whitelist.iter().any(|w| w.eq_ignore_ascii_case(&trimmed))
                {
                    whitelist.push(trimmed);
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

    if let Some(arr) = val.get("routing_rules").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(rule) = parse_routing_rule_entry(item) {
                if upsert_rule_if_changed(rules, rule) {
                    outcome.rules_changed = true;
                }
            }
        }
    }

    if let Some(arr) = val.get("custom_blocked_domains").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(raw) = item.as_str() {
                let trimmed = raw.trim().to_ascii_lowercase();
                let clean = trimmed
                    .strip_prefix("*.")
                    .unwrap_or(&trimmed)
                    .trim_end_matches('.')
                    .to_string();
                if !clean.is_empty() {
                    let rule = Rule::new(
                        format!("custom:{clean}"),
                        clean.clone(),
                        RuleCategory::Custom,
                        PatternType::DomainSuffix,
                        clean,
                        RuleAction::Block204,
                        126,
                        "Configured custom blocked domain",
                    );
                    if upsert_rule_if_changed(rules, rule) {
                        outcome.rules_changed = true;
                    }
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
        let cfg_hash = compute_salted_config_hash(raw);
        let hash_path = self.base_dir.join(".state").join("config_sync_hash.txt");
        if std::fs::read_to_string(&hash_path)
            .ok()
            .as_deref()
            .map(str::trim)
            == Some(cfg_hash.as_str())
        {
            return;
        }

        let mut resi_providers = self.load_resi_allowed_providers();
        let outcome = {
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
            let mut default_route = self
                .default_route_cache
                .write()
                .unwrap_or_else(|e| e.into_inner());

            let out = apply_config_json(
                val,
                &mut proxies,
                &mut metrics,
                &mut whitelist,
                &mut rules,
                &mut cache_config,
                &mut default_route,
                &mut resi_providers,
            );
            if out.proxies_changed && !self.proxies_corrupted.load(Ordering::SeqCst) {
                if let Ok(json) = serde_json::to_string(&*proxies) {
                    let _ = atomic_write_file_opts(&self.proxies_file(), &json, true);
                }
            }
            if out.metrics_changed && !self.metrics_corrupted.load(Ordering::SeqCst) {
                if let Ok(json) = serde_json::to_string(&*metrics) {
                    let _ = atomic_write_file_opts(&self.metrics_file(), &json, false);
                }
            }
            if out.whitelist_changed && !self.whitelist_corrupted.load(Ordering::SeqCst) {
                if let Ok(json) = serde_json::to_string_pretty(&*whitelist) {
                    let _ = atomic_write_file_opts(&self.whitelist_file(), &json, true);
                }
            }
            if out.rules_changed && !self.rules_corrupted.load(Ordering::SeqCst) {
                if let Ok(json) = serde_json::to_string_pretty(&*rules) {
                    let _ = atomic_write_file_opts(&self.rules_file(), &json, true);
                }
            }
            if out.cache_changed && !self.cache_config_corrupted.load(Ordering::SeqCst) {
                if let Ok(json) = serde_json::to_string_pretty(&*cache_config) {
                    let _ = atomic_write_file_opts(&self.cache_config_file(), &json, true);
                }
            }
            if out.default_route_changed && !self.default_route_corrupted.load(Ordering::SeqCst) {
                if let Ok(json) = serde_json::to_string_pretty(&*default_route) {
                    let _ = atomic_write_file_opts(&self.default_route_file(), &json, true);
                }
            }
            out
        };

        if outcome.resi_providers_changed {
            let _ = self.save_resi_allowed_providers(&resi_providers);
        }
        let _ = atomic_write_file_opts(&hash_path, &cfg_hash, false);
    }
}
