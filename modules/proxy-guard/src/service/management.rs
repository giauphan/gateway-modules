//! Rule Management & Metrics Port Implementations for `ProxyGuardService`.
//!
//! Clean Architecture: Application Layer (Submodule of `service`).

use super::ProxyGuardService;
use crate::domain::{
    is_residential_pool_or_tag, is_static_or_unmetered_pool, DefaultRoute, FilterDecision,
    FlowMetrics, PatternType, ProxySelectionQuery, RequestLogEntry, Rule, RuleAction, RuleCategory,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort, RuleManagementPort};
use std::sync::atomic::Ordering;

impl ProxyGuardService {
    /// Returns `true` when `id` resolves to a registered static IP, VPN, or datacenter proxy.
    pub fn is_static_proxy_id(&self, id: &str) -> bool {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return false;
        }
        if self
            .find_proxy_pool(trimmed)
            .as_deref()
            .is_some_and(is_static_or_unmetered_pool)
        {
            return true;
        }
        self.list_proxies()
            .iter()
            .any(|p| p.id == trimmed && p.is_static_or_unmetered_product())
    }

    /// Returns `true` when `query` explicitly targets an unmetered static IP, VPN, or datacenter pool.
    pub fn is_static_unmetered_query(&self, query: &ProxySelectionQuery) -> bool {
        if query
            .pool
            .as_deref()
            .is_some_and(is_residential_pool_or_tag)
        {
            return false;
        }
        if query
            .pool
            .as_deref()
            .is_some_and(is_static_or_unmetered_pool)
        {
            return true;
        }
        if query
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.eq_ignore_ascii_case("unmetered"))
            .is_some_and(is_static_or_unmetered_pool)
        {
            return true;
        }
        query
            .preferred_id
            .as_deref()
            .is_some_and(|pid| self.is_static_proxy_id(pid))
    }

    /// Counts a static/unmetered proxy request without adding `bytes_saved` or writing `request_logs`.
    pub fn record_unlogged_static_forward(&self) {
        if let Ok(mut metrics) = self.cached_metrics.write() {
            metrics.record_unlogged_static_forward();
            drop(metrics);
            self.mark_metrics_dirty();
        }
    }

    /// Returns `true` when `raw_url_or_host` matches an explicitly whitelisted domain or parent suffix.
    #[must_use]
    pub fn is_host_whitelisted(&self, raw_url_or_host: &str) -> bool {
        if let Ok(engine) = self.cached_engine.read() {
            engine.is_host_whitelisted(raw_url_or_host)
        } else {
            false
        }
    }

    /// Evaluates whether heavy/unmetered payload bypass is permitted for `query` on `target_url_or_host`.
    ///
    /// - Explicit `~allow_heavy` permits heavy streams unless RESI was forced onto a non-RESI client.
    /// - `~unmetered` permits heavy pass-through on non-RESI pools, and on `RESI` **only** when
    ///   `target_url_or_host` is explicitly whitelisted (e.g. `muse.ai` / `metaaivm.com` CVM WebSockets),
    ///   keeping `TunnelBudgetPolicy` and Layer-2 MIME Guard active for all other hosts on RESI.
    #[must_use]
    pub fn allows_heavy_payload_for_route(
        &self,
        query: &ProxySelectionQuery,
        target_url_or_host: &str,
        routed_is_resi: bool,
        rule_forced_resi: bool,
        client_requested_non_resi: bool,
    ) -> bool {
        if routed_is_resi && (rule_forced_resi || client_requested_non_resi) {
            return false;
        }
        let Some(raw_tag) = query.tag.as_deref() else {
            return false;
        };
        match raw_tag.trim().to_ascii_lowercase().as_str() {
            "allow_heavy" | "allowheavy" | "allow-heavy" => true,
            "unmetered" => !routed_is_resi || self.is_host_whitelisted(target_url_or_host),
            _ => false,
        }
    }
}

impl RuleManagementPort for ProxyGuardService {
    fn get_rules(&self) -> Vec<Rule> {
        self.rule_repo.load_rules()
    }

    fn toggle_category(&self, category: RuleCategory, enabled: bool) -> Result<(), String> {
        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        let mut rules = self.rule_repo.load_rules();
        for r in &mut rules {
            if r.category == category {
                r.enabled = enabled;
            }
        }
        self.rule_repo.save_rules(&rules)?;
        self.rebuild_engine_locked();
        Ok(())
    }

    fn add_whitelist_domain(&self, domain: &str) -> Result<(), String> {
        let clean = domain.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return Ok(());
        }

        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        let mut wl = self.rule_repo.load_whitelist();
        if !wl.contains(&clean) {
            wl.push(clean);
            self.rule_repo.save_whitelist(&wl)?;
            self.rebuild_engine_locked();
        }
        Ok(())
    }

    fn add_blocked_domain(&self, domain: &str, name: Option<&str>) -> Result<(), String> {
        let trimmed = domain.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return Ok(());
        }
        let clean = trimmed.strip_prefix("*.").unwrap_or(&trimmed).to_string();

        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        let rule_name = name.unwrap_or(&clean).to_string();
        let rule = Rule::new(
            format!("custom:{clean}"),
            rule_name,
            RuleCategory::Custom,
            PatternType::DomainSuffix,
            clean,
            RuleAction::Block204,
            126,
            "User defined custom blocked domain",
        );

        let mut rules = self.rule_repo.load_rules();
        rules.retain(|r| r.id != rule.id);
        rules.push(rule);
        self.rule_repo.save_rules(&rules)?;
        self.rebuild_engine_locked();
        Ok(())
    }

    fn add_direct_bypass_domain(&self, domain: &str, name: Option<&str>) -> Result<(), String> {
        let trimmed = domain.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return Ok(());
        }
        let clean = trimmed.strip_prefix("*.").unwrap_or(&trimmed).to_string();

        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        let rule_name = name.unwrap_or(&clean).to_string();
        let rule = Rule::new(
            format!("direct:{clean}"),
            rule_name,
            RuleCategory::Custom,
            PatternType::DomainSuffix,
            clean,
            RuleAction::BypassDirect,
            125,
            "User defined direct-bypass (split-routing) domain",
        );

        let mut rules = self.rule_repo.load_rules();
        rules.retain(|r| r.id != rule.id);
        rules.push(rule);
        self.rule_repo.save_rules(&rules)?;
        self.rebuild_engine_locked();
        Ok(())
    }

    fn add_pool_route_domain(
        &self,
        domain: &str,
        pool: &str,
        name: Option<&str>,
    ) -> Result<(), String> {
        let trimmed_domain = domain.trim().to_ascii_lowercase();
        let trimmed_pool = pool.trim().to_string();
        if trimmed_domain.is_empty() || trimmed_pool.is_empty() {
            return Err("Both domain and pool must be non-empty".to_string());
        }

        let (pattern_type, clean, priority) =
            if let Some(suffix) = trimmed_domain.strip_prefix("*.") {
                (PatternType::DomainSuffix, suffix.to_string(), 130)
            } else {
                (PatternType::ExactDomain, trimmed_domain, 140)
            };

        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        let rule_name = name
            .map(str::to_string)
            .unwrap_or_else(|| format!("{clean} -> {trimmed_pool}"));
        let rule_id = format!(
            "pool:{}:{}",
            if pattern_type == PatternType::ExactDomain {
                "exact"
            } else {
                "suffix"
            },
            clean
        );
        let rule = Rule::new(
            rule_id,
            rule_name,
            RuleCategory::Custom,
            pattern_type,
            clean,
            RuleAction::RoutePool(trimmed_pool),
            priority,
            "User defined domain split-routing rule to named proxy pool",
        );

        let mut rules = self.rule_repo.load_rules();
        rules.retain(|r| r.id != rule.id);
        rules.push(rule);
        self.rule_repo.save_rules(&rules)?;
        self.rebuild_engine_locked();
        Ok(())
    }

    fn set_default_route(&self, route: DefaultRoute) -> Result<(), String> {
        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        self.rule_repo.save_default_route(&route)?;
        if let Ok(mut lock) = self.default_route.write() {
            *lock = route;
        }
        self.rebuild_engine_locked();
        Ok(())
    }

    fn get_default_route(&self) -> DefaultRoute {
        self.default_route
            .read()
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    fn get_whitelist(&self) -> Vec<String> {
        self.rule_repo.load_whitelist()
    }

    fn remove_whitelist_domain(&self, domain: &str) -> Result<bool, String> {
        let clean = domain.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return Ok(false);
        }
        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        let mut wl = self.rule_repo.load_whitelist();
        let before = wl.len();
        wl.retain(|d| !d.eq_ignore_ascii_case(&clean));
        if wl.len() == before {
            return Ok(false);
        }
        self.rule_repo.save_whitelist(&wl)?;
        self.rebuild_engine_locked();
        Ok(true)
    }

    fn remove_rule(&self, id: &str) -> Result<bool, String> {
        let clean_id = id.trim();
        if clean_id.is_empty() {
            return Ok(false);
        }
        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        let mut rules = self.rule_repo.load_rules();
        let before = rules.len();
        rules.retain(|r| r.id != clean_id);
        if rules.len() == before {
            return Ok(false);
        }
        let is_builtin = crate::rules_engine::RulesEngine::builtin_rules()
            .iter()
            .any(|b| b.id == clean_id);
        if is_builtin {
            let mut tombstones = self.rule_repo.load_tombstoned_builtin_rules();
            if !tombstones.iter().any(|t| t == clean_id) {
                tombstones.push(clean_id.to_string());
                self.rule_repo.save_tombstoned_builtin_rules(&tombstones)?;
            }
        }
        self.rule_repo.save_rules(&rules)?;
        self.rebuild_engine_locked();
        Ok(true)
    }

    fn toggle_rule(&self, id: &str, enabled: bool) -> Result<bool, String> {
        let clean_id = id.trim();
        if clean_id.is_empty() {
            return Ok(false);
        }
        let _guard = self.rule_edit_lock.lock().map_err(|e| e.to_string())?;
        let mut rules = self.rule_repo.load_rules();
        let Some(rule) = rules.iter_mut().find(|r| r.id == clean_id) else {
            return Ok(false);
        };
        rule.enabled = enabled;
        self.rule_repo.save_rules(&rules)?;
        self.rebuild_engine_locked();
        Ok(true)
    }
}

impl MetricsPort for ProxyGuardService {
    fn record_decision(&self, decision: &FilterDecision, actual_bytes: Option<u64>) {
        if let Ok(mut metrics) = self.cached_metrics.write() {
            metrics.record_decision(decision, actual_bytes);
            drop(metrics);
            self.mark_metrics_dirty();
        }
    }

    fn get_metrics(&self) -> FlowMetrics {
        self.cached_metrics
            .read()
            .map(|m| m.clone())
            .unwrap_or_else(|_| self.metrics_repo.load_metrics())
    }

    fn set_cost_per_gb(&self, rate: f64) -> Result<(), String> {
        if rate < 0.0 || !rate.is_finite() {
            return Err("cost_per_gb_usd must be a non-negative finite number".to_string());
        }
        let _guard = self.metrics_lock.lock().map_err(|e| e.to_string())?;
        let mut metrics_lock = self.cached_metrics.write().map_err(|e| e.to_string())?;
        let mut updated = metrics_lock.clone();
        updated.cost_per_gb_usd = rate;
        updated.recompute_cost_saved();

        self.metrics_repo.save_metrics(&updated)?;

        *metrics_lock = updated;
        if let Ok(mut lock) = self.cost_per_gb_usd.write() {
            *lock = rate;
        }
        self.dirty_metrics_count.store(0, Ordering::Relaxed);
        Ok(())
    }

    fn reset_metrics(&self) {
        self.clear_request_logs();
        self.clear_report_dedup_state();
        if let Ok(_guard) = self.metrics_lock.lock() {
            if let Ok(mut metrics_lock) = self.cached_metrics.write() {
                let rate = self.cost_per_gb_usd.read().map(|r| *r).unwrap_or(3.5);
                let blank = FlowMetrics::new(rate);
                if self.metrics_repo.save_metrics(&blank).is_ok() {
                    self.reanchor_checkpoint_on_reset(&blank);
                    *metrics_lock = blank;
                    self.dirty_metrics_count.store(0, Ordering::Relaxed);
                }
            }
        }
    }

    fn log_request(&self, entry: RequestLogEntry) {
        self.debug_log_archive.append_entry(&entry);
        let _persist_guard = self.logs_persist_lock.lock();
        if let Ok(mut logs) = self.request_logs.write() {
            if logs.len() >= 100 {
                logs.pop_front();
            }
            logs.push_back(entry);
        }

        let dirty = self.dirty_logs_count.fetch_add(1, Ordering::Relaxed) + 1;
        let threshold = self.logs_batch_threshold.load(Ordering::Relaxed).max(1);
        let flush_due = dirty >= threshold
            || self
                .last_logs_flush
                .lock()
                .map(|t| {
                    t.elapsed()
                        >= std::time::Duration::from_millis(
                            self.metrics_flush_interval_ms.load(Ordering::Relaxed),
                        )
                })
                .unwrap_or(false);
        if !flush_due {
            return;
        }

        if let Ok(logs) = self.request_logs.read() {
            let items: Vec<RequestLogEntry> = logs.iter().cloned().collect();
            drop(logs);
            if let Err(e) = self.metrics_repo.save_request_logs(&items) {
                eprintln!("[proxy-guard] Warning: Failed to persist request logs: {e}");
            } else {
                self.dirty_logs_count.store(0, Ordering::Relaxed);
                if let Ok(mut last) = self.last_logs_flush.lock() {
                    *last = std::time::Instant::now();
                }
            }
        }
    }

    fn get_request_logs(&self, limit: usize) -> Vec<RequestLogEntry> {
        if let Ok(logs) = self.request_logs.read() {
            let count = if limit == 0 { 50 } else { limit.min(100) };
            logs.iter().rev().take(count).cloned().collect()
        } else {
            Vec::new()
        }
    }

    fn clear_request_logs(&self) {
        self.debug_log_archive.clear_all();
        let _persist_guard = self.logs_persist_lock.lock();
        if let Ok(mut logs) = self.request_logs.write() {
            logs.clear();
        }
        self.dirty_logs_count.store(0, Ordering::Relaxed);
        if let Err(e) = self.metrics_repo.save_request_logs(&[]) {
            eprintln!("[proxy-guard] Warning: Failed to clear persisted request logs: {e}");
        }
    }

    fn record_upstream_transfer(&self, pool_key: &str, bytes_tx: u64, bytes_rx: u64) {
        if let Ok(mut metrics) = self.cached_metrics.write() {
            metrics.record_upstream_transfer(pool_key, bytes_tx, bytes_rx);
            drop(metrics);
            self.mark_metrics_dirty();
        }
    }

    fn record_resi_host_transfer(&self, host_port: &str, bytes_tx: u64, bytes_rx: u64) {
        if let Ok(mut metrics) = self.cached_metrics.write() {
            metrics.record_resi_host_transfer(host_port, bytes_tx, bytes_rx);
            drop(metrics);
            self.mark_metrics_dirty();
        }
    }

    fn record_cache_hit(&self, bytes_saved: u64) {
        if let Ok(mut metrics) = self.cached_metrics.write() {
            metrics.record_cache_hit(bytes_saved);
            drop(metrics);
            self.mark_metrics_dirty();
        }
    }

    fn record_aborted_heavy_stream(&self, estimated_saved_bytes: u64) {
        if let Ok(mut metrics) = self.cached_metrics.write() {
            metrics.record_aborted_heavy_stream(estimated_saved_bytes);
            drop(metrics);
            self.mark_metrics_dirty();
        }
    }

    fn record_cache_miss(&self) {
        if let Ok(mut metrics) = self.cached_metrics.write() {
            metrics.record_cache_miss();
            drop(metrics);
            self.mark_metrics_dirty();
        }
    }

    fn record_proxy_report_metrics(&self, report: &crate::domain::ProxyReportMetrics) {
        if let Ok(mut metrics) = self.cached_metrics.write() {
            metrics.record_client_report(report);
            drop(metrics);
            self.mark_metrics_dirty();
        }
    }
}
