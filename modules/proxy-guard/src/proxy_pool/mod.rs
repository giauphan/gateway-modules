//! Multi-Proxy Pool Manager and Rotation Engine.
//!
//! Clean Architecture: Application Layer Orchestrator.
//! Manages multiple upstream proxies (residential, datacenter, mobile), health status,
//! rotation strategies (Round-Robin, Sticky Session, Lowest Failures), and automatic failover.

mod group;
mod identity;
mod selection;
mod sticky;

use crate::domain::{
    PlaywrightProxyConfig, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
    UpstreamProxyUpdate,
};
use crate::ports::{ProxyPoolManagementPort, ProxyPoolStoragePort};
use identity::{
    now_epoch_secs, same_proxy_identity, AUTH_407_QUARANTINE_TTL_SECS, UNHEALTHY_FAILURE_THRESHOLD,
};
use selection::{filter_candidates, select_fallback_candidate};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use sticky::{sticky_session_key, StickyAssignment, DEFAULT_STICKY_TTL_SECS};

fn proxies_config_changed(current: &[UpstreamProxy], disk: &[UpstreamProxy]) -> bool {
    if current.len() != disk.len() {
        return true;
    }
    current.iter().zip(disk.iter()).any(|(cur, d)| {
        cur.id != d.id
            || cur.url != d.url
            || cur.enabled != d.enabled
            || cur.country != d.country
            || cur.pool_name != d.pool_name
            || (cur.quarantined_until_epoch_secs.is_some()
                && d.quarantined_until_epoch_secs.is_none())
    })
}

const DAEMON_HEALTH_PERSIST_BATCH: usize = 16;

pub struct ProxyPool {
    storage: Arc<dyn ProxyPoolStoragePort>,
    proxies: RwLock<Vec<UpstreamProxy>>,
    strategy: RwLock<ProxyRotationStrategy>,
    rr_counter: AtomicUsize,
    group_rr_counters: Mutex<HashMap<String, usize>>,
    session_epoch: AtomicU64,
    sticky_sessions: RwLock<HashMap<String, StickyAssignment>>,
    mutation_lock: Mutex<()>,
    batch_daemon_mode: AtomicBool,
    dirty_health_count: AtomicUsize,
    dirty_rr_count: AtomicUsize,
    proxy_listener_port: AtomicU16,
    detected_public_ip: RwLock<Option<String>>,
    proxy_auth_password: RwLock<Option<String>>,
    auth_pw_env_override: AtomicBool,
    last_auth_pw_sync_secs: AtomicU64,
    last_pool_sync_secs: AtomicU64,
}

impl ProxyPool {
    pub fn new(
        storage: Arc<dyn ProxyPoolStoragePort>,
        initial_strategy: ProxyRotationStrategy,
    ) -> Self {
        let loaded = storage.load_proxies();
        let initial_rr = storage.load_rr_counter();
        let effective_strategy = storage.load_strategy().unwrap_or(initial_strategy);
        let initial_listener_port = storage.load_proxy_listener_port().unwrap_or(3128);
        let initial_auth_pw = storage.load_proxy_auth_password();
        Self {
            storage,
            proxies: RwLock::new(loaded),
            strategy: RwLock::new(effective_strategy),
            rr_counter: AtomicUsize::new(initial_rr),
            group_rr_counters: Mutex::new(HashMap::new()),
            session_epoch: AtomicU64::new(1),
            sticky_sessions: RwLock::new(HashMap::new()),
            mutation_lock: Mutex::new(()),
            batch_daemon_mode: AtomicBool::new(false),
            dirty_health_count: AtomicUsize::new(0),
            dirty_rr_count: AtomicUsize::new(0),
            proxy_listener_port: AtomicU16::new(initial_listener_port),
            detected_public_ip: RwLock::new(None),
            proxy_auth_password: RwLock::new(initial_auth_pw),
            auth_pw_env_override: AtomicBool::new(false),
            last_auth_pw_sync_secs: AtomicU64::new(now_epoch_secs()),
            last_pool_sync_secs: AtomicU64::new(now_epoch_secs()),
        }
    }

    fn sync_pool_state_from_storage(&self) {
        let now = now_epoch_secs();
        self.last_pool_sync_secs.store(now, Ordering::Relaxed);

        let loaded = self.storage.load_proxies();
        let dirty_health = self.dirty_health_count.load(Ordering::Relaxed);
        if dirty_health == 0 {
            self.reconcile_group_rr_counters(&loaded);
            if let Ok(mut lock) = self.proxies.write() {
                *lock = loaded;
            }
        } else if let Ok(mut lock) = self.proxies.write() {
            if proxies_config_changed(&lock, &loaded) {
                self.reconcile_group_rr_counters(&loaded);
                *lock = loaded;
                self.dirty_health_count.store(0, Ordering::Relaxed);
            }
        }

        if self.dirty_rr_count.load(Ordering::Relaxed) == 0 {
            let counter = self.storage.load_rr_counter();
            self.rr_counter.store(counter, Ordering::Relaxed);
        }

        if let Some(persisted_strategy) = self.storage.load_strategy() {
            let mut changed = false;
            if let Ok(mut lock) = self.strategy.write() {
                if *lock != persisted_strategy {
                    *lock = persisted_strategy;
                    changed = true;
                }
            }
            if changed {
                if let Ok(mut sessions) = self.sticky_sessions.write() {
                    sessions.clear();
                }
            }
        }

        if let Some(persisted_port) = self.storage.load_proxy_listener_port() {
            self.proxy_listener_port
                .store(persisted_port, Ordering::Relaxed);
        }

        if !self.auth_pw_env_override.load(Ordering::Relaxed) {
            let loaded_pw = self.storage.load_proxy_auth_password();
            if let Ok(mut lock) = self.proxy_auth_password.write() {
                *lock = loaded_pw;
            }
            self.last_auth_pw_sync_secs.store(now, Ordering::Relaxed);
        }
    }

    fn persist_rr_counter_if_due(&self, next: usize) {
        if self.batch_daemon_mode.load(Ordering::Relaxed) {
            let count = self.dirty_rr_count.fetch_add(1, Ordering::Relaxed) + 1;
            if count < DAEMON_HEALTH_PERSIST_BATCH {
                return;
            }
        }
        self.dirty_rr_count.store(0, Ordering::Relaxed);
        if let Err(e) = self.storage.save_rr_counter(next) {
            eprintln!("[proxy-guard] Warning: Failed to persist round-robin counter: {e}");
        }
    }

    /// Convenience helper to retrieve next proxy formatted directly for Playwright/Puppeteer tools.
    pub fn get_next_playwright_config(
        &self,
        query: &ProxySelectionQuery,
    ) -> Option<PlaywrightProxyConfig> {
        self.select_proxy(query).map(|p| p.to_playwright_config())
    }

    fn apply_strategy(
        &self,
        strategy: ProxyRotationStrategy,
        candidates: &[Cow<'_, UpstreamProxy>],
        query: &ProxySelectionQuery,
    ) -> Option<UpstreamProxy> {
        if candidates.is_empty() {
            return None;
        }
        let healthy: Vec<&UpstreamProxy> = candidates
            .iter()
            .map(Cow::as_ref)
            .filter(|p| p.failure_count < UNHEALTHY_FAILURE_THRESHOLD)
            .collect();
        let active: Vec<&UpstreamProxy> = if !healthy.is_empty() {
            healthy
        } else {
            candidates.iter().map(Cow::as_ref).collect()
        };

        match strategy {
            ProxyRotationStrategy::StickySession => {
                let sticky_key = sticky_session_key(query);
                let now = Instant::now();
                let mut expired_proxy_id: Option<String> = None;
                if let Ok(sessions) = self.sticky_sessions.read() {
                    if let Some(assignment) = sessions.get(&sticky_key) {
                        if now < assignment.expires_at {
                            if let Some(p) = active.iter().find(|p| p.id == assignment.proxy_id) {
                                return Some((*p).clone());
                            }
                        } else {
                            expired_proxy_id = Some(assignment.proxy_id.clone());
                        }
                    }
                }
                // After the 10-minute window expires, prefer a DIFFERENT proxy IP when available.
                let rotation_pool: Vec<&UpstreamProxy> = if let Some(ref prev_id) = expired_proxy_id
                {
                    let others: Vec<&UpstreamProxy> = active
                        .iter()
                        .copied()
                        .filter(|p| p.id != *prev_id)
                        .collect();
                    if others.is_empty() {
                        active
                    } else {
                        others
                    }
                } else {
                    active
                };
                let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % rotation_pool.len();
                let selected = rotation_pool[idx].clone();
                let ttl_secs = selected
                    .sticky_session
                    .as_ref()
                    .filter(|s| s.enabled)
                    .map(|s| s.ttl_secs.max(1))
                    .unwrap_or(DEFAULT_STICKY_TTL_SECS);
                let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
                let token = if epoch == 1 {
                    sticky_key.clone()
                } else {
                    format!("{sticky_key}:{epoch}")
                };
                self.record_sticky_assignment(
                    sticky_key,
                    selected.id.clone(),
                    token,
                    Duration::from_secs(ttl_secs),
                    now,
                );
                Some(selected)
            }
            ProxyRotationStrategy::LowestFailures => {
                let min_failures = candidates.iter().map(|p| p.failure_count).min()?;
                let tied: Vec<&UpstreamProxy> = candidates
                    .iter()
                    .map(Cow::as_ref)
                    .filter(|p| p.failure_count == min_failures)
                    .collect();
                if tied.len() == 1 {
                    return Some(tied[0].clone());
                }
                let current = self.rr_counter.fetch_add(1, Ordering::Relaxed);
                let next = current.wrapping_add(1);
                self.persist_rr_counter_if_due(next);
                let idx = current % tied.len();
                Some(tied[idx].clone())
            }
            ProxyRotationStrategy::Random => {
                if active.len() <= 1 {
                    return active.first().map(|p| (*p).clone());
                }
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as usize)
                    .unwrap_or(0);
                let count = self.rr_counter.fetch_add(1, Ordering::Relaxed);
                let mixed = (nanos.rotate_left(17) ^ count).wrapping_mul(0x9e3779b97f4a7c15);
                let idx = mixed % active.len();
                Some(active[idx].clone())
            }
            ProxyRotationStrategy::RoundRobin => {
                let current = self.rr_counter.fetch_add(1, Ordering::Relaxed);
                let next = current.wrapping_add(1);
                self.persist_rr_counter_if_due(next);
                let idx = current % active.len();
                Some(active[idx].clone())
            }
        }
    }

    fn apply_health_update(
        &self,
        id: &str,
        success: bool,
        failure_weight: u32,
        quarantine_ttl_secs: Option<u64>,
        error_reason: Option<&str>,
    ) {
        let mut flush_now = !success
            || quarantine_ttl_secs.is_some()
            || !self.batch_daemon_mode.load(Ordering::Relaxed);

        let updated_snapshot = if let Ok(mut list) = self.proxies.write() {
            let target_pos = list
                .iter()
                .position(|p| p.id == id)
                .or_else(|| list.iter().position(|p| same_proxy_identity(p, id)))
                .or_else(|| {
                    let mut parts = id.splitn(3, ':');
                    let host = parts.next()?;
                    let port = parts.next()?.parse::<u16>().ok()?;
                    list.iter().position(|p| p.host == host && p.port == port)
                });

            if let Some(pos) = target_pos {
                let p = &mut list[pos];
                if success {
                    if p.failure_count > 0
                        || p.quarantined_until_epoch_secs.is_some()
                        || p.last_error.is_some()
                    {
                        flush_now = true;
                    }
                    p.success_count = p.success_count.saturating_add(1);
                    p.failure_count = 0;
                    p.quarantined_until_epoch_secs = None;
                    p.last_error = None;
                    p.last_error_at = None;
                } else {
                    p.failure_count = p.failure_count.saturating_add(failure_weight);
                    if let Some(ttl) = quarantine_ttl_secs {
                        p.quarantined_until_epoch_secs = Some(now_epoch_secs().saturating_add(ttl));
                    }
                    if let Some(reason) = error_reason.map(str::trim).filter(|s| !s.is_empty()) {
                        let truncated: String = reason.chars().take(240).collect();
                        p.last_error = Some(truncated);
                        p.last_error_at = Some(crate::service::current_utc_time_str());
                    }
                }
                if !flush_now {
                    let dirty = self.dirty_health_count.fetch_add(1, Ordering::Relaxed) + 1;
                    if dirty >= DAEMON_HEALTH_PERSIST_BATCH {
                        flush_now = true;
                    }
                }
                if flush_now {
                    self.dirty_health_count.store(0, Ordering::Relaxed);
                    Some(list.clone())
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some(snapshot) = updated_snapshot {
            if let Err(e) = self.storage.save_proxy_health(&snapshot) {
                eprintln!("[proxy-guard] Warning: Failed to persist proxy health result: {e}");
            }
        }
    }
}

impl Drop for ProxyPool {
    fn drop(&mut self) {
        if self.dirty_health_count.load(Ordering::Relaxed) > 0 {
            if let Ok(list) = self.proxies.read() {
                let snapshot = list.clone();
                drop(list);
                if let Err(e) = self.storage.save_proxy_health(&snapshot) {
                    eprintln!("[proxy-guard] Warning: Failed to flush proxy health on drop: {e}");
                }
            }
        }
        if self.dirty_rr_count.load(Ordering::Relaxed) > 0 {
            let current = self.rr_counter.load(Ordering::Relaxed);
            if let Err(e) = self.storage.save_rr_counter(current) {
                eprintln!("[proxy-guard] Warning: Failed to flush rr_counter on drop: {e}");
            }
        }
    }
}

impl ProxyPoolManagementPort for ProxyPool {
    fn add_proxy(&self, proxy: UpstreamProxy) -> Result<String, String> {
        proxy.validate_for_persistence()?;
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let proxy_id = proxy.id.clone();

        let mut list = self.storage.load_proxies();

        if let Some(pos) = list.iter().position(|p| p.id == proxy_id) {
            list[pos] = proxy;
        } else {
            list.push(proxy);
        }

        self.storage.save_proxies(&list)?;

        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }

        Ok(proxy_id)
    }

    fn add_proxies_batch(&self, proxies: Vec<UpstreamProxy>) -> Result<Vec<String>, String> {
        if proxies.is_empty() {
            return Ok(Vec::new());
        }
        for proxy in &proxies {
            proxy.validate_for_persistence()?;
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        let mut added_ids = Vec::with_capacity(proxies.len());

        for proxy in proxies {
            let proxy_id = proxy.id.clone();
            if let Some(pos) = list.iter().position(|p| p.id == proxy_id) {
                list[pos] = proxy;
            } else {
                list.push(proxy);
            }
            added_ids.push(proxy_id);
        }

        self.storage.save_proxies(&list)?;

        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }

        Ok(added_ids)
    }

    fn replace_proxies(&self, proxies: Vec<UpstreamProxy>) -> Result<(), String> {
        for proxy in &proxies {
            proxy.validate_for_persistence()?;
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut unique_proxies: Vec<UpstreamProxy> = Vec::with_capacity(proxies.len());
        let mut seen = std::collections::HashSet::with_capacity(proxies.len());
        for p in proxies {
            if seen.insert(p.id.clone()) {
                unique_proxies.push(p);
            }
        }
        self.storage.save_proxies(&unique_proxies)?;
        self.reconcile_group_rr_counters(&unique_proxies);
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = unique_proxies;
        }
        Ok(())
    }

    fn remove_proxy(&self, id: &str) -> Result<(), String> {
        let removed = self.remove_proxies_batch(&[id.to_string()])?;
        if removed.is_empty() {
            Err(format!("Proxy with ID '{id}' not found in pool"))
        } else {
            Ok(())
        }
    }

    fn remove_proxies_batch(&self, ids: &[String]) -> Result<Vec<String>, String> {
        let targets: std::collections::HashSet<&str> = ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if targets.is_empty() {
            return Err("Missing required 'ids' list".to_string());
        }
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        let mut removed = Vec::with_capacity(targets.len());

        list.retain(|p| {
            if targets.contains(p.id.as_str()) {
                removed.push(p.id.clone());
                false
            } else {
                true
            }
        });

        if removed.is_empty() {
            if ids.len() == 1 {
                return Err(format!("Proxy with ID '{}' not found in pool", ids[0]));
            }
            return Err("No matching proxy IDs found in pool".to_string());
        }

        self.storage.save_proxies(&list)?;
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        if let Ok(mut sessions) = self.sticky_sessions.write() {
            sessions.retain(|_, v| !removed.contains(&v.proxy_id));
        }
        if let Ok(mut counters) = self.group_rr_counters.lock() {
            for r in &removed {
                counters.remove(r);
            }
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(removed)
    }

    fn update_proxy(&self, patch: UpstreamProxyUpdate) -> Result<UpstreamProxy, String> {
        let _guard = self.mutation_lock.lock().map_err(|e| e.to_string())?;
        let mut list = self.storage.load_proxies();
        let pos = list
            .iter()
            .position(|p| p.id == patch.id)
            .ok_or_else(|| format!("Proxy with ID '{}' not found in pool", patch.id))?;
        let updated = patch.apply_to(&list[pos])?;
        if updated.id != patch.id
            && list
                .iter()
                .enumerate()
                .any(|(idx, p)| idx != pos && p.id == updated.id)
        {
            return Err(format!(
                "Another proxy with ID '{}' already exists in pool",
                updated.id
            ));
        }

        list[pos] = updated.clone();
        self.storage.save_proxies(&list)?;
        if let Ok(mut write_lock) = self.proxies.write() {
            *write_lock = list;
        }
        if updated.id != patch.id {
            if let Ok(mut sessions) = self.sticky_sessions.write() {
                sessions.retain(|_, v| v.proxy_id != patch.id);
            }
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(updated)
    }

    fn list_proxies(&self) -> Vec<UpstreamProxy> {
        self.proxies.read().map(|p| p.clone()).unwrap_or_default()
    }

    fn has_proxies(&self) -> bool {
        self.proxies.read().map(|p| !p.is_empty()).unwrap_or(false)
    }

    fn find_proxy_pool(&self, id: &str) -> Option<String> {
        let guard = self.proxies.read().ok()?;
        guard
            .iter()
            .find(|p| p.id == id || id.starts_with(&format!("{}:", p.host)))
            .and_then(|p| p.pool_name.clone())
    }

    fn select_proxy(&self, query: &ProxySelectionQuery) -> Option<UpstreamProxy> {
        let guard = self.proxies.read().ok()?;
        if guard.is_empty() {
            return None;
        }

        let now_secs = now_epoch_secs();
        let strategy = query.strategy.unwrap_or_else(|| {
            self.strategy
                .read()
                .map(|s| *s)
                .unwrap_or(ProxyRotationStrategy::RoundRobin)
        });

        let selected = if let Some(ref pref_id) = query.preferred_id {
            if let Some(found) = guard.iter().find(|p| {
                p.id == *pref_id
                    && p.enabled
                    && !p.is_auth_quarantined(now_secs)
                    && !query
                        .exclude_ids
                        .iter()
                        .any(|ex| same_proxy_identity(p, ex))
            }) {
                let preferred = found.clone();
                drop(guard);
                if strategy == ProxyRotationStrategy::StickySession {
                    self.ensure_sticky_preferred_assignment(&preferred, query);
                }
                preferred
            } else {
                let candidates = filter_candidates(&guard, query, strategy);
                let sel = self.apply_strategy(strategy, &candidates, query)?;
                drop(guard);
                sel
            }
        } else {
            let candidates = filter_candidates(&guard, query, strategy);
            if candidates.is_empty() {
                return None;
            }
            let sel = self.apply_strategy(strategy, &candidates, query)?;
            drop(guard);
            sel
        };

        let materialized = self.materialize_selected_proxy(selected, query, strategy);
        let effective_session =
            self.resolve_effective_session_token(&materialized, query, strategy);
        if let Some(token) = effective_session {
            Some(materialized.with_sticky_session_for(&token, query.country.as_deref()))
        } else {
            Some(materialized)
        }
    }

    fn select_fallback(
        &self,
        failed_id: &str,
        query: &ProxySelectionQuery,
    ) -> Option<UpstreamProxy> {
        let guard = self.proxies.read().ok()?;
        let strategy = query.strategy.unwrap_or_else(|| {
            self.strategy
                .read()
                .map(|s| *s)
                .unwrap_or(ProxyRotationStrategy::RoundRobin)
        });
        if let Some(fallback) = select_fallback_candidate(&guard, failed_id, query) {
            drop(guard);
            return Some(self.materialize_selected_proxy(fallback, query, strategy));
        }
        // If no distinct proxy is available, rotate to another concrete host inside the same Group Proxy.
        let now_secs = now_epoch_secs();
        let group_match = guard
            .iter()
            .find(|p| {
                same_proxy_identity(p, failed_id)
                    && p.enabled
                    && !p.is_auth_quarantined(now_secs)
                    && p.group_size() > 1
            })
            .cloned()?;
        drop(guard);
        Some(self.materialize_selected_proxy(group_match, query, ProxyRotationStrategy::RoundRobin))
    }

    fn record_proxy_result(&self, id: &str, success: bool) {
        self.apply_health_update(id, success, 1, None, None);
    }

    fn record_proxy_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        self.apply_health_update(id, false, 1, None, reason);
    }

    fn record_proxy_auth_failure(&self, id: &str) {
        self.apply_health_update(
            id,
            false,
            UNHEALTHY_FAILURE_THRESHOLD,
            Some(AUTH_407_QUARANTINE_TTL_SECS),
            Some("HTTP 407 Proxy Authentication Required"),
        );
    }

    fn record_proxy_auth_failure_with_reason(&self, id: &str, reason: Option<&str>) {
        self.apply_health_update(
            id,
            false,
            UNHEALTHY_FAILURE_THRESHOLD,
            Some(AUTH_407_QUARANTINE_TTL_SECS),
            reason.or(Some("HTTP 407 Proxy Authentication Required")),
        );
    }

    fn set_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String> {
        self.storage.save_strategy(strategy)?;
        let mut changed = false;
        {
            let mut lock = self
                .strategy
                .write()
                .map_err(|e| format!("Strategy lock acquisition error: {e}"))?;
            if *lock != strategy {
                *lock = strategy;
                changed = true;
            }
        }
        if changed {
            if let Ok(mut sessions) = self.sticky_sessions.write() {
                sessions.clear();
            }
        }
        self.last_pool_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        Ok(())
    }

    fn get_strategy(&self) -> ProxyRotationStrategy {
        self.strategy
            .read()
            .map(|s| *s)
            .unwrap_or(ProxyRotationStrategy::RoundRobin)
    }

    fn enable_daemon_batching(&self) {
        self.batch_daemon_mode.store(true, Ordering::Relaxed);
    }

    fn reload_from_storage(&self) {
        self.sync_pool_state_from_storage();
    }

    fn sync_from_storage_if_due(&self) {
        let now = now_epoch_secs();
        let last = self.last_pool_sync_secs.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 2
            && self
                .last_pool_sync_secs
                .compare_exchange(last, now, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
        {
            self.sync_pool_state_from_storage();
        }
    }

    fn get_proxy_listener_port(&self) -> u16 {
        self.proxy_listener_port.load(Ordering::Relaxed)
    }

    fn set_proxy_listener_port(&self, port: u16) -> Result<(), String> {
        self.storage.save_proxy_listener_port(port)?;
        self.proxy_listener_port.store(port, Ordering::Relaxed);
        Ok(())
    }

    fn set_runtime_proxy_listener_port(&self, port: u16) {
        self.proxy_listener_port.store(port, Ordering::Relaxed);
    }

    fn get_detected_public_ip(&self) -> Option<String> {
        self.detected_public_ip.read().ok().and_then(|g| g.clone())
    }

    fn set_detected_public_ip(&self, ip: String) {
        if let Ok(mut guard) = self.detected_public_ip.write() {
            *guard = Some(ip);
        }
    }

    fn get_proxy_auth_password(&self) -> Option<String> {
        if !self.auth_pw_env_override.load(Ordering::Relaxed) {
            let now = now_epoch_secs();
            let last = self.last_auth_pw_sync_secs.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= 2
                && self
                    .last_auth_pw_sync_secs
                    .compare_exchange(last, now, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
            {
                let loaded = self.storage.load_proxy_auth_password();
                if let Ok(mut guard) = self.proxy_auth_password.write() {
                    *guard = loaded;
                }
            }
        }
        self.proxy_auth_password.read().ok().and_then(|g| g.clone())
    }

    fn set_proxy_auth_password(&self, password: Option<String>) -> Result<(), String> {
        let normalized = password
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.storage
            .save_proxy_auth_password(normalized.as_deref())?;
        self.auth_pw_env_override.store(false, Ordering::Relaxed);
        self.last_auth_pw_sync_secs
            .store(now_epoch_secs(), Ordering::Relaxed);
        if let Ok(mut guard) = self.proxy_auth_password.write() {
            *guard = normalized;
        }
        Ok(())
    }

    fn set_runtime_proxy_auth_password(&self, password: Option<String>) {
        let normalized = password
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.auth_pw_env_override
            .store(normalized.is_some(), Ordering::Relaxed);
        if let Ok(mut guard) = self.proxy_auth_password.write() {
            *guard = normalized;
        }
    }
}
