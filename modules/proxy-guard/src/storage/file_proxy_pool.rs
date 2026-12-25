//! File-Based `.state/*` Implementation of `ProxyPoolStoragePort`.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`storage`).

use super::io::atomic_write_file_opts;
use super::{normalize_legacy_proxy_ids, FileStorageAdapter};
use crate::domain::{
    DispatchDecisionEntry, ProxyRotationStrategy, ResiRotationStateSnapshot, UpstreamProxy,
    MAX_DISPATCH_DECISIONS,
};
use crate::ports::ProxyPoolStoragePort;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

impl FileStorageAdapter {
    fn rr_counter_file(&self) -> PathBuf {
        self.state_file("rr_counter.txt")
    }

    fn strategy_file(&self) -> PathBuf {
        self.state_file("rotation_strategy.txt")
    }

    fn proxy_listener_port_file(&self) -> PathBuf {
        self.state_file("proxy_listener_port.txt")
    }

    fn detected_public_ip_file(&self) -> PathBuf {
        self.state_file("detected_public_ip.txt")
    }

    fn proxy_auth_password_file(&self) -> PathBuf {
        self.state_file("proxy_auth_password.txt")
    }

    fn health_reset_seq_file(&self) -> PathBuf {
        self.state_file("health_reset_seq.txt")
    }

    fn client_ip_allowlist_file(&self) -> PathBuf {
        self.state_file("client_ip_allowlist.json")
    }

    fn resi_allowed_providers_file(&self) -> PathBuf {
        self.state_file("resi_allowed_providers.json")
    }

    fn verify_clean_providers_file(&self) -> PathBuf {
        self.state_file("verify_clean_providers.json")
    }

    fn verify_clean_max_latency_ms_file(&self) -> PathBuf {
        self.state_file("verify_clean_max_latency_ms.json")
    }

    fn verify_clean_probe_urls_file(&self) -> PathBuf {
        self.state_file("verify_clean_probe_urls.json")
    }

    fn max_concurrent_per_proxy_file(&self) -> PathBuf {
        self.state_file("max_concurrent_per_proxy.json")
    }

    fn resi_rotation_state_file(&self) -> PathBuf {
        self.state_file("resi_rotation_state.json")
    }

    fn dispatch_decisions_file(&self) -> PathBuf {
        self.state_file("dispatch_decisions.json")
    }

    fn write_proxies_internal(
        &self,
        proxies: &[UpstreamProxy],
        sync_to_disk: bool,
    ) -> Result<(), String> {
        if self.proxies_corrupted.load(Ordering::SeqCst) {
            return Err(format!(
                "Cannot overwrite unreadable/corrupted proxies file {:?}; manual recovery required",
                self.proxies_file()
            ));
        }
        let json = serde_json::to_string(proxies).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.proxies_file(), &json, sync_to_disk)?;
        let mut lock = self
            .proxies_cache
            .write()
            .map_err(|e| format!("Lock acquisition error: {e}"))?;
        *lock = proxies.to_vec();
        Ok(())
    }
}

impl ProxyPoolStoragePort for FileStorageAdapter {
    fn load_proxies(&self) -> Vec<UpstreamProxy> {
        if let Ok(data) = fs::read_to_string(self.proxies_file()) {
            if let Ok(mut loaded) = serde_json::from_str::<Vec<UpstreamProxy>>(&data) {
                normalize_legacy_proxy_ids(&mut loaded);
                if let Ok(mut lock) = self.proxies_cache.write() {
                    *lock = loaded.clone();
                }
                return loaded;
            }
        }
        self.proxies_cache
            .read()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    fn save_proxies(&self, proxies: &[UpstreamProxy]) -> Result<(), String> {
        self.write_proxies_internal(proxies, true)
    }

    fn save_proxy_health(&self, proxies: &[UpstreamProxy]) -> Result<(), String> {
        self.write_proxies_internal(proxies, false)
    }

    fn load_rr_counter(&self) -> usize {
        fs::read_to_string(self.rr_counter_file())
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0)
    }

    fn save_rr_counter(&self, counter: usize) -> Result<(), String> {
        atomic_write_file_opts(&self.rr_counter_file(), &counter.to_string(), false)
    }

    fn load_strategy(&self) -> Option<ProxyRotationStrategy> {
        fs::read_to_string(self.strategy_file())
            .ok()
            .and_then(|s| ProxyRotationStrategy::parse(&s))
    }

    fn save_strategy(&self, strategy: ProxyRotationStrategy) -> Result<(), String> {
        atomic_write_file_opts(&self.strategy_file(), strategy.as_str(), true)
    }

    fn load_proxy_listener_port(&self) -> Option<u16> {
        fs::read_to_string(self.proxy_listener_port_file())
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
    }

    fn save_proxy_listener_port(&self, port: u16) -> Result<(), String> {
        atomic_write_file_opts(&self.proxy_listener_port_file(), &port.to_string(), true)
    }

    fn load_detected_public_ip(&self) -> Option<String> {
        fs::read_to_string(self.detected_public_ip_file())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn save_detected_public_ip(&self, ip: &str) -> Result<(), String> {
        atomic_write_file_opts(&self.detected_public_ip_file(), ip.trim(), true)
    }

    fn load_proxy_auth_password(&self) -> Option<String> {
        fs::read_to_string(self.proxy_auth_password_file())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn save_proxy_auth_password(&self, password: Option<&str>) -> Result<(), String> {
        let normalized = password.map(str::trim).unwrap_or("");
        atomic_write_file_opts(&self.proxy_auth_password_file(), normalized, true)
    }

    fn load_health_reset_seq(&self) -> u64 {
        fs::read_to_string(self.health_reset_seq_file())
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    fn bump_health_reset_seq(&self) -> Result<u64, String> {
        let next = self.load_health_reset_seq().saturating_add(1);
        atomic_write_file_opts(&self.health_reset_seq_file(), &next.to_string(), true)?;
        Ok(next)
    }

    fn load_client_ip_allowlist(&self) -> Vec<String> {
        fs::read_to_string(self.client_ip_allowlist_file())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_client_ip_allowlist(&self, entries: &[String]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.client_ip_allowlist_file(), &json, true)
    }

    fn load_resi_allowed_providers(&self) -> Vec<String> {
        fs::read_to_string(self.resi_allowed_providers_file())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_resi_allowed_providers(&self, entries: &[String]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.resi_allowed_providers_file(), &json, true)
    }

    fn load_verify_clean_providers(&self) -> Vec<String> {
        fs::read_to_string(self.verify_clean_providers_file())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_verify_clean_providers(&self, entries: &[String]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.verify_clean_providers_file(), &json, true)
    }

    fn load_verify_clean_max_latency_ms(&self) -> Option<u64> {
        fs::read_to_string(self.verify_clean_max_latency_ms_file())
            .ok()
            .and_then(|s| {
                serde_json::from_str::<u64>(&s)
                    .ok()
                    .or_else(|| s.trim().parse::<u64>().ok())
            })
    }

    fn save_verify_clean_max_latency_ms(&self, max_ms: u64) -> Result<(), String> {
        let json = serde_json::to_string(&max_ms).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.verify_clean_max_latency_ms_file(), &json, true)
    }

    fn load_verify_clean_probe_urls(&self) -> BTreeMap<String, String> {
        fs::read_to_string(self.verify_clean_probe_urls_file())
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_verify_clean_probe_urls(
        &self,
        entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.verify_clean_probe_urls_file(), &json, true)
    }

    fn load_client_preferred_countries(&self) -> BTreeMap<String, String> {
        fs::read_to_string(self.state_file("client_preferred_countries.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_client_preferred_countries(
        &self,
        entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(
            &self.state_file("client_preferred_countries.json"),
            &json,
            true,
        )
    }

    fn load_provider_preferred_countries(&self) -> BTreeMap<String, String> {
        fs::read_to_string(self.state_file("provider_preferred_countries.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_provider_preferred_countries(
        &self,
        entries: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        atomic_write_file_opts(
            &self.state_file("provider_preferred_countries.json"),
            &json,
            true,
        )
    }

    fn load_max_concurrent_per_proxy(&self) -> Option<usize> {
        fs::read_to_string(self.max_concurrent_per_proxy_file())
            .ok()
            .and_then(|s| {
                serde_json::from_str::<usize>(&s)
                    .ok()
                    .or_else(|| s.trim().parse::<usize>().ok())
            })
    }

    fn save_max_concurrent_per_proxy(&self, limit: usize) -> Result<(), String> {
        let json = serde_json::to_string(&limit).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.max_concurrent_per_proxy_file(), &json, true)
    }

    fn load_resi_rotation_state(&self) -> Option<ResiRotationStateSnapshot> {
        fs::read_to_string(self.resi_rotation_state_file())
            .ok()
            .and_then(|s| serde_json::from_str::<ResiRotationStateSnapshot>(&s).ok())
    }

    fn save_resi_rotation_state(&self, state: &ResiRotationStateSnapshot) -> Result<(), String> {
        let json = serde_json::to_string(state).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&self.resi_rotation_state_file(), &json, false)
    }

    fn append_dispatch_decision(&self, entry: &DispatchDecisionEntry) -> Result<(), String> {
        let _guard = self
            .dispatch_decisions_lock
            .lock()
            .map_err(|e| format!("Dispatch decisions lock error: {e}"))?;
        let path = self.dispatch_decisions_file();
        let mut items: Vec<DispatchDecisionEntry> = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<DispatchDecisionEntry>>(&s).ok())
            .unwrap_or_default();
        items.push(entry.clone());
        if items.len() > MAX_DISPATCH_DECISIONS {
            let drain_cnt = items.len() - MAX_DISPATCH_DECISIONS;
            items.drain(0..drain_cnt);
        }
        let json = serde_json::to_string(&items).map_err(|e| e.to_string())?;
        atomic_write_file_opts(&path, &json, false)
    }

    fn load_dispatch_decisions(
        &self,
        provider: Option<&str>,
        limit: usize,
    ) -> Vec<DispatchDecisionEntry> {
        let _guard = self.dispatch_decisions_lock.lock().ok();
        let cap = limit.clamp(1, MAX_DISPATCH_DECISIONS);
        let norm_prov = provider.map(str::trim).filter(|s| !s.is_empty());
        let items: Vec<DispatchDecisionEntry> = fs::read_to_string(self.dispatch_decisions_file())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<DispatchDecisionEntry>>(&s).ok())
            .unwrap_or_default();
        items
            .into_iter()
            .rev()
            .filter(|d| norm_prov.is_none_or(|pf| d.provider.eq_ignore_ascii_case(pf)))
            .take(cap)
            .collect()
    }
}
