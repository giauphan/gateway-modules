//! Per-Provider Cleanliness Scoring, Provider-Scoped Cooldowns, Short-TTL Lease Affinity,
//! and Anti-Collision Distribution (`proxy_pool`).

use super::identity::{now_epoch_secs, same_proxy_identity};
use super::provider_rr::InflightReservationStore;
use crate::domain::{
    evict_oldest_by_key, CleanProxyTier, GenerationalMap, ProviderHealthRecord,
    ProxyFeedbackSignal, UpstreamProxy,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

const MAX_PROVIDER_STATS: usize = 8192;
const MAX_CLIENT_CURSORS: usize = 4096;
const MAX_ACTIVE_LEASES: usize = 4096;
const PROVIDER_COOLDOWN_TTL_SECS: u64 = 60;
const DEFAULT_LEASE_AFFINITY_TTL_SECS: u64 = 180;
const CAPTCHA_INHERITANCE_WINDOW_SECS: u64 = 30;

fn adaptive_cooldown_ttl_secs(next_failure_count: u32) -> u64 {
    match next_failure_count {
        0 | 1 => PROVIDER_COOLDOWN_TTL_SECS,
        2 => 180,
        3 => 600,
        _ => 1_800,
    }
}

fn historical_ewma_bps(success_count: u64, failure_count: u32) -> u32 {
    let total = success_count.saturating_add(u64::from(failure_count).saturating_mul(3));
    if total == 0 {
        return 9_500;
    }
    u32::try_from((success_count.saturating_mul(10_000) / total).min(10_000)).unwrap_or(9_500)
}

fn norm_opt(val: Option<&str>) -> String {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

fn norm_country_opt(val: Option<&str>) -> String {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
        .unwrap_or_default()
}

pub(super) fn effective_client_key(client_ip: Option<&str>, session_id: Option<&str>) -> String {
    let cip = norm_opt(client_ip);
    let sid = session_id.map(str::trim).filter(|s| !s.is_empty());
    match (cip.is_empty(), sid) {
        (false, Some(s)) => format!("{cip}#{s}"),
        (false, None) => cip,
        (true, Some(s)) => format!("#{s}"),
        (true, None) => String::new(),
    }
}

#[derive(Clone, Copy)]
struct ProviderProxyStats {
    success_count: u64,
    failure_count: u32,
    ewma_rate_bps: u32,
    signal_penalty: u8,
    cooldown_until_epoch_secs: Option<u64>,
    last_leased_seq: u64,
    lease_count: u64,
    updated_at_epoch_secs: u64,
}

impl Default for ProviderProxyStats {
    fn default() -> Self {
        Self {
            success_count: 0,
            failure_count: 0,
            ewma_rate_bps: 9_500,
            signal_penalty: 0,
            cooldown_until_epoch_secs: None,
            last_leased_seq: 0,
            lease_count: 0,
            updated_at_epoch_secs: 0,
        }
    }
}

fn decayed_penalty(raw_penalty: u8, updated_at: u64, now: u64) -> u8 {
    if raw_penalty == 0 || now <= updated_at {
        return raw_penalty;
    }
    raw_penalty.saturating_sub(u8::try_from((now - updated_at) / 30).unwrap_or(u8::MAX))
}

#[derive(Clone)]
struct ActiveLease {
    proxy_id: String,
    expires_at_epoch_secs: u64,
    last_used_epoch_secs: u64,
}

type LeaseKey = (String, String, String, String);

fn evict_provider_stats_if_full(map: &mut HashMap<(String, String), ProviderProxyStats>, now: u64) {
    evict_oldest_by_key(map, MAX_PROVIDER_STATS, |_, v| {
        (
            u8::from(v.cooldown_until_epoch_secs.is_some_and(|t| t > now)),
            v.updated_at_epoch_secs,
        )
    });
}

pub(super) struct ProviderDistributionStore {
    stats: RwLock<HashMap<(String, String), ProviderProxyStats>>,
    cursors: Mutex<GenerationalMap<(String, String), usize>>,
    active_leases: RwLock<HashMap<LeaseKey, ActiveLease>>,
    inflight: InflightReservationStore,
    lease_seq: AtomicU64,
}

impl ProviderDistributionStore {
    pub(super) fn new() -> Self {
        Self {
            stats: RwLock::new(HashMap::new()),
            cursors: Mutex::new(GenerationalMap::new(MAX_CLIENT_CURSORS)),
            active_leases: RwLock::new(HashMap::new()),
            inflight: InflightReservationStore::new(),
            lease_seq: AtomicU64::new(1),
        }
    }

    pub(super) fn reserve_round_robin_inflight(
        &self,
        proxy_id: &str,
        provider: Option<&str>,
        holder_key: &str,
    ) {
        let prov = norm_opt(provider);
        if !prov.is_empty() {
            self.inflight
                .reserve(proxy_id, &prov, holder_key, now_epoch_secs());
        }
    }

    pub(super) fn next_provider_rr_cursor(&self, provider: Option<&str>) -> usize {
        self.inflight.next_provider_cursor(&norm_opt(provider))
    }

    pub(super) fn record_outcome(
        &self,
        proxy_id: &str,
        provider: Option<&str>,
        success: bool,
        cooldown_ttl_secs: Option<u64>,
    ) {
        let pid = proxy_id.trim();
        let prov = norm_opt(provider);
        if pid.is_empty() || prov.is_empty() {
            return;
        }
        let now = now_epoch_secs();
        if let Ok(mut map) = self.stats.write() {
            if map.len() >= MAX_PROVIDER_STATS
                && !map.contains_key(&(pid.to_string(), prov.clone()))
            {
                evict_provider_stats_if_full(&mut map, now);
            }
            let entry = map.entry((pid.to_string(), prov.clone())).or_default();
            let first_obs = entry.success_count == 0 && entry.failure_count == 0;
            let cur_pen = decayed_penalty(entry.signal_penalty, entry.updated_at_epoch_secs, now);
            if success {
                entry.success_count = entry.success_count.saturating_add(1);
                entry.failure_count = entry.failure_count.saturating_sub(1);
                entry.ewma_rate_bps = if first_obs {
                    10_000
                } else {
                    (entry.ewma_rate_bps.saturating_mul(4) + 10_000) / 5
                };
                entry.signal_penalty = cur_pen.saturating_sub(4);
                if entry
                    .cooldown_until_epoch_secs
                    .is_some_and(|exp| exp <= now)
                {
                    entry.cooldown_until_epoch_secs = None;
                }
            } else {
                entry.failure_count = entry.failure_count.saturating_add(1);
                entry.ewma_rate_bps = if first_obs {
                    0
                } else {
                    (entry.ewma_rate_bps.saturating_mul(4)) / 5
                };
                entry.signal_penalty = cur_pen.saturating_add(15).min(80);
                if let Some(ttl) = cooldown_ttl_secs {
                    let eff_ttl = if ttl == PROVIDER_COOLDOWN_TTL_SECS {
                        adaptive_cooldown_ttl_secs(entry.failure_count)
                    } else {
                        ttl
                    };
                    let next_until = now.saturating_add(eff_ttl);
                    entry.cooldown_until_epoch_secs = Some(
                        entry
                            .cooldown_until_epoch_secs
                            .map_or(next_until, |cur| cur.max(next_until)),
                    );
                }
            }
            entry.updated_at_epoch_secs = now;
        }
        if cooldown_ttl_secs.is_some() {
            if let Ok(mut leases) = self.active_leases.write() {
                leases.retain(|(_, lp, _, _), v| !(*lp == prov && v.proxy_id == pid));
            }
        }
    }

    pub(super) fn record_rate_limit_cooldown(&self, proxy_id: &str, provider: Option<&str>) {
        self.record_outcome(proxy_id, provider, false, Some(PROVIDER_COOLDOWN_TTL_SECS));
    }

    pub(super) fn record_feedback_signal(
        &self,
        proxy_id: &str,
        provider: Option<&str>,
        signal: ProxyFeedbackSignal,
    ) {
        let pid = proxy_id.trim();
        if pid.is_empty() {
            return;
        }
        let raw_p = norm_opt(provider);
        let prov = if raw_p.is_empty() {
            "global".to_string()
        } else {
            raw_p
        };
        let now = now_epoch_secs();
        let (delta_penalty, cooldown_opt) = signal.penalty_and_cooldown();
        if let Ok(mut map) = self.stats.write() {
            if map.len() >= MAX_PROVIDER_STATS
                && !map.contains_key(&(pid.to_string(), prov.clone()))
            {
                evict_provider_stats_if_full(&mut map, now);
            }
            let entry = map.entry((pid.to_string(), prov.clone())).or_default();
            let cur_pen = decayed_penalty(entry.signal_penalty, entry.updated_at_epoch_secs, now);
            if delta_penalty <= 0 {
                entry.signal_penalty =
                    cur_pen.saturating_sub(u8::try_from(-delta_penalty).unwrap_or(10));
                entry.success_count = entry.success_count.saturating_add(1);
                entry.failure_count = 0;
                entry.ewma_rate_bps = (entry.ewma_rate_bps.saturating_mul(4) + 10_000) / 5;
                entry.cooldown_until_epoch_secs = None;
            } else {
                entry.signal_penalty = cur_pen
                    .saturating_add(u8::try_from(delta_penalty).unwrap_or(50))
                    .min(85);
                entry.failure_count = entry.failure_count.saturating_add(1);
                entry.ewma_rate_bps = (entry.ewma_rate_bps.saturating_mul(3)) / 5;
                if let Some(ttl) = cooldown_opt {
                    entry.cooldown_until_epoch_secs = Some(now.saturating_add(ttl));
                }
            }
            entry.updated_at_epoch_secs = now;
        }
        if cooldown_opt.is_some() {
            if let Ok(mut leases) = self.active_leases.write() {
                leases.retain(|(_, lp, _, _), v| !(*lp == prov && v.proxy_id == pid));
            }
        }
    }

    pub(super) fn record_lease(&self, proxy_id: &str, provider: Option<&str>) {
        let pid = proxy_id.trim();
        if pid.is_empty() {
            return;
        }
        let prov = norm_opt(provider);
        let seq = self.lease_seq.fetch_add(1, Ordering::Relaxed);
        let now = now_epoch_secs();
        if let Ok(mut map) = self.stats.write() {
            if map.len() >= MAX_PROVIDER_STATS
                && !map.contains_key(&(pid.to_string(), prov.clone()))
            {
                evict_provider_stats_if_full(&mut map, now);
            }
            let entry = map.entry((pid.to_string(), prov)).or_default();
            entry.last_leased_seq = seq;
            entry.lease_count = entry.lease_count.saturating_add(1);
            entry.updated_at_epoch_secs = now;
        }
    }

    pub(super) fn invalidate_leases_for_proxies(&self, proxy_ids: &[String]) {
        if !proxy_ids.is_empty() {
            if let Ok(mut leases) = self.active_leases.write() {
                leases.retain(|_, v| !proxy_ids.contains(&v.proxy_id));
            }
            self.inflight.invalidate_for_proxies(proxy_ids);
        }
    }

    pub(super) fn clear_cooldowns(&self) {
        let now = now_epoch_secs();
        if let Ok(mut map) = self.stats.write() {
            for entry in map.values_mut() {
                entry.cooldown_until_epoch_secs = None;
                entry.failure_count = 0;
                entry.signal_penalty = 0;
                entry.ewma_rate_bps = 9_500;
                entry.updated_at_epoch_secs = now;
            }
        }
        if let Ok(mut leases) = self.active_leases.write() {
            leases.clear();
        }
        self.inflight.clear();
    }

    pub(super) fn get_active_lease(
        &self,
        client_key: &str,
        provider: Option<&str>,
        country: Option<&str>,
        pool: Option<&str>,
    ) -> Option<String> {
        let prov = norm_opt(provider);
        if client_key.is_empty() || prov.is_empty() {
            return None;
        }
        let now = now_epoch_secs();
        let leases = self.active_leases.read().ok()?;
        let entry = leases.get(&(
            client_key.to_string(),
            prov,
            norm_country_opt(country),
            norm_opt(pool),
        ))?;
        (entry.expires_at_epoch_secs > now).then(|| entry.proxy_id.clone())
    }

    pub(super) fn record_active_lease(
        &self,
        client_key: &str,
        provider: Option<&str>,
        country: Option<&str>,
        pool: Option<&str>,
        proxy_id: &str,
        ttl_secs: Option<u64>,
    ) {
        let prov = norm_opt(provider);
        let pid = proxy_id.trim();
        if client_key.is_empty() || prov.is_empty() || pid.is_empty() {
            return;
        }
        let now = now_epoch_secs();
        let ttl = ttl_secs.unwrap_or(DEFAULT_LEASE_AFFINITY_TTL_SECS).max(1);
        let key = (
            client_key.to_string(),
            prov,
            norm_country_opt(country),
            norm_opt(pool),
        );
        if let Ok(mut leases) = self.active_leases.write() {
            if leases.len() >= MAX_ACTIVE_LEASES && !leases.contains_key(&key) {
                leases.retain(|_, v| v.expires_at_epoch_secs > now);
                if leases.len() >= MAX_ACTIVE_LEASES {
                    evict_oldest_by_key(&mut leases, MAX_ACTIVE_LEASES, |_, v| {
                        v.last_used_epoch_secs
                    });
                }
            }
            leases.insert(
                key,
                ActiveLease {
                    proxy_id: pid.to_string(),
                    expires_at_epoch_secs: now.saturating_add(ttl),
                    last_used_epoch_secs: now,
                },
            );
        }
    }

    pub(super) fn invalidate_active_lease(
        &self,
        client_key: &str,
        provider: Option<&str>,
        country: Option<&str>,
        pool: Option<&str>,
    ) {
        let prov = norm_opt(provider);
        if !client_key.is_empty() && !prov.is_empty() {
            if let Ok(mut leases) = self.active_leases.write() {
                leases.remove(&(
                    client_key.to_string(),
                    prov,
                    norm_country_opt(country),
                    norm_opt(pool),
                ));
            }
        }
    }

    pub(super) fn invalidate_client_provider_leases(
        &self,
        client_ip: Option<&str>,
        session_id: Option<&str>,
        provider: &str,
    ) {
        let prov = norm_opt(Some(provider));
        if prov.is_empty() {
            return;
        }
        let key = effective_client_key(client_ip, session_id);
        let cip = norm_opt(client_ip);
        let has_session = !norm_opt(session_id).is_empty();
        if let Ok(mut leases) = self.active_leases.write() {
            leases.retain(|(ck, p, _, _), _| {
                if *p != prov {
                    return true;
                }
                if !key.is_empty() && *ck == key {
                    return false;
                }
                has_session || cip.is_empty() || (*ck != cip && !ck.starts_with(&format!("{cip}#")))
            });
        }
    }

    pub(super) fn resolve_recent_lease_provider(
        &self,
        client_ip: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<String> {
        let key = effective_client_key(client_ip, session_id);
        let cip = norm_opt(client_ip);
        if key.is_empty() && cip.is_empty() {
            return None;
        }
        let now = now_epoch_secs();
        let leases = self.active_leases.read().ok()?;
        leases
            .iter()
            .filter(|((ck, _, _, _), v)| {
                let matches_caller = if !key.is_empty() {
                    *ck == key
                } else {
                    !cip.is_empty() && (*ck == cip || ck.starts_with(&format!("{cip}#")))
                };
                matches_caller
                    && v.expires_at_epoch_secs > now
                    && now.saturating_sub(v.last_used_epoch_secs) <= CAPTCHA_INHERITANCE_WINDOW_SECS
            })
            .max_by_key(|(_, v)| v.last_used_epoch_secs)
            .map(|((_, prov, _, _), _)| prov.clone())
    }

    pub(super) fn next_cursor(&self, client_key: &str, provider: Option<&str>) -> Option<usize> {
        let prov = norm_opt(provider);
        if client_key.is_empty() && prov.is_empty() {
            return None;
        }
        let mut map = self.cursors.lock().ok()?;
        let entry = map.get_mut_or_insert_with((client_key.to_string(), prov), || 0);
        let current = *entry;
        *entry = current.wrapping_add(1);
        Some(current)
    }

    pub(super) fn snapshot_for_provider(
        &self,
        provider: Option<&str>,
        caller_client_key: &str,
    ) -> ProviderDistributionSnapshot {
        let prov = norm_opt(provider);
        let now = now_epoch_secs();
        let mut by_proxy = HashMap::new();
        if let Ok(map) = self.stats.read() {
            for ((pid, p), st) in map.iter() {
                if *p == prov {
                    by_proxy.insert(
                        pid.clone(),
                        ProviderProxySnap {
                            success_count: st.success_count,
                            failure_count: st.failure_count,
                            ewma_rate_bps: st.ewma_rate_bps,
                            signal_penalty: decayed_penalty(
                                st.signal_penalty,
                                st.updated_at_epoch_secs,
                                now,
                            ),
                            in_cooldown: st.cooldown_until_epoch_secs.is_some_and(|exp| exp > now),
                            cooldown_until_epoch_secs: st
                                .cooldown_until_epoch_secs
                                .filter(|&exp| exp > now),
                            last_leased_seq: st.last_leased_seq,
                            lease_count: st.lease_count,
                        },
                    );
                }
            }
            if prov != "global" {
                for ((pid, p), st) in map.iter() {
                    if *p == "global" {
                        let g_pen =
                            decayed_penalty(st.signal_penalty, st.updated_at_epoch_secs, now);
                        let g_cool = st.cooldown_until_epoch_secs.is_some_and(|exp| exp > now);
                        by_proxy
                            .entry(pid.clone())
                            .and_modify(|existing| {
                                existing.signal_penalty = existing.signal_penalty.max(g_pen);
                                existing.in_cooldown |= g_cool;
                            })
                            .or_insert(ProviderProxySnap {
                                success_count: st.success_count,
                                failure_count: st.failure_count,
                                ewma_rate_bps: st.ewma_rate_bps,
                                signal_penalty: g_pen,
                                in_cooldown: g_cool,
                                cooldown_until_epoch_secs: st
                                    .cooldown_until_epoch_secs
                                    .filter(|&exp| exp > now),
                                last_leased_seq: st.last_leased_seq,
                                lease_count: st.lease_count,
                            });
                    }
                }
            }
        }
        let mut other_active_proxies = HashSet::new();
        let mut other_inflight_proxies = HashSet::new();
        if !prov.is_empty() {
            if let Ok(leases) = self.active_leases.read() {
                for ((ck, p, _, _), lease) in leases.iter() {
                    if *p == prov
                        && lease.expires_at_epoch_secs > now
                        && (caller_client_key.is_empty() || ck != caller_client_key)
                    {
                        other_active_proxies.insert(lease.proxy_id.clone());
                    }
                }
            }
            self.inflight.collect_other_holders(
                &prov,
                caller_client_key,
                now,
                &mut other_active_proxies,
            );
            self.inflight
                .collect_active_reservations(&prov, now, &mut other_inflight_proxies);
        }
        ProviderDistributionSnapshot {
            has_provider: !prov.is_empty(),
            by_proxy,
            other_active_proxies,
            other_inflight_proxies,
        }
    }

    pub(super) fn export_health_records(&self) -> Vec<ProviderHealthRecord> {
        let Ok(map) = self.stats.read() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(map.len());
        for ((proxy_id, provider), st) in map.iter() {
            if !provider.is_empty() {
                out.push(ProviderHealthRecord {
                    proxy_id: proxy_id.clone(),
                    provider: provider.clone(),
                    success_count: st.success_count,
                    failure_count: st.failure_count,
                    cooldown_until_epoch_secs: st.cooldown_until_epoch_secs,
                    last_leased_seq: st.last_leased_seq,
                    lease_count: st.lease_count,
                    updated_at_epoch_secs: st.updated_at_epoch_secs,
                });
            }
        }
        out
    }

    pub(super) fn merge_health_records(&self, records: &[ProviderHealthRecord]) {
        if records.is_empty() {
            return;
        }
        let mut max_seq = self.lease_seq.load(Ordering::Relaxed);
        if let Ok(mut map) = self.stats.write() {
            for rec in records {
                let pid = rec.proxy_id.trim();
                let prov = norm_opt(Some(&rec.provider));
                if pid.is_empty() || prov.is_empty() {
                    continue;
                }
                let entry = map.entry((pid.to_string(), prov)).or_default();
                if rec.updated_at_epoch_secs >= entry.updated_at_epoch_secs {
                    entry.success_count = rec.success_count;
                    entry.failure_count = rec.failure_count;
                    entry.ewma_rate_bps = historical_ewma_bps(rec.success_count, rec.failure_count);
                    entry.cooldown_until_epoch_secs = rec.cooldown_until_epoch_secs;
                    entry.last_leased_seq = entry.last_leased_seq.max(rec.last_leased_seq);
                    entry.lease_count = entry.lease_count.max(rec.lease_count);
                    entry.updated_at_epoch_secs = rec.updated_at_epoch_secs;
                } else {
                    entry.last_leased_seq = entry.last_leased_seq.max(rec.last_leased_seq);
                    entry.lease_count = entry.lease_count.max(rec.lease_count);
                }
                if rec.last_leased_seq >= max_seq {
                    max_seq = rec.last_leased_seq.saturating_add(1);
                }
            }
        }
        let mut cur = self.lease_seq.load(Ordering::Relaxed);
        while max_seq > cur {
            match self.lease_seq.compare_exchange_weak(
                cur,
                max_seq,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ProviderProxySnap {
    pub(super) success_count: u64,
    pub(super) failure_count: u32,
    pub(super) ewma_rate_bps: u32,
    pub(super) signal_penalty: u8,
    pub(super) in_cooldown: bool,
    pub(super) cooldown_until_epoch_secs: Option<u64>,
    pub(super) last_leased_seq: u64,
    pub(super) lease_count: u64,
}

#[derive(Default)]
pub(super) struct ProviderDistributionSnapshot {
    has_provider: bool,
    by_proxy: HashMap<String, ProviderProxySnap>,
    other_active_proxies: HashSet<String>,
    other_inflight_proxies: HashSet<String>,
}

impl ProviderDistributionSnapshot {
    pub(super) fn find(&self, proxy: &UpstreamProxy) -> Option<&ProviderProxySnap> {
        self.by_proxy.get(&proxy.id).or_else(|| {
            self.by_proxy
                .iter()
                .find(|(id, _)| same_proxy_identity(proxy, id))
                .map(|(_, v)| v)
        })
    }

    pub(super) fn is_in_provider_cooldown(&self, proxy: &UpstreamProxy) -> bool {
        self.find(proxy).is_some_and(|s| s.in_cooldown)
    }

    pub(super) fn signal_penalty(&self, proxy: &UpstreamProxy) -> u8 {
        self.find(proxy).map_or(0, |s| s.signal_penalty)
    }

    pub(super) fn clean_score(&self, proxy: &UpstreamProxy) -> u8 {
        if self.is_in_provider_cooldown(proxy) {
            return 15;
        }
        let asn_part = u32::from(proxy.asn_lineage_score()) * 35;
        let ewma_bps = self.find(proxy).map_or_else(
            || self.effective_success_rate_bps(proxy),
            |s| {
                let hist = self.effective_success_rate_bps(proxy);
                if s.success_count == 0 && s.failure_count == 0 && s.signal_penalty == 0 {
                    hist
                } else {
                    (s.ewma_rate_bps + hist) / 2
                }
            },
        );
        let health_part = (ewma_bps / 100) * 45;
        let fails = self.effective_failure_count(proxy);
        let freshness_part: u32 = if fails == 0 && !self.in_use_by_same_provider_other_client(proxy)
        {
            2000
        } else if fails == 0 {
            1200
        } else {
            0
        };
        let penalty = u32::from(self.signal_penalty(proxy))
            .saturating_mul(100)
            .saturating_add(fails.saturating_mul(1600));
        let raw = asn_part
            .saturating_add(health_part)
            .saturating_add(freshness_part)
            .saturating_sub(penalty);
        u8::try_from((raw / 100).min(100)).unwrap_or(100)
    }

    pub(super) fn satisfies_clean_tier(&self, proxy: &UpstreamProxy, tier: CleanProxyTier) -> bool {
        match tier {
            CleanProxyTier::Standard | CleanProxyTier::CleanPrefer => true,
            CleanProxyTier::CleanStrict => {
                !proxy.is_datacenter_product()
                    && !self.is_in_provider_cooldown(proxy)
                    && self.signal_penalty(proxy) == 0
                    && self.effective_failure_count(proxy) == 0
                    && self.clean_score(proxy) >= 85
            }
        }
    }

    pub(super) fn in_use_by_same_provider_other_client(&self, proxy: &UpstreamProxy) -> bool {
        self.has_provider
            && (self.other_active_proxies.contains(&proxy.id)
                || self
                    .other_active_proxies
                    .iter()
                    .any(|id| same_proxy_identity(proxy, id)))
    }

    pub(super) fn in_inflight_by_other_worker(&self, proxy: &UpstreamProxy) -> bool {
        self.has_provider
            && (self.other_inflight_proxies.contains(&proxy.id)
                || self
                    .other_inflight_proxies
                    .iter()
                    .any(|id| same_proxy_identity(proxy, id)))
    }

    pub(super) fn effective_failure_count(&self, proxy: &UpstreamProxy) -> u32 {
        if self.has_provider {
            if let Some(st) = self.find(proxy) {
                return st.failure_count;
            }
        }
        proxy.failure_count
    }

    pub(super) fn effective_success_rate_bps(&self, proxy: &UpstreamProxy) -> u32 {
        if self.has_provider {
            if let Some(st) = self.find(proxy) {
                let total = st.success_count.saturating_add(u64::from(st.failure_count));
                if let Some(bps) = st.success_count.saturating_mul(10_000).checked_div(total) {
                    return u32::try_from(bps.min(10_000)).unwrap_or(10_000);
                }
            }
        }
        proxy.success_rate_bps()
    }

    pub(super) fn provider_only_failure_count(&self, proxy: &UpstreamProxy) -> u32 {
        self.find(proxy).map_or(0, |s| s.failure_count)
    }

    pub(super) fn is_provider_degraded(&self, proxy: &UpstreamProxy) -> bool {
        self.is_in_provider_cooldown(proxy)
            || self.signal_penalty(proxy) > 0
            || self
                .find(proxy)
                .is_some_and(|s| s.failure_count > 0 && s.ewma_rate_bps < 7_000)
    }

    pub(super) fn provider_clean_score(&self, proxy: &UpstreamProxy) -> u8 {
        if self.is_in_provider_cooldown(proxy) {
            return 15;
        }
        let asn_part = u32::from(proxy.asn_lineage_score()) * 35;
        let ewma_bps = self.find(proxy).map_or(9_500, |s| s.ewma_rate_bps);
        let health_part = (ewma_bps / 100) * 45;
        let fails = self.provider_only_failure_count(proxy);
        let freshness_part: u32 = if fails == 0 && !self.in_use_by_same_provider_other_client(proxy)
        {
            2000
        } else if fails == 0 {
            1200
        } else {
            0
        };
        let penalty = u32::from(self.signal_penalty(proxy))
            .saturating_mul(100)
            .saturating_add(fails.saturating_mul(1600));
        let raw = asn_part
            .saturating_add(health_part)
            .saturating_add(freshness_part)
            .saturating_sub(penalty);
        u8::try_from((raw / 100).min(100)).unwrap_or(100)
    }

    pub(super) fn has_provider_stats(&self) -> bool {
        !self.by_proxy.is_empty()
    }

    pub(super) fn last_leased_seq(&self, proxy: &UpstreamProxy) -> u64 {
        self.find(proxy).map_or(0, |s| s.last_leased_seq)
    }
}
