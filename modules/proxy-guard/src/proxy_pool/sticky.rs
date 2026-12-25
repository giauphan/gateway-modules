//! Sticky Session Assignment and Token Rotation Tracker.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::ProxyPool;
use crate::domain::{
    compute_sticky_token_hex, evict_oldest_by_key, extract_inline_session_token_from_id,
    ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
};
use std::time::{Duration, Instant};

pub(super) const MAX_STICKY_SESSIONS: usize = 10_000;
pub(super) const DEFAULT_STICKY_TTL_SECS: u64 = 900;

#[derive(Debug, Clone)]
pub(super) struct StickyAssignment {
    pub(super) proxy_id: String,
    pub(super) pinned_host: Option<String>,
    pub(super) session_token: String,
    pub(super) expires_at: Instant,
}

pub(super) fn sticky_session_key(query: &ProxySelectionQuery) -> String {
    let norm_cc = query.effective_target_country();
    let norm_reg = query.normalized_region();
    let excl = query.normalized_excluded_countries();
    let excl_suffix = if excl.is_empty() {
        String::new()
    } else {
        format!(":excl={}", excl.join(","))
    };
    if let Some(sid) = query
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return match (norm_cc.as_deref(), norm_reg.as_deref()) {
            (None, None) => format!("{sid}{excl_suffix}"),
            (Some(cc), None) => format!("{sid}:cc={cc}{excl_suffix}"),
            (None, Some(reg)) => format!("{sid}:reg={reg}{excl_suffix}"),
            (Some(cc), Some(reg)) => format!("{sid}:cc={cc}:reg={reg}{excl_suffix}"),
        };
    }
    format!(
        "__timed10m__:pool={}:cc={}:reg={}:tag={}:prov={}:tier={}:cip={}{excl_suffix}",
        query.pool.as_deref().unwrap_or("*").to_ascii_lowercase(),
        norm_cc.as_deref().unwrap_or("*"),
        norm_reg.as_deref().unwrap_or("*"),
        query.tag.as_deref().unwrap_or("*").to_ascii_lowercase(),
        query
            .provider
            .as_deref()
            .unwrap_or("*")
            .to_ascii_lowercase(),
        query.clean_tier().as_str(),
        query
            .client_ip
            .as_deref()
            .unwrap_or("local")
            .to_ascii_lowercase()
    )
}

impl ProxyPool {
    fn lookup_cached_sticky_token(&self, key: &str, now: Instant) -> Option<String> {
        let sessions = self.sticky_sessions.read().ok()?;
        let existing = sessions.get(key)?;
        (now < existing.expires_at).then(|| existing.session_token.clone())
    }

    pub(super) fn record_sticky_assignment(
        &self,
        key: String,
        proxy_id: String,
        token: String,
        ttl: Duration,
        now: Instant,
    ) {
        if let Ok(mut sessions) = self.sticky_sessions.write() {
            if sessions.len() >= MAX_STICKY_SESSIONS {
                sessions.retain(|_, v| now < v.expires_at);
                if sessions.len() >= MAX_STICKY_SESSIONS {
                    evict_oldest_by_key(&mut sessions, MAX_STICKY_SESSIONS, |_, v| v.expires_at);
                }
            }
            sessions.insert(
                key,
                StickyAssignment {
                    proxy_id,
                    pinned_host: None,
                    session_token: token,
                    expires_at: now + ttl,
                },
            );
        }
    }

    fn seed_is_tainted(
        &self,
        selected: &UpstreamProxy,
        query: &ProxySelectionQuery,
        seed: &str,
        target_cc: Option<&str>,
    ) -> bool {
        let hex = compute_sticky_token_hex(seed);
        if self.resi_quarantine.is_token_quarantined(&hex) {
            return true;
        }
        if query.exclude_ids.iter().any(|ex| {
            extract_inline_session_token_from_id(ex)
                .is_some_and(|tok| tok.eq_ignore_ascii_case(&hex))
        }) {
            return true;
        }
        let materialized_id = selected
            .with_sticky_session_for(seed, target_cc)
            .concrete_id();
        if let Some(ip) = self
            .exit_ip_cache
            .get(&materialized_id, Some(seed))
            .or_else(|| self.exit_ip_cache.get(&materialized_id, Some(&hex)))
        {
            if self.resi_quarantine.is_exit_ip_quarantined(&ip) {
                return true;
            }
        }
        let snap = self
            .provider_dist
            .snapshot_for_provider(query.provider.as_deref(), "");
        snap.is_exact_id_in_cooldown(&materialized_id)
    }

    pub(super) fn resolve_effective_session_token(
        &self,
        selected: &UpstreamProxy,
        query: &ProxySelectionQuery,
        strategy: ProxyRotationStrategy,
    ) -> Option<String> {
        let now = Instant::now();
        let sticky_cfg = selected.sticky_session.as_ref().filter(|c| c.enabled);
        let excluded_same_family = query
            .exclude_ids
            .iter()
            .any(|ex| super::identity::same_proxy_identity(selected, ex));
        let req_cc = query.effective_target_country();
        let target_cc = selected.country.as_deref().or(req_cc.as_deref());
        let excl = query.normalized_excluded_countries();
        let excl_suffix = if excl.is_empty() {
            String::new()
        } else {
            format!("_excl-{}", excl.join(","))
        };
        let base_geo = req_cc
            .clone()
            .or_else(|| query.normalized_region().map(|r| format!("reg-{r}")))
            .unwrap_or_else(|| "*".to_string());
        let geo_key = format!("{base_geo}{excl_suffix}");

        for ex in &query.exclude_ids {
            if super::identity::is_distinct_sticky_session_instance(selected, ex) {
                let _ = self.resi_quarantine.quarantine_token(ex, 1_800);
            }
        }

        if query.round_robin {
            if sticky_cfg.is_some() || (excluded_same_family && selected.is_residential_product()) {
                return Some(self.resi_quarantine.mint_unquarantined_seed("auto-rr"));
            }
            return None;
        }

        if let Some(ref sid) = query.session_id {
            let trimmed = sid.trim();
            if trimmed.is_empty() {
                return None;
            }
            let key = format!(
                "sid:{}:{geo_key}:{trimmed}",
                selected.pool_name.as_deref().unwrap_or("default"),
            );
            if let Some(cfg) = sticky_cfg {
                let ttl = Duration::from_secs(cfg.ttl_secs.max(1));
                if !excluded_same_family {
                    if let Some(tok) = self.lookup_cached_sticky_token(&key, now) {
                        if !self.seed_is_tainted(selected, query, &tok, target_cc) {
                            return Some(tok);
                        }
                    }
                }
                let token = if excluded_same_family {
                    self.rotate_dirty_resi_session_impl(Some(trimmed), None, None)
                        .unwrap_or_else(|| self.resi_quarantine.mint_unquarantined_seed(trimmed))
                } else {
                    self.resi_quarantine.mint_unquarantined_seed(trimmed)
                };
                self.record_sticky_assignment(key, selected.id.clone(), token.clone(), ttl, now);
                return Some(token);
            }
            if selected.is_residential_product() {
                if !excluded_same_family {
                    let candidate = self
                        .resi_quarantine
                        .lookup_rotated_seed(trimmed)
                        .or_else(|| self.lookup_cached_sticky_token(&key, now))
                        .unwrap_or_else(|| trimmed.to_string());
                    if !self.seed_is_tainted(selected, query, &candidate, target_cc) {
                        return Some(candidate);
                    }
                }
                let token = self
                    .rotate_dirty_resi_session_impl(Some(trimmed), None, None)
                    .unwrap_or_else(|| self.resi_quarantine.mint_unquarantined_seed(trimmed));
                let ttl = Duration::from_secs(DEFAULT_STICKY_TTL_SECS);
                self.record_sticky_assignment(key, selected.id.clone(), token.clone(), ttl, now);
                return Some(token);
            }
            return Some(trimmed.to_string());
        }

        if let Some(cfg) = sticky_cfg {
            if strategy == ProxyRotationStrategy::RoundRobin {
                return Some(self.resi_quarantine.mint_unquarantined_seed("auto-rr"));
            }
            let auto_key = format!(
                "auto:{}:geo={geo_key}:prov={}:tier={}:cip={}",
                selected.pool_name.as_deref().unwrap_or(&selected.id),
                query
                    .provider
                    .as_deref()
                    .unwrap_or("*")
                    .to_ascii_lowercase(),
                query.clean_tier().as_str(),
                query
                    .client_ip
                    .as_deref()
                    .unwrap_or("local")
                    .to_ascii_lowercase()
            );
            if !excluded_same_family {
                if let Some(tok) = self.lookup_cached_sticky_token(&auto_key, now) {
                    if !self.seed_is_tainted(selected, query, &tok, target_cc) {
                        return Some(tok);
                    }
                }
            }
            let token = self.resi_quarantine.mint_unquarantined_seed("auto-session");
            let ttl = Duration::from_secs(cfg.ttl_secs.max(1));
            self.record_sticky_assignment(auto_key, selected.id.clone(), token.clone(), ttl, now);
            return Some(token);
        }

        if selected.supports_session_token_rotation() {
            let base_tainted = selected
                .auth
                .as_ref()
                .and_then(|a| extract_inline_session_token_from_id(&a.username))
                .is_some_and(|tok| self.resi_quarantine.is_token_quarantined(tok));
            if excluded_same_family || base_tainted {
                return Some(
                    self.resi_quarantine
                        .mint_unquarantined_seed("auto-failover"),
                );
            }
        }

        None
    }
}
