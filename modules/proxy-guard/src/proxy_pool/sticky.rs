//! Sticky Session Assignment and Token Rotation Tracker.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::ProxyPool;
use crate::domain::{
    evict_oldest_by_key, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
};
use std::sync::atomic::Ordering;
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
    let norm_cc = query.normalized_country();
    let norm_reg = query.normalized_region();
    if let Some(sid) = query
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return match (norm_cc.as_deref(), norm_reg.as_deref()) {
            (None, None) => sid.to_string(),
            (Some(cc), None) => format!("{sid}:cc={cc}"),
            (None, Some(reg)) => format!("{sid}:reg={reg}"),
            (Some(cc), Some(reg)) => format!("{sid}:cc={cc}:reg={reg}"),
        };
    }
    format!(
        "__timed10m__:pool={}:cc={}:reg={}:tag={}:prov={}:tier={}:cip={}",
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
        let geo_key = query
            .normalized_country()
            .or_else(|| query.normalized_region().map(|r| format!("reg-{r}")))
            .unwrap_or_else(|| "*".to_string());

        if query.round_robin {
            if sticky_cfg.is_some() || (excluded_same_family && selected.is_residential_product()) {
                let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
                return Some(format!("auto-rr-{epoch}"));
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
                if !excluded_same_family {
                    if let Some(tok) = self.lookup_cached_sticky_token(&key, now) {
                        return Some(tok);
                    }
                }
                let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
                let token = format!("{trimmed}-r{epoch}");
                let ttl = Duration::from_secs(cfg.ttl_secs.max(1));
                self.record_sticky_assignment(key, selected.id.clone(), token.clone(), ttl, now);
                return Some(token);
            }
            // Residential gateways with inline `-session-` adaptation (e.g. Bifrost/Oxylabs without
            // an explicit `sticky_session` struct): keep `trimmed` deterministic on first dial,
            // but automatically rotate & cache a healthy replacement token (`trimmed-rN`) for 15m
            // whenever `excluded_same_family` signals the original residential peer went offline!
            if selected.is_residential_product() {
                if !excluded_same_family {
                    return Some(
                        self.lookup_cached_sticky_token(&key, now)
                            .unwrap_or_else(|| trimmed.to_string()),
                    );
                }
                let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
                let token = format!("{trimmed}-r{epoch}");
                let ttl = Duration::from_secs(DEFAULT_STICKY_TTL_SECS);
                self.record_sticky_assignment(key, selected.id.clone(), token.clone(), ttl, now);
                return Some(token);
            }
            return Some(trimmed.to_string());
        }

        if let Some(cfg) = sticky_cfg {
            if strategy == ProxyRotationStrategy::RoundRobin {
                let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
                return Some(format!("auto-rr-{epoch}"));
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
                    return Some(tok);
                }
            }
            let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
            let token = format!("auto-session-{epoch}");
            let ttl = Duration::from_secs(cfg.ttl_secs.max(1));
            self.record_sticky_assignment(auto_key, selected.id.clone(), token.clone(), ttl, now);
            return Some(token);
        }

        if excluded_same_family && selected.is_residential_product() {
            let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
            return Some(format!("auto-failover-{epoch}"));
        }

        None
    }
}
