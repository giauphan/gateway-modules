//! Sticky Session Assignment and Token Rotation Tracker.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use super::ProxyPool;
use crate::domain::{ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

pub(super) const MAX_STICKY_SESSIONS: usize = 10_000;
pub(super) const DEFAULT_STICKY_TTL_SECS: u64 = 600;

#[derive(Debug, Clone)]
pub(super) struct StickyAssignment {
    pub(super) proxy_id: String,
    pub(super) session_token: String,
    pub(super) expires_at: Instant,
}

impl ProxyPool {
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
                    sessions.clear();
                }
            }
            sessions.insert(
                key,
                StickyAssignment {
                    proxy_id,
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

        if let Some(ref sid) = query.session_id {
            let trimmed = sid.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some(cfg) = sticky_cfg {
                let key = format!(
                    "sid:{}:{}",
                    selected.pool_name.as_deref().unwrap_or("default"),
                    trimmed
                );
                if let Ok(sessions) = self.sticky_sessions.read() {
                    if let Some(existing) = sessions.get(&key) {
                        if now < existing.expires_at {
                            return Some(existing.session_token.clone());
                        }
                    }
                }
                let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
                let token = format!("{trimmed}-r{epoch}");
                let ttl = Duration::from_secs(cfg.ttl_secs.max(1));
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
                "auto:{}",
                selected.pool_name.as_deref().unwrap_or(&selected.id)
            );
            if let Ok(sessions) = self.sticky_sessions.read() {
                if let Some(existing) = sessions.get(&auto_key) {
                    if now < existing.expires_at {
                        return Some(existing.session_token.clone());
                    }
                }
            }
            let epoch = self.session_epoch.fetch_add(1, Ordering::Relaxed);
            let token = format!("auto-session-{epoch}");
            let ttl = Duration::from_secs(cfg.ttl_secs.max(1));
            self.record_sticky_assignment(auto_key, selected.id.clone(), token.clone(), ttl, now);
            return Some(token);
        }

        None
    }
}
