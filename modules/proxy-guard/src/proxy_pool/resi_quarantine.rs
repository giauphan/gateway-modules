//! Cross-Process Residential Sticky-Session Rotation & Dirty Exit-IP Quarantine Engine.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool::resi_quarantine`).
//! Synchronizes rotated `session_id` tokens, quarantined 12-hex inline session tokens, and
//! quarantined dirty/congested exit IPs across `stdio-stream` workers and the `:3128` daemon.

use super::identity::{now_epoch_ms, now_epoch_secs};
use crate::domain::{
    compute_sticky_token_hex, extract_inline_session_token_from_id, is_public_routable_ip,
    ResiRotationStateSnapshot, RotatedSessionRecord,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

pub(super) const DEFAULT_ROTATED_SESSION_TTL_SECS: u64 = 900;
pub(super) const DEFAULT_QUARANTINE_RESI_TTL_SECS: u64 = 1_800;
const MAX_ROTATION_ENTRIES: usize = 2048;

fn prune_expired_u64_map(map: &mut BTreeMap<String, u64>, now: u64) {
    map.retain(|_, exp| *exp > now);
    while map.len() > MAX_ROTATION_ENTRIES {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest_key);
    }
}

fn prune_expired_rotated_sessions(map: &mut BTreeMap<String, RotatedSessionRecord>, now: u64) {
    map.retain(|_, rec| rec.expires_epoch_secs > now);
    while map.len() > MAX_ROTATION_ENTRIES {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, rec)| rec.updated_epoch_ms)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest_key);
    }
}

pub(super) struct ResiQuarantineEngine {
    state: RwLock<ResiRotationStateSnapshot>,
    nonce_seq: AtomicU64,
}

impl ResiQuarantineEngine {
    pub(super) fn new() -> Self {
        let seed = now_epoch_ms()
            .wrapping_mul(6364136223846793005)
            .wrapping_add(u64::from(std::process::id()));
        Self {
            state: RwLock::new(ResiRotationStateSnapshot::default()),
            nonce_seq: AtomicU64::new(seed | 1),
        }
    }

    fn next_nonce_hex6(&self) -> String {
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        let mixed = seq
            .wrapping_add(now_epoch_ms().rotate_left(17))
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        format!("{:06x}", mixed & 0x00FF_FFFF)
    }

    pub(super) fn is_token_quarantined(&self, tok: &str) -> bool {
        let clean = tok.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        let now = now_epoch_secs();
        self.state
            .read()
            .ok()
            .and_then(|g| g.quarantined_tokens.get(&clean).copied())
            .is_some_and(|exp| exp > now)
    }

    pub(super) fn is_exit_ip_quarantined(&self, ip: &str) -> bool {
        let clean = ip.trim();
        if clean.is_empty() {
            return false;
        }
        let now = now_epoch_secs();
        self.state
            .read()
            .ok()
            .and_then(|g| g.quarantined_exit_ips.get(clean).copied())
            .is_some_and(|exp| exp > now)
    }

    pub(super) fn lookup_rotated_seed(&self, session_id: &str) -> Option<String> {
        let sid = session_id.trim();
        if sid.is_empty() {
            return None;
        }
        let now = now_epoch_secs();
        let guard = self.state.read().ok()?;
        let rec = guard.rotated_sessions.get(sid)?;
        if rec.expires_epoch_secs <= now {
            return None;
        }
        let hex = compute_sticky_token_hex(&rec.rotated_seed);
        let quarantined = guard
            .quarantined_tokens
            .get(&hex)
            .is_some_and(|exp| *exp > now);
        (!quarantined).then(|| rec.rotated_seed.clone())
    }

    pub(super) fn quarantine_token(&self, token_or_proxy_id: &str, ttl_secs: u64) -> bool {
        let extracted = extract_inline_session_token_from_id(token_or_proxy_id)
            .unwrap_or_else(|| token_or_proxy_id.trim());
        let clean = extracted.trim().to_ascii_lowercase();
        if clean.is_empty() || clean.contains(':') {
            return false;
        }
        let now = now_epoch_secs();
        let exp = now.saturating_add(ttl_secs.clamp(30, 86_400));
        if let Ok(mut guard) = self.state.write() {
            if guard.quarantined_tokens.len() >= MAX_ROTATION_ENTRIES {
                prune_expired_u64_map(&mut guard.quarantined_tokens, now);
            }
            let cur = guard.quarantined_tokens.entry(clean).or_insert(0);
            *cur = (*cur).max(exp);
            return true;
        }
        false
    }

    pub(super) fn quarantine_exit_ip(&self, ip: &str, ttl_secs: u64) -> bool {
        let clean = ip.trim();
        if !is_public_routable_ip(clean) {
            return false;
        }
        let now = now_epoch_secs();
        let exp = now.saturating_add(ttl_secs.clamp(30, 86_400));
        if let Ok(mut guard) = self.state.write() {
            if guard.quarantined_exit_ips.len() >= MAX_ROTATION_ENTRIES {
                prune_expired_u64_map(&mut guard.quarantined_exit_ips, now);
            }
            let cur = guard
                .quarantined_exit_ips
                .entry(clean.to_string())
                .or_insert(0);
            *cur = (*cur).max(exp);
            return true;
        }
        false
    }

    /// Mint a fresh non-quarantined auto session seed (e.g. for `round_robin` or anonymous failover).
    pub(super) fn mint_unquarantined_seed(&self, prefix: &str) -> String {
        for _ in 0..8 {
            let nonce = self.next_nonce_hex6();
            let candidate = format!("{prefix}-{nonce}");
            let hex = compute_sticky_token_hex(&candidate);
            if !self.is_token_quarantined(&hex) {
                return candidate;
            }
        }
        format!("{prefix}-{}", self.next_nonce_hex6())
    }

    /// Quarantines the failing inline session token and/or dirty `exit_ip`, and advances `session_id`
    /// to a fresh, non-quarantined sticky session seed persisted across processes.
    pub(super) fn rotate_session(
        &self,
        session_id: Option<&str>,
        bad_proxy_id: Option<&str>,
        bad_exit_ip: Option<&str>,
    ) -> Option<String> {
        let now = now_epoch_secs();
        let now_ms = now_epoch_ms();
        let q_exp = now.saturating_add(DEFAULT_QUARANTINE_RESI_TTL_SECS);
        let rot_exp = now.saturating_add(DEFAULT_ROTATED_SESSION_TTL_SECS);

        let Ok(mut guard) = self.state.write() else {
            return None;
        };
        if guard.quarantined_tokens.len() >= MAX_ROTATION_ENTRIES {
            prune_expired_u64_map(&mut guard.quarantined_tokens, now);
        }
        if guard.quarantined_exit_ips.len() >= MAX_ROTATION_ENTRIES {
            prune_expired_u64_map(&mut guard.quarantined_exit_ips, now);
        }
        if guard.rotated_sessions.len() >= MAX_ROTATION_ENTRIES {
            prune_expired_rotated_sessions(&mut guard.rotated_sessions, now);
        }

        if let Some(pid) = bad_proxy_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(inline_tok) = extract_inline_session_token_from_id(pid) {
                let clean = inline_tok.to_ascii_lowercase();
                let entry = guard.quarantined_tokens.entry(clean).or_insert(0);
                *entry = (*entry).max(q_exp);
            }
        }
        if let Some(ip) = bad_exit_ip
            .map(str::trim)
            .filter(|s| is_public_routable_ip(s))
        {
            let entry = guard
                .quarantined_exit_ips
                .entry(ip.to_string())
                .or_insert(0);
            *entry = (*entry).max(q_exp);
        }

        let sid = session_id.map(str::trim).filter(|s| !s.is_empty())?;
        let raw_hex = compute_sticky_token_hex(sid);
        let raw_entry = guard.quarantined_tokens.entry(raw_hex).or_insert(0);
        *raw_entry = (*raw_entry).max(q_exp);

        let prev_info = guard.rotated_sessions.get(sid).map(|prev| {
            (
                compute_sticky_token_hex(&prev.rotated_seed),
                prev.generation,
            )
        });
        let prev_gen = if let Some((prev_hex, gen_num)) = prev_info {
            let e = guard.quarantined_tokens.entry(prev_hex).or_insert(0);
            *e = (*e).max(q_exp);
            gen_num
        } else {
            0
        };

        let next_gen = prev_gen.saturating_add(1);
        let mut chosen_seed = format!("{sid}-r{next_gen}-{}", self.next_nonce_hex6());
        for _ in 0..8 {
            let hex = compute_sticky_token_hex(&chosen_seed);
            let is_q = guard
                .quarantined_tokens
                .get(&hex)
                .is_some_and(|exp| *exp > now);
            if !is_q {
                break;
            }
            chosen_seed = format!("{sid}-r{next_gen}-{}", self.next_nonce_hex6());
        }

        guard.rotated_sessions.insert(
            sid.to_string(),
            RotatedSessionRecord {
                generation: next_gen,
                rotated_seed: chosen_seed.clone(),
                expires_epoch_secs: rot_exp,
                updated_epoch_ms: now_ms,
            },
        );
        Some(chosen_seed)
    }

    pub(super) fn clear_all(&self) {
        if let Ok(mut guard) = self.state.write() {
            guard.rotated_sessions.clear();
            guard.quarantined_tokens.clear();
            guard.quarantined_exit_ips.clear();
        }
    }

    pub(super) fn export_snapshot(&self) -> ResiRotationStateSnapshot {
        let now = now_epoch_secs();
        let Ok(guard) = self.state.read() else {
            return ResiRotationStateSnapshot::default();
        };
        let mut snap = guard.clone();
        prune_expired_rotated_sessions(&mut snap.rotated_sessions, now);
        prune_expired_u64_map(&mut snap.quarantined_tokens, now);
        prune_expired_u64_map(&mut snap.quarantined_exit_ips, now);
        snap
    }

    pub(super) fn merge_snapshot(&self, incoming: &ResiRotationStateSnapshot) {
        let now = now_epoch_secs();
        let Ok(mut guard) = self.state.write() else {
            return;
        };
        for (tok, &exp) in &incoming.quarantined_tokens {
            if exp > now {
                let cur = guard.quarantined_tokens.entry(tok.clone()).or_insert(0);
                *cur = (*cur).max(exp);
            }
        }
        for (ip, &exp) in &incoming.quarantined_exit_ips {
            if exp > now && is_public_routable_ip(ip) {
                let cur = guard.quarantined_exit_ips.entry(ip.clone()).or_insert(0);
                *cur = (*cur).max(exp);
            }
        }
        for (sid, rec) in &incoming.rotated_sessions {
            if rec.expires_epoch_secs <= now {
                continue;
            }
            let should_take = guard.rotated_sessions.get(sid).is_none_or(|cur| {
                rec.generation > cur.generation
                    || (rec.generation == cur.generation
                        && rec.updated_epoch_ms >= cur.updated_epoch_ms)
            });
            if should_take {
                guard.rotated_sessions.insert(sid.clone(), rec.clone());
            }
        }
        prune_expired_rotated_sessions(&mut guard.rotated_sessions, now);
        prune_expired_u64_map(&mut guard.quarantined_tokens, now);
        prune_expired_u64_map(&mut guard.quarantined_exit_ips, now);
    }
}
