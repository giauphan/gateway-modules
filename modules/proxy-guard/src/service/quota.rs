//! Rolling Sliding-Window Bandwidth Quota Bucket for Residential (`RESI`) Traffic.
//!
//! Clean Architecture: Application Layer Submodule (`service`).
//! Replaces fixed-minute boundary resets (`epoch / 60`) with a 60-slot 1-second ring buffer
//! so clients cannot double-burst across the `:59`–`:01` minute boundary (`BUG-7`).

use std::sync::{Mutex, OnceLock};
use std::time::Instant;

pub const RESI_QUOTA_WINDOW_SECS: usize = 60;
pub const RESI_SESSION_QUOTA_BYTES: u64 = 25 * 1024 * 1024; // 25 MiB per rolling 60s
pub const RESI_IP_QUOTA_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB per rolling 60s
pub const DEFAULT_RESI_SESSION_LIFETIME_BUDGET_BYTES: u64 = 12 * 1024 * 1024; // 12 MiB lifetime per named session_id
pub const RESI_NAMED_SESSION_IDLE_TTL_SECS: u64 = 900; // 15 minutes matching sticky RESI lease TTL

/// Non-zero offset so monotonic seconds never collide with zero-initialized `SecondSlot` entries.
const MONOTONIC_EPOCH_OFFSET_SECS: u64 = 1_000;

#[derive(Debug, Clone, Copy, Default)]
struct SecondSlot {
    epoch_sec: u64,
    bytes: u64,
}

#[derive(Debug)]
struct SlidingWindowInner {
    slots: [SecondSlot; RESI_QUOTA_WINDOW_SECS],
    last_active_sec: u64,
    lifetime_bytes: u64,
}

/// Thread-safe 60-second rolling byte quota tracker with optional lifetime session ceiling.
#[derive(Debug)]
pub struct SlidingQuotaBucket {
    limit_bytes: u64,
    lifetime_limit_bytes: Option<u64>,
    idle_ttl_secs: u64,
    inner: Mutex<SlidingWindowInner>,
}

fn now_monotonic_secs() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let origin = START.get_or_init(Instant::now);
    MONOTONIC_EPOCH_OFFSET_SECS.saturating_add(origin.elapsed().as_secs())
}

impl SlidingQuotaBucket {
    #[must_use]
    pub fn new(limit_bytes: u64) -> Self {
        Self::with_lifetime_limit(limit_bytes, None, RESI_QUOTA_WINDOW_SECS as u64)
    }

    #[must_use]
    pub fn with_lifetime_limit(
        rolling_limit_bytes: u64,
        lifetime_limit_bytes: Option<u64>,
        idle_ttl_secs: u64,
    ) -> Self {
        Self {
            limit_bytes: rolling_limit_bytes,
            lifetime_limit_bytes,
            idle_ttl_secs: idle_ttl_secs.max(RESI_QUOTA_WINDOW_SECS as u64),
            inner: Mutex::new(SlidingWindowInner {
                slots: [SecondSlot::default(); RESI_QUOTA_WINDOW_SECS],
                last_active_sec: now_monotonic_secs(),
                lifetime_bytes: 0,
            }),
        }
    }

    fn used_locked(guard: &SlidingWindowInner, now_sec: u64) -> u64 {
        let window_start =
            now_sec.saturating_sub((RESI_QUOTA_WINDOW_SECS as u64).saturating_sub(1));
        guard
            .slots
            .iter()
            .filter(|s| s.epoch_sec >= window_start && s.epoch_sec <= now_sec)
            .fold(0u64, |acc, s| acc.saturating_add(s.bytes))
    }

    fn remaining_locked(&self, guard: &SlidingWindowInner, now_sec: u64) -> u64 {
        let rolling_rem = self
            .limit_bytes
            .saturating_sub(Self::used_locked(guard, now_sec));
        match self.lifetime_limit_bytes {
            Some(cap) => rolling_rem.min(cap.saturating_sub(guard.lifetime_bytes)),
            None => rolling_rem,
        }
    }

    fn deduct_locked(&self, guard: &mut SlidingWindowInner, delta: u64, now_sec: u64) -> bool {
        let idx = (now_sec as usize) % RESI_QUOTA_WINDOW_SECS;
        if let Some(slot) = guard.slots.get_mut(idx) {
            if slot.epoch_sec != now_sec {
                slot.epoch_sec = now_sec;
                slot.bytes = 0;
            }
            if delta > 0 {
                slot.bytes = slot.bytes.saturating_add(delta);
                guard.lifetime_bytes = guard.lifetime_bytes.saturating_add(delta);
                guard.last_active_sec = guard.last_active_sec.max(now_sec);
            }
        }
        let rolling_exhausted = Self::used_locked(guard, now_sec) >= self.limit_bytes;
        let lifetime_exhausted = self
            .lifetime_limit_bytes
            .is_some_and(|cap| guard.lifetime_bytes >= cap);
        rolling_exhausted || lifetime_exhausted
    }

    /// Returns the total bytes consumed within the rolling 60-second window ending at `now_sec`.
    #[must_use]
    pub fn used_at(&self, now_sec: u64) -> u64 {
        let Ok(guard) = self.inner.lock() else {
            return self.limit_bytes;
        };
        Self::used_locked(&guard, now_sec)
    }

    /// Returns cumulative lifetime bytes consumed by this bucket.
    #[must_use]
    pub fn lifetime_used(&self) -> u64 {
        let Ok(guard) = self.inner.lock() else {
            return self.lifetime_limit_bytes.unwrap_or(self.limit_bytes);
        };
        guard.lifetime_bytes
    }

    /// Returns remaining bytes in the current rolling window and optional lifetime budget.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        let Ok(guard) = self.inner.lock() else {
            return 0;
        };
        let now_sec = now_monotonic_secs();
        self.remaining_locked(&guard, now_sec)
    }

    /// Returns remaining bytes in the rolling window and optional lifetime budget ending at `now_sec`.
    #[must_use]
    pub fn remaining_at(&self, now_sec: u64) -> u64 {
        let Ok(guard) = self.inner.lock() else {
            return 0;
        };
        self.remaining_locked(&guard, now_sec)
    }

    /// Returns `true` when the bucket has had no activity within `idle_ttl_secs`
    /// using the monotonic clock sampled under the bucket lock.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        now_monotonic_secs().saturating_sub(guard.last_active_sec) >= self.idle_ttl_secs
    }

    /// Returns `true` when the bucket has had no activity within `idle_ttl_secs`.
    /// Returns the last monotonic second this quota bucket observed activity.
    #[must_use]
    pub fn last_active_epoch_sec(&self) -> u64 {
        self.inner.lock().map_or(0, |g| g.last_active_sec)
    }

    pub fn is_idle_at(&self, now_sec: u64) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        now_sec.saturating_sub(guard.last_active_sec) >= self.idle_ttl_secs
    }

    /// Deducts `delta` bytes at the current monotonic second sampled under the bucket lock.
    /// Returns `true` if the rolling quota is now exhausted (`used >= limit_bytes`).
    pub fn deduct(&self, delta: u64) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return true;
        };
        let now_sec = now_monotonic_secs();
        self.deduct_locked(&mut guard, delta, now_sec)
    }

    /// Deducts `delta` bytes at explicit `now_sec` (deterministic for unit testing).
    /// Returns `true` if the rolling quota is exhausted (`used >= limit_bytes`).
    pub fn deduct_at(&self, delta: u64, now_sec: u64) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return true;
        };
        self.deduct_locked(&mut guard, delta, now_sec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_prevents_double_burst_across_minute_boundary() {
        let bucket = SlidingQuotaBucket::new(RESI_SESSION_QUOTA_BYTES);
        let t_59 = 1_700_000_039; // second :59 of a 60s boundary (1700000039 % 60 == 59)
        assert_eq!(t_59 % 60, 59);

        // Spend 24 MiB at :59 -> still within 25 MiB limit
        assert!(!bucket.deduct_at(24 * 1024 * 1024, t_59));
        assert_eq!(bucket.remaining_at(t_59), 1024 * 1024);

        // 2 seconds later (:01 of next minute), old fixed-window reset would have granted 25 MiB again.
        // Sliding window must keep the 24 MiB from :59 active so only 1 MiB remains!
        let t_01 = t_59 + 2;
        assert_eq!(t_01 % 60, 1);
        assert_eq!(bucket.remaining_at(t_01), 1024 * 1024);
        assert!(bucket.deduct_at(2 * 1024 * 1024, t_01));

        // 60 seconds after :59 (at t_59 + 60), the :59 spend rolls out, leaving only the 2 MiB from t_01.
        let t_next_59 = t_59 + 60;
        assert_eq!(
            bucket.remaining_at(t_next_59),
            RESI_SESSION_QUOTA_BYTES - 2 * 1024 * 1024
        );
    }
}
