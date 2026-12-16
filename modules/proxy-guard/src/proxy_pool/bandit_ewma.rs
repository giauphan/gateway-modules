//! Cost-Aware Discounted Thompson Sampling (`gamma = 0.999`), Finagle/Linkerd `Peak-EWMA`
//! Latency Load Balancer (`P2C`), Netflix `Gradient2` Adaptive Concurrency Shedding,
//! Cross-Process SQLite WAL Snapshot Sync, and Time-Decayed Failure Scoring (`v1.67.0`).
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool::bandit_ewma`).
//! Zero external crate dependencies and zero `map.clear()` amnesia cliffs.

use super::identity::same_proxy_identity;
use super::provider_distribution::ProviderDistributionSnapshot;
use crate::domain::{
    evict_oldest_by_key, BanditArmSnapshotRecord, BanditEwmaSnapshot, BanditNodeSnapshotRecord,
    ProxyProductTier, UpstreamProxy,
};
use std::cell::Cell;
use std::collections::HashMap;
use std::f64::consts::PI;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Discount factor `gamma = 0.999` (~1,000-outcome effective sliding memory).
pub const BANDIT_DISCOUNT_GAMMA: f64 = 0.999;
/// Exponential half-life time constant for Peak-EWMA downward recovery (`10 seconds`).
const PEAK_EWMA_TAU_MS: f64 = 10_000.0;
/// Short-window EWMA time constant (`2 seconds`) for Netflix `Gradient2` queue detection.
const GRADIENT2_SHORT_TAU_MS: f64 = 2_000.0;
/// Long-window baseline EWMA time constant (`30 seconds`) for Netflix `Gradient2`.
const GRADIENT2_LONG_TAU_MS: f64 = 30_000.0;
/// Queue tolerance ratio (`1.5x`) before `Gradient2` starts contracting `adaptive_limit`.
const GRADIENT2_TOLERANCE: f64 = 1.5;
/// Initial soft concurrency ceiling per proxy node before congestion is observed.
const DEFAULT_ADAPTIVE_LIMIT: f64 = 16.0;
/// Exponential time-decay constant for continuous failure density `F_i(t)` (`120 seconds`).
const FAILURE_DECAY_TAU_MS: f64 = 120_000.0;
/// Gentle multiplicative recovery on single success so `(Fail, Fail, Succeed)` flapping cannot wipe history.
const SUCCESS_FAILURE_DENSITY_RECOVERY: f64 = 0.85;
/// Default baseline latency (`120 ms`) assigned to unmeasured proxies so new nodes are fairly probed.
const DEFAULT_UNMEASURED_RTT_US: f64 = 120_000.0;
/// Penalty latency (`3,000 ms`) injected into Peak-EWMA on dial/handshake failure or timeout.
const FAILURE_PENALTY_RTT_US: f64 = 3_000_000.0;

const MAX_NODE_TELEMETRY_ENTRIES: usize = 4096;
const MAX_BANDIT_ARM_ENTRIES: usize = 8192;
const MONO_MS_OFFSET: u64 = 1_000_000;

fn now_mono_ms() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    let start = ORIGIN.get_or_init(Instant::now);
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX / 2);
    MONO_MS_OFFSET.saturating_add(elapsed_ms)
}

fn now_wall_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

static RNG_SEED_SEQ: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

thread_local! {
    static TLS_RNG_STATE: Cell<u64> = Cell::new({
        let seq = RNG_SEED_SEQ.fetch_add(0xbf58_476d_1ce4_e5b9, Ordering::Relaxed);
        let mono = now_mono_ms();
        let mixed = seq ^ mono.rotate_left(23) ^ 0x94d0_49bb_1331_11eb;
        if mixed == 0 { 0xdead_beef_cafe_babe } else { mixed }
    });
}

/// Fast thread-local `SplitMix64` PRNG (zero syscalls on hot selection path).
fn next_rand_u64() -> u64 {
    TLS_RNG_STATE.with(|cell| {
        let mut z = cell.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
        cell.set(z);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    })
}

/// Uniform open interval `(0.0, 1.0)` guaranteed strictly away from `0.0` and `1.0`.
fn next_open_f64() -> f64 {
    let bits53 = (next_rand_u64() >> 11) as f64;
    (bits53 + 0.5) * (1.0 / 9_007_199_254_740_992.0)
}

fn sample_standard_normal() -> f64 {
    let u1 = next_open_f64();
    let u2 = next_open_f64();
    (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos()
}

/// Marsaglia & Tsang (2000) exact `Gamma(shape, 1)` sampler with bounded iteration guard.
fn sample_gamma(raw_shape: f64) -> f64 {
    let shape = if raw_shape.is_finite() {
        raw_shape.clamp(0.05, 50_000.0)
    } else {
        1.0
    };
    if shape < 1.0 {
        let boosted = sample_gamma(shape + 1.0);
        let u = next_open_f64();
        return (boosted * u.powf(1.0 / shape)).max(1e-12);
    }
    let d = shape - (1.0 / 3.0);
    let c = 1.0 / (9.0 * d).sqrt();
    for _ in 0..64 {
        let x = sample_standard_normal();
        let v_root = 1.0 + c * x;
        if v_root <= 0.0 {
            continue;
        }
        let v = v_root * v_root * v_root;
        let u = next_open_f64();
        let x2 = x * x;
        if u < 1.0 - 0.0331 * x2 * x2 {
            return (d * v).max(1e-12);
        }
        if u.ln() < 0.5 * x2 + d * (1.0 - v + v.ln()) {
            return (d * v).max(1e-12);
        }
    }
    d.max(1e-12)
}

/// Samples from conjugate `Beta(alpha, beta)` posterior in `(1e-6, 1 - 1e-6)`.
pub fn sample_beta(alpha: f64, beta: f64) -> f64 {
    let x = sample_gamma(alpha);
    let y = sample_gamma(beta);
    let sum = (x + y).max(1e-12);
    (x / sum).clamp(1e-6, 1.0 - 1e-6)
}

#[derive(Debug, Clone, Copy)]
struct NodeTelemetry {
    peak_ewma_us: f64,
    short_ewma_us: f64,
    long_ewma_us: f64,
    adaptive_limit: f64,
    updated_at_ms: u64,
    wall_epoch_ms: u64,
}

impl Default for NodeTelemetry {
    fn default() -> Self {
        Self {
            peak_ewma_us: 0.0,
            short_ewma_us: 0.0,
            long_ewma_us: 0.0,
            adaptive_limit: DEFAULT_ADAPTIVE_LIMIT,
            updated_at_ms: 0,
            wall_epoch_ms: 0,
        }
    }
}

impl NodeTelemetry {
    fn current_peak_ewma_us(&self, now_ms: u64) -> f64 {
        if self.peak_ewma_us <= 0.0 {
            return DEFAULT_UNMEASURED_RTT_US;
        }
        if self.updated_at_ms == 0 || self.peak_ewma_us <= DEFAULT_UNMEASURED_RTT_US {
            return self.peak_ewma_us;
        }
        let dt_ms = now_ms.saturating_sub(self.updated_at_ms) as f64;
        let w = (-dt_ms / (PEAK_EWMA_TAU_MS * 3.0)).exp();
        DEFAULT_UNMEASURED_RTT_US + (self.peak_ewma_us - DEFAULT_UNMEASURED_RTT_US) * w
    }

    fn effective_adaptive_limit(&self, now_ms: u64) -> f64 {
        let base = if self.adaptive_limit.is_finite() && self.adaptive_limit >= 1.0 {
            self.adaptive_limit
        } else {
            DEFAULT_ADAPTIVE_LIMIT
        };
        if self.updated_at_ms == 0 || base >= DEFAULT_ADAPTIVE_LIMIT {
            return base.min(128.0);
        }
        let dt_ms = now_ms.saturating_sub(self.updated_at_ms) as f64;
        let w = (-dt_ms / GRADIENT2_LONG_TAU_MS).exp();
        (DEFAULT_ADAPTIVE_LIMIT + (base - DEFAULT_ADAPTIVE_LIMIT) * w).clamp(1.0, 128.0)
    }
}

#[derive(Debug, Clone, Copy)]
struct BanditArmState {
    alpha: f64,
    beta: f64,
    decayed_failures: f64,
    pulls: u64,
    updated_at_ms: u64,
    wall_epoch_ms: u64,
}

impl Default for BanditArmState {
    fn default() -> Self {
        Self {
            alpha: 1.0,
            beta: 1.0,
            decayed_failures: 0.0,
            pulls: 0,
            updated_at_ms: 0,
            wall_epoch_ms: 0,
        }
    }
}

impl BanditArmState {
    fn current_decayed_failures(&self, now_ms: u64) -> f64 {
        if self.decayed_failures <= 1e-6 || self.updated_at_ms == 0 {
            return self.decayed_failures.max(0.0);
        }
        let dt_ms = now_ms.saturating_sub(self.updated_at_ms) as f64;
        let decayed = self.decayed_failures * (-dt_ms / FAILURE_DECAY_TAU_MS).exp();
        if decayed < 1e-4 {
            0.0
        } else {
            decayed
        }
    }
}

fn norm_id(proxy_id: &str) -> String {
    proxy_id.trim().to_ascii_lowercase()
}

fn norm_scope(provider: Option<&str>) -> String {
    provider
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

/// Relative marginal cost per attempt across proxy product tiers.
fn tier_marginal_attempt_cost(proxy: &UpstreamProxy) -> f64 {
    match proxy.product_tier() {
        ProxyProductTier::StaticIp => 0.20,
        ProxyProductTier::Other => 0.45,
        ProxyProductTier::Residential => 1.40,
    }
}

/// Thread-safe engine tracking Peak-EWMA RTT, Netflix `Gradient2` adaptive concurrency limits,
/// continuous decayed failure density, and Discounted Thompson Sampling posteriors.
pub(super) struct BanditEwmaEngine {
    nodes: RwLock<HashMap<String, NodeTelemetry>>,
    arms: RwLock<HashMap<(String, String), BanditArmState>>,
}

impl BanditEwmaEngine {
    pub(super) fn new() -> Self {
        Self {
            nodes: RwLock::new(HashMap::new()),
            arms: RwLock::new(HashMap::new()),
        }
    }

    /// Records a connection/request outcome, updating continuous time-decayed failure
    /// density `F_i(t)` and the Discounted Thompson Sampling `Beta(alpha, beta)` posterior.
    pub(super) fn record_outcome(
        &self,
        proxy_id: &str,
        provider: Option<&str>,
        success: bool,
        failure_weight: f64,
    ) {
        let pid = norm_id(proxy_id);
        if pid.is_empty() {
            return;
        }
        let scope = norm_scope(provider);
        let now_ms = now_mono_ms();
        let wall_ms = now_wall_epoch_ms();
        let weight = if failure_weight.is_finite() {
            failure_weight.clamp(0.25, 10.0)
        } else {
            1.0
        };

        if let Ok(mut arms) = self.arms.write() {
            let key = (scope, pid);
            if arms.len() >= MAX_BANDIT_ARM_ENTRIES && !arms.contains_key(&key) {
                evict_oldest_by_key(&mut arms, MAX_BANDIT_ARM_ENTRIES, |_, v| v.updated_at_ms);
            }
            let arm = arms.entry(key).or_default();
            let cur_fail = arm.current_decayed_failures(now_ms);
            arm.decayed_failures = if success {
                let recovered = cur_fail * SUCCESS_FAILURE_DENSITY_RECOVERY;
                if recovered < 0.05 {
                    0.0
                } else {
                    recovered
                }
            } else {
                (cur_fail + weight).min(50.0)
            };
            arm.alpha = 1.0 + BANDIT_DISCOUNT_GAMMA * (arm.alpha - 1.0);
            arm.beta = 1.0 + BANDIT_DISCOUNT_GAMMA * (arm.beta - 1.0);
            if success {
                arm.alpha += 1.0;
            } else {
                arm.beta += weight;
            }
            arm.pulls = arm.pulls.saturating_add(1);
            arm.updated_at_ms = now_ms;
            arm.wall_epoch_ms = wall_ms;
        }
    }

    /// Records a measured upstream dial/handshake RTT (`rtt_us`) into Finagle/Linkerd Peak-EWMA
    /// and updates the Netflix `Gradient2` short/long EWMA adaptive concurrency ceiling.
    pub(super) fn record_latency_us(&self, proxy_id: &str, rtt_us: u64, ok: bool) {
        let pid = norm_id(proxy_id);
        if pid.is_empty() {
            return;
        }
        let now_ms = now_mono_ms();
        let wall_ms = now_wall_epoch_ms();
        let sample_us = if ok {
            (rtt_us as f64).clamp(50.0, 30_000_000.0)
        } else {
            (rtt_us as f64).max(FAILURE_PENALTY_RTT_US)
        };

        if let Ok(mut nodes) = self.nodes.write() {
            if nodes.len() >= MAX_NODE_TELEMETRY_ENTRIES && !nodes.contains_key(&pid) {
                evict_oldest_by_key(&mut nodes, MAX_NODE_TELEMETRY_ENTRIES, |_, v| {
                    v.updated_at_ms
                });
            }
            let entry = nodes.entry(pid).or_default();
            let dt_ms = if entry.updated_at_ms == 0 {
                1.0
            } else {
                now_ms.saturating_sub(entry.updated_at_ms).max(1) as f64
            };

            if entry.peak_ewma_us <= 0.0 || sample_us >= entry.peak_ewma_us {
                entry.peak_ewma_us = sample_us;
            } else {
                let decay = (-dt_ms / PEAK_EWMA_TAU_MS).exp();
                entry.peak_ewma_us = sample_us + (entry.peak_ewma_us - sample_us) * decay;
            }

            if entry.short_ewma_us <= 0.0 {
                entry.short_ewma_us = sample_us;
                entry.long_ewma_us = sample_us;
            } else {
                // Enforce a 450ms minimum effective EWMA step so concurrent same-millisecond
                // burst completions (~20% short-window alpha vs ~1.5% long-window alpha) still
                // track queueing delay accurately, while idle gaps decay naturally with wall time.
                let grad_dt_ms = dt_ms.max(450.0);
                let w_short = (-grad_dt_ms / GRADIENT2_SHORT_TAU_MS).exp();
                let w_long = (-grad_dt_ms / GRADIENT2_LONG_TAU_MS).exp();
                entry.short_ewma_us = sample_us + (entry.short_ewma_us - sample_us) * w_short;
                if ok {
                    entry.long_ewma_us = sample_us + (entry.long_ewma_us - sample_us) * w_long;
                }
            }

            let cur_limit = entry.effective_adaptive_limit(now_ms);
            entry.adaptive_limit = if ok {
                let gradient = ((GRADIENT2_TOLERANCE * entry.long_ewma_us)
                    / entry.short_ewma_us.max(1.0))
                .clamp(0.50, 1.0);
                if gradient >= 0.95 && sample_us <= entry.long_ewma_us * GRADIENT2_TOLERANCE {
                    (cur_limit + 0.5).min(128.0)
                } else {
                    (cur_limit * gradient).clamp(1.0, 128.0)
                }
            } else {
                (cur_limit * 0.70).max(1.0)
            };

            entry.updated_at_ms = now_ms;
            entry.wall_epoch_ms = wall_ms;
        }
    }

    /// Exports current posteriors and Peak-EWMA / Gradient2 node telemetry for cross-process SQLite WAL sync.
    pub(super) fn export_snapshot(&self) -> BanditEwmaSnapshot {
        let now_ms = now_mono_ms();
        let wall_ms = now_wall_epoch_ms();
        let mut nodes_out = Vec::new();
        if let Ok(nodes) = self.nodes.read() {
            nodes_out.reserve(nodes.len());
            for (pid, n) in nodes.iter() {
                let epoch = if n.wall_epoch_ms > 0 {
                    n.wall_epoch_ms
                } else {
                    wall_ms
                };
                nodes_out.push(BanditNodeSnapshotRecord {
                    proxy_id: pid.clone(),
                    peak_ewma_us: n.current_peak_ewma_us(now_ms),
                    short_ewma_us: n.short_ewma_us,
                    long_ewma_us: n.long_ewma_us,
                    adaptive_limit: n.effective_adaptive_limit(now_ms),
                    updated_epoch_ms: epoch,
                });
            }
        }
        let mut arms_out = Vec::new();
        if let Ok(arms) = self.arms.read() {
            arms_out.reserve(arms.len());
            for ((prov, pid), a) in arms.iter() {
                if a.pulls == 0 {
                    continue;
                }
                let epoch = if a.wall_epoch_ms > 0 {
                    a.wall_epoch_ms
                } else {
                    wall_ms
                };
                arms_out.push(BanditArmSnapshotRecord {
                    provider: prov.clone(),
                    proxy_id: pid.clone(),
                    alpha: a.alpha,
                    beta: a.beta,
                    decayed_failures: a.current_decayed_failures(now_ms),
                    pulls: a.pulls,
                    updated_epoch_ms: epoch,
                });
            }
        }
        BanditEwmaSnapshot {
            nodes: nodes_out,
            arms: arms_out,
        }
    }

    /// Merges a cross-process SQLite WAL snapshot (e.g. syncing `:20129` `/proxies/report` feedback
    /// with `:3128` data-plane Peak-EWMA RTT measurements), keeping newer records per key.
    pub(super) fn merge_snapshot(&self, snap: &BanditEwmaSnapshot) {
        let now_ms = now_mono_ms();
        let wall_ms = now_wall_epoch_ms();

        if !snap.nodes.is_empty() {
            if let Ok(mut nodes) = self.nodes.write() {
                for rec in &snap.nodes {
                    let pid = norm_id(&rec.proxy_id);
                    if pid.is_empty() || !rec.peak_ewma_us.is_finite() {
                        continue;
                    }
                    let is_newer = nodes
                        .get(&pid)
                        .is_none_or(|cur| rec.updated_epoch_ms > cur.wall_epoch_ms);
                    if !is_newer {
                        continue;
                    }
                    if nodes.len() >= MAX_NODE_TELEMETRY_ENTRIES && !nodes.contains_key(&pid) {
                        evict_oldest_by_key(&mut nodes, MAX_NODE_TELEMETRY_ENTRIES, |_, v| {
                            v.updated_at_ms
                        });
                    }
                    let age_ms = wall_ms.saturating_sub(rec.updated_epoch_ms);
                    nodes.insert(
                        pid,
                        NodeTelemetry {
                            peak_ewma_us: rec.peak_ewma_us.clamp(50.0, 30_000_000.0),
                            short_ewma_us: rec.short_ewma_us.max(0.0),
                            long_ewma_us: rec.long_ewma_us.max(0.0),
                            adaptive_limit: rec.adaptive_limit.clamp(1.0, 128.0),
                            updated_at_ms: now_ms.saturating_sub(age_ms),
                            wall_epoch_ms: rec.updated_epoch_ms,
                        },
                    );
                }
            }
        }

        if !snap.arms.is_empty() {
            if let Ok(mut arms) = self.arms.write() {
                for rec in &snap.arms {
                    let pid = norm_id(&rec.proxy_id);
                    if pid.is_empty() || rec.pulls == 0 {
                        continue;
                    }
                    let key = (norm_scope(Some(&rec.provider)), pid);
                    let is_newer = arms.get(&key).is_none_or(|cur| {
                        rec.updated_epoch_ms > cur.wall_epoch_ms
                            || (rec.updated_epoch_ms == cur.wall_epoch_ms && rec.pulls > cur.pulls)
                    });
                    if !is_newer {
                        continue;
                    }
                    if arms.len() >= MAX_BANDIT_ARM_ENTRIES && !arms.contains_key(&key) {
                        evict_oldest_by_key(&mut arms, MAX_BANDIT_ARM_ENTRIES, |_, v| {
                            v.updated_at_ms
                        });
                    }
                    let age_ms = wall_ms.saturating_sub(rec.updated_epoch_ms);
                    arms.insert(
                        key,
                        BanditArmState {
                            alpha: rec.alpha.clamp(0.05, 50_000.0),
                            beta: rec.beta.clamp(0.05, 50_000.0),
                            decayed_failures: rec.decayed_failures.clamp(0.0, 50.0),
                            pulls: rec.pulls,
                            updated_at_ms: now_ms.saturating_sub(age_ms),
                            wall_epoch_ms: rec.updated_epoch_ms,
                        },
                    );
                }
            }
        }
    }

    /// Clears all decayed penalties and resets bandit posteriors (invoked on explicit operator restore).
    pub(super) fn reset_all(&self) {
        if let Ok(mut nodes) = self.nodes.write() {
            nodes.clear();
        }
        if let Ok(mut arms) = self.arms.write() {
            arms.clear();
        }
    }

    fn lookup_node(&self, proxy: &UpstreamProxy) -> Option<NodeTelemetry> {
        let nodes = self.nodes.read().ok()?;
        let pid = norm_id(&proxy.id);
        nodes.get(&pid).copied().or_else(|| {
            nodes
                .iter()
                .find(|(k, _)| same_proxy_identity(proxy, k))
                .map(|(_, v)| *v)
        })
    }

    fn lookup_rtt_us(&self, proxy: &UpstreamProxy, now_ms: u64) -> f64 {
        self.lookup_node(proxy)
            .map_or(DEFAULT_UNMEASURED_RTT_US, |n| {
                n.current_peak_ewma_us(now_ms)
            })
    }

    /// Computes Netflix `Gradient2` congestion penalty when `inflight >= adaptive_limit`.
    /// Always returns `1.0` when `inflight == 0` so recovered nodes are never starved of probe traffic.
    pub(super) fn gradient2_overload_factor(
        &self,
        proxy: &UpstreamProxy,
        inflight: usize,
        now_ms: u64,
    ) -> f64 {
        if inflight == 0 {
            return 1.0;
        }
        let limit = self.lookup_node(proxy).map_or(DEFAULT_ADAPTIVE_LIMIT, |n| {
            n.effective_adaptive_limit(now_ms)
        });
        let inf_f = inflight as f64;
        if inf_f < limit {
            1.0
        } else {
            3.5 + 2.0 * (inf_f - limit)
        }
    }

    /// Recommended Happy-Eyeballs hedge delay (`250..=1500 ms`) derived from `2.2 * Peak-EWMA`.
    pub(super) fn recommended_hedge_delay_ms(&self, proxy: &UpstreamProxy) -> u64 {
        let ewma_ms = self.lookup_rtt_us(proxy, now_mono_ms()) / 1_000.0;
        (ewma_ms * 2.2).round().clamp(250.0, 1_500.0) as u64
    }

    /// Returns the active Netflix `Gradient2` soft concurrency limit for `proxy` (for tests & metrics).
    pub(super) fn adaptive_concurrency_limit(&self, proxy: &UpstreamProxy) -> usize {
        self.lookup_node(proxy)
            .map_or(DEFAULT_ADAPTIVE_LIMIT, |n| {
                n.effective_adaptive_limit(now_mono_ms())
            })
            .round()
            .clamp(1.0, 128.0) as usize
    }

    fn lookup_exact_arm(&self, proxy: &UpstreamProxy, scope: &str) -> Option<BanditArmState> {
        let arms = self.arms.read().ok()?;
        let pid = norm_id(&proxy.id);
        arms.get(&(scope.to_string(), pid))
            .copied()
            .filter(|a| a.pulls > 0)
            .or_else(|| {
                arms.iter()
                    .find(|((sc, k), v)| {
                        sc == scope && v.pulls > 0 && same_proxy_identity(proxy, k)
                    })
                    .map(|(_, v)| *v)
            })
    }

    fn lookup_scoped_failure_density(
        &self,
        proxy: &UpstreamProxy,
        scope: &str,
        now_ms: u64,
    ) -> f64 {
        let global_fail = self
            .lookup_exact_arm(proxy, "")
            .map_or(0.0, |a| a.current_decayed_failures(now_ms));
        let prov_fail = if scope.is_empty() {
            0.0
        } else {
            self.lookup_exact_arm(proxy, scope)
                .map_or(0.0, |a| a.current_decayed_failures(now_ms))
        };
        global_fail + prov_fail
    }

    fn lookup_arm(&self, proxy: &UpstreamProxy, scope: &str) -> BanditArmState {
        if !scope.is_empty() {
            if let Some(arm) = self.lookup_exact_arm(proxy, scope) {
                return arm;
            }
        }
        self.lookup_exact_arm(proxy, "").unwrap_or_default()
    }

    pub(super) fn decayed_failure_tenths(
        &self,
        proxy: &UpstreamProxy,
        provider: Option<&str>,
    ) -> u32 {
        let scope = norm_scope(provider);
        let fail_density = self.lookup_scoped_failure_density(proxy, &scope, now_mono_ms());
        if fail_density < 0.25 {
            0
        } else {
            (fail_density * 10.0).round() as u32
        }
    }

    pub(super) fn latency_10ms_bucket(&self, proxy: &UpstreamProxy) -> u32 {
        let ewma_us = self.lookup_rtt_us(proxy, now_mono_ms());
        (ewma_us / 10_000.0).round() as u32
    }

    /// Selects a proxy via Cost-Aware Discounted Thompson Sampling (`gamma = 0.999`)
    /// augmented with Netflix `Gradient2` queue-overload shedding.
    pub(super) fn select_cost_bandit(
        &self,
        active: &[&UpstreamProxy],
        active_slots: &HashMap<String, usize>,
        provider: Option<&str>,
        provider_snap: &ProviderDistributionSnapshot,
    ) -> Option<UpstreamProxy> {
        if active.is_empty() {
            return None;
        }
        if active.len() == 1 {
            return Some(active[0].clone());
        }
        let scope = norm_scope(provider);
        let now_ms = now_mono_ms();
        let mut best_proxy = active[0];
        let mut best_expected_cost = f64::INFINITY;

        for &candidate in active {
            let arm = self.lookup_arm(candidate, &scope);
            let sampled_theta = sample_beta(arm.alpha, arm.beta);
            let ewma_us = self.lookup_rtt_us(candidate, now_ms);
            let fail_density = self.lookup_scoped_failure_density(candidate, &scope, now_ms);
            let inflight_u = active_slots.get(&candidate.id).copied().unwrap_or(0);
            let inflight = inflight_u as f64;
            let grad2_factor = self.gradient2_overload_factor(candidate, inflight_u, now_ms);
            let base_cost = tier_marginal_attempt_cost(candidate);
            let rtt_factor = (ewma_us / DEFAULT_UNMEASURED_RTT_US).clamp(0.45, 12.0);
            let collision_factor = if provider_snap.in_use_by_same_provider_other_client(candidate)
            {
                1.35
            } else {
                1.0
            };
            let penalty_factor = 1.0
                + 0.45 * fail_density
                + 0.02 * f64::from(provider_snap.signal_penalty(candidate));
            let weight_bonus = (f64::from(candidate.weight.max(1))).powf(0.20);
            let expected_cost = (base_cost
                * (1.0 + 0.20 * inflight)
                * grad2_factor
                * rtt_factor.powf(0.35)
                * collision_factor
                * penalty_factor)
                / (sampled_theta.max(1e-5) * weight_bonus);

            if expected_cost < best_expected_cost {
                best_expected_cost = expected_cost;
                best_proxy = candidate;
            }
        }
        Some(best_proxy.clone())
    }

    /// Selects a proxy in `O(1)` using Finagle/Linkerd Power-of-Two-Choices (`P2C`)
    /// scored by `Peak-EWMA * (inflight + 1) * Gradient2Overload / weight`.
    pub(super) fn select_p2c_peak_ewma(
        &self,
        active: &[&UpstreamProxy],
        active_slots: &HashMap<String, usize>,
        provider: Option<&str>,
        provider_snap: &ProviderDistributionSnapshot,
    ) -> Option<UpstreamProxy> {
        let len = active.len();
        if len == 0 {
            return None;
        }
        if len == 1 {
            return Some(active[0].clone());
        }
        let scope = norm_scope(provider);
        let now_ms = now_mono_ms();
        let score_of = |p: &UpstreamProxy| -> f64 {
            let ewma_us = self.lookup_rtt_us(p, now_ms);
            let fail_density = self.lookup_scoped_failure_density(p, &scope, now_ms);
            let inflight_u = active_slots.get(&p.id).copied().unwrap_or(0);
            let inflight = inflight_u as f64;
            let grad2_factor = self.gradient2_overload_factor(p, inflight_u, now_ms);
            let sig_pen = f64::from(provider_snap.signal_penalty(p));
            let collision = if provider_snap.in_inflight_by_other_worker(p) {
                1.5
            } else {
                1.0
            };
            let weight = f64::from(p.weight.max(1));
            (ewma_us
                * (inflight + 1.0)
                * grad2_factor
                * (1.0 + 0.80 * fail_density)
                * (1.0 + 0.03 * sig_pen)
                * collision)
                / weight
        };

        if len == 2 {
            return if score_of(active[0]) <= score_of(active[1]) {
                Some(active[0].clone())
            } else {
                Some(active[1].clone())
            };
        }

        let idx_a = (next_rand_u64() as usize) % len;
        let offset = 1 + ((next_rand_u64() as usize) % (len - 1));
        let idx_b = (idx_a + offset) % len;
        let score_a = score_of(active[idx_a]);
        let score_b = score_of(active[idx_b]);
        let (mut winner_idx, winner_score) = if score_a <= score_b {
            (idx_a, score_a)
        } else {
            (idx_b, score_b)
        };

        if len >= 4 && winner_score > 1_500_000.0 {
            let idx_c = (idx_b + 1 + ((next_rand_u64() as usize) % (len - 2))) % len;
            if idx_c != idx_a && idx_c != idx_b {
                let score_c = score_of(active[idx_c]);
                if score_c < winner_score {
                    winner_idx = idx_c;
                }
            }
        }
        Some(active[winner_idx].clone())
    }
}
