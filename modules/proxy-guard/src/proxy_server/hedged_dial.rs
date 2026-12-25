//! Hedged Happy-Eyeballs Upstream `CONNECT` Dialer (`v1.68.0` / `v1.74.0`).
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::hedged_dial`).
//! - Paid per-GB residential gateways (`UpstreamProxy::is_paid_metered_resi()`) NEVER spawn a
//!   parallel speculative backup leg (`0` duplicate paid tunnels, `0` Turnstile/WAF exit-IP splits).
//! - For fixed-bandwidth `static_ip`, `bridge_resi`, and `datacenter` pools: on 95%+ of healthy
//!   attempts finishing within `hedge_delay = clamp(2.2 * PeakEWMA, 250..1500ms)`, zero backup
//!   threads are spawned; when primary stalls past `hedge_delay`, one backup candidate races in
//!   parallel while strictly preserving the requested/pinned ISO exit country.

use super::tunnel_dial::{try_dial_connect_proxy, ConnectError};
use super::upstream_stream::UpstreamStream;
use super::ProxySlotGuard;
use crate::domain::{ProxySelectionQuery, UpstreamProxy};
use crate::ports::ProxyPoolManagementPort;
use crate::service::ProxyGuardService;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const HEDGE_WORKER_STACK_BYTES: usize = 256 * 1024;

static HEDGED_RESCUE_WINS: AtomicU64 = AtomicU64::new(0);

/// Returns cumulative times a stalled primary upstream dial was rescued by a parallel hedged backup.
#[must_use]
pub fn hedged_dial_rescue_wins() -> u64 {
    HEDGED_RESCUE_WINS.load(Ordering::Relaxed)
}

pub(super) enum FirstAttemptOutcome<'a> {
    Established {
        proxy: UpstreamProxy,
        stream: UpstreamStream,
        leftover: Vec<u8>,
        rtt_us: u64,
        slot_guard: ProxySlotGuard<'a>,
    },
    BothFailed {
        primary: UpstreamProxy,
        primary_err: ConnectError,
        primary_rtt_us: u64,
        backup: Option<Box<(UpstreamProxy, ConnectError, u64)>>,
    },
}

struct DialRaceMsg {
    leg: u8,
    result: Result<(UpstreamStream, Vec<u8>), ConnectError>,
    rtt_us: u64,
}

fn spawn_dial_leg(
    leg: u8,
    proxy: UpstreamProxy,
    host_port: String,
    tx: mpsc::Sender<DialRaceMsg>,
) -> bool {
    thread::Builder::new()
        .name(format!("pg-hedge-{leg}"))
        .stack_size(HEDGE_WORKER_STACK_BYTES)
        .spawn(move || {
            let started = Instant::now();
            let result = try_dial_connect_proxy(&proxy, &host_port);
            let rtt_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            let _ = tx.send(DialRaceMsg {
                leg,
                result,
                rtt_us,
            });
        })
        .is_ok()
}

fn map_primary_result<'a>(
    primary: UpstreamProxy,
    primary_guard: ProxySlotGuard<'a>,
    res: Result<(UpstreamStream, Vec<u8>), ConnectError>,
    rtt_us: u64,
) -> FirstAttemptOutcome<'a> {
    match res {
        Ok((stream, leftover)) => FirstAttemptOutcome::Established {
            proxy: primary,
            stream,
            leftover,
            rtt_us,
            slot_guard: primary_guard,
        },
        Err(err) => {
            drop(primary_guard);
            FirstAttemptOutcome::BothFailed {
                primary,
                primary_err: err,
                primary_rtt_us: rtt_us,
                backup: None,
            }
        }
    }
}

fn finish_single_primary_leg<'a>(
    rx: &Receiver<DialRaceMsg>,
    primary: UpstreamProxy,
    primary_guard: ProxySlotGuard<'a>,
    fallback_rtt_us: u64,
) -> FirstAttemptOutcome<'a> {
    match rx.recv() {
        Ok(msg) => map_primary_result(primary, primary_guard, msg.result, msg.rtt_us),
        Err(_) => map_primary_result(
            primary,
            primary_guard,
            Err(ConnectError::Other),
            fallback_rtt_us,
        ),
    }
}

/// Dials `primary` and waits up to `hedge_delay`. For non-metered pools (`static_ip`, `bridge_resi`,
/// `datacenter`), speculatively selects and races one `backup` candidate in parallel if `primary`
/// stalls past `hedge_delay`. Paid metered RESI gateways always dial serially on a single leg.
pub(super) fn dial_primary_with_happy_eyeballs_hedge<'a>(
    service: &'a ProxyGuardService,
    primary: UpstreamProxy,
    primary_guard: ProxySlotGuard<'a>,
    attempt_query: &ProxySelectionQuery,
    host_port: &str,
    forbid_resi: bool,
) -> FirstAttemptOutcome<'a> {
    if primary.is_paid_metered_resi() {
        let started = Instant::now();
        let res = try_dial_connect_proxy(&primary, host_port);
        let rtt_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        return map_primary_result(primary, primary_guard, res, rtt_us);
    }

    let hedge_delay = Duration::from_millis(service.recommended_hedge_delay_ms(&primary));
    let fallback_rtt_us = u64::try_from(hedge_delay.as_micros()).unwrap_or(600_000);
    let (tx, rx) = mpsc::channel::<DialRaceMsg>();

    if !spawn_dial_leg(0, primary.clone(), host_port.to_string(), tx.clone()) {
        let started = Instant::now();
        let res = try_dial_connect_proxy(&primary, host_port);
        let rtt_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        return map_primary_result(primary, primary_guard, res, rtt_us);
    }

    match rx.recv_timeout(hedge_delay) {
        Ok(msg) => {
            drop(tx);
            return map_primary_result(primary, primary_guard, msg.result, msg.rtt_us);
        }
        Err(RecvTimeoutError::Disconnected) => {
            return map_primary_result(
                primary,
                primary_guard,
                Err(ConnectError::Other),
                fallback_rtt_us,
            );
        }
        Err(RecvTimeoutError::Timeout) => {}
    }

    let mut hedge_query = attempt_query.clone();
    if hedge_query.country.is_none()
        && attempt_query.preferred_id.is_some()
        && !primary.is_region_only()
    {
        hedge_query.country.clone_from(&primary.country);
    }
    hedge_query.preferred_id = None;
    if !primary.is_group_proxy_member() {
        hedge_query.exclude_ids.push(primary.id.clone());
    }
    let backup_opt = service
        .select_fallback(&primary.id, &hedge_query)
        .filter(|b| !(forbid_resi && b.is_residential_product()))
        .filter(|b| !b.is_paid_metered_resi())
        .and_then(|b| {
            let g = ProxySlotGuard::try_acquire(service, &b.id)?;
            Some((b, g))
        });

    let Some((backup, backup_guard)) = backup_opt else {
        drop(tx);
        return finish_single_primary_leg(&rx, primary, primary_guard, fallback_rtt_us);
    };

    if !spawn_dial_leg(1, backup.clone(), host_port.to_string(), tx) {
        drop(backup_guard);
        return finish_single_primary_leg(&rx, primary, primary_guard, fallback_rtt_us);
    }

    let mut primary_fail: Option<(ConnectError, u64)> = None;
    let mut backup_fail: Option<(ConnectError, u64)> = None;
    let mut p_guard_opt = Some(primary_guard);
    let mut b_guard_opt = Some(backup_guard);

    for _ in 0..2 {
        let Ok(msg) = rx.recv() else {
            break;
        };
        match (msg.leg, msg.result) {
            (0, Ok((stream, leftover))) => {
                drop(b_guard_opt.take());
                if let Some(pg) = p_guard_opt.take() {
                    return FirstAttemptOutcome::Established {
                        proxy: primary,
                        stream,
                        leftover,
                        rtt_us: msg.rtt_us,
                        slot_guard: pg,
                    };
                }
            }
            (_, Ok((stream, leftover))) => {
                drop(p_guard_opt.take());
                HEDGED_RESCUE_WINS.fetch_add(1, Ordering::Relaxed);
                if let Some(bg) = b_guard_opt.take() {
                    return FirstAttemptOutcome::Established {
                        proxy: backup,
                        stream,
                        leftover,
                        rtt_us: msg.rtt_us,
                        slot_guard: bg,
                    };
                }
            }
            (0, Err(err)) => {
                drop(p_guard_opt.take());
                primary_fail = Some(err).map(|e| (e, msg.rtt_us));
            }
            (_, Err(err)) => {
                drop(b_guard_opt.take());
                backup_fail = Some(err).map(|e| (e, msg.rtt_us));
            }
        }
    }

    drop(p_guard_opt.take());
    drop(b_guard_opt.take());
    let (p_err, p_rtt) = primary_fail.unwrap_or((ConnectError::Other, 4_000_000));
    FirstAttemptOutcome::BothFailed {
        primary,
        primary_err: p_err,
        primary_rtt_us: p_rtt,
        backup: backup_fail.map(|(e, r)| Box::new((backup, e, r))),
    }
}
