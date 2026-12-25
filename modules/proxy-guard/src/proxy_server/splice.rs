//! Single-Thread Event-Driven (`poll(2)`) & Adaptive Linux `splice(2)` Zero-Copy TCP Relay.
//!
//! Clean Architecture: Infrastructure Adapter Layer (Submodule of `proxy_server`).
//! - Uses kernel `poll(2)` readiness waiting instead of `thread::sleep(200..2000 µs)` polling
//!   (`0%` idle tunnel CPU, microsecond wakeup latency).
//! - Starts small flows in userspace (preserving 100% of Zero-MITM `TlsClientHelloBuffer` SNI
//!   inspection, true `ClientHello -> ServerHello` TTFB measurement, and metered `RESI`
//!   `TunnelBudgetPolicy` guards), and promotes sustained unmetered flows (`>= 64 KiB` after
//!   `ClientHello`) to pooled Linux `splice(2)` pipes (`0` userspace copies).

use super::kernel_io::wait_bidirectional_ready;
#[cfg(target_os = "linux")]
use super::kernel_io::{splice_socket_direction, PooledSplicePipes};
use super::sni_peek::{HelloFeedResult, TlsClientHelloBuffer};
use super::upstream_stream::{
    flush_tcp_quiet, shutdown_tcp_quiet, TunnelBudgetPolicy, TLS_SPLICE_IDLE_TIMEOUT,
};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

const SPLICE_BUF_SIZE: usize = 32 * 1024;
#[cfg(target_os = "linux")]
const ZERO_COPY_PROMOTION_BYTES: u64 = 64 * 1024;
const MAX_POLL_SLICE: Duration = Duration::from_millis(500);

/// Splices two TCP streams bidirectionally without TLS termination, returning `(bytes_a_to_b, bytes_b_to_a)`.
pub fn bidirectional_splice(stream_a: &mut TcpStream, stream_b: &mut TcpStream) -> (u64, u64) {
    let (tx, rx, _) = bidirectional_splice_with_budget(stream_a, stream_b, None);
    (tx, rx)
}

pub fn bidirectional_splice_with_budget(
    stream_a: &mut TcpStream,
    stream_b: &mut TcpStream,
    budget: Option<&TunnelBudgetPolicy>,
) -> (u64, u64, Option<&'static str>) {
    bidirectional_splice_with_policy(stream_a, stream_b, budget, None)
}

pub(super) fn drain_pending_tcp_write(
    writer: &mut TcpStream,
    buf: &[u8],
    pos: &mut usize,
) -> io::Result<bool> {
    let mut wrote = false;
    while *pos < buf.len() {
        match writer.write(&buf[*pos..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "write zero during nonblocking splice",
                ));
            }
            Ok(k) => {
                *pos += k;
                wrote = true;
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(wrote)
}

pub(super) fn bidirectional_splice_with_policy(
    stream_a: &mut TcpStream,
    stream_b: &mut TcpStream,
    budget: Option<&TunnelBudgetPolicy>,
    sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
) -> (u64, u64, Option<&'static str>) {
    let (tx, rx, abort_reason, _) =
        bidirectional_splice_measure_ttfb(stream_a, stream_b, budget, sni_blocker, false);
    (tx, rx, abort_reason)
}

/// Event-driven zero-`try_clone()` non-blocking bidirectional TCP relay with adaptive Linux `splice(2)`
/// and `first_rx_ttfb_ms` measurement (from first client->upstream write to first upstream->client byte).
pub(super) fn bidirectional_splice_measure_ttfb(
    stream_a: &mut TcpStream,
    stream_b: &mut TcpStream,
    budget: Option<&TunnelBudgetPolicy>,
    sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
    already_sent_tx_prefix: bool,
) -> (u64, u64, Option<&'static str>, Option<u64>) {
    let idle_timeout = [
        stream_a.read_timeout().ok().flatten(),
        stream_b.read_timeout().ok().flatten(),
    ]
    .into_iter()
    .flatten()
    .min()
    .map_or(TLS_SPLICE_IDLE_TIMEOUT, |t| t.min(TLS_SPLICE_IDLE_TIMEOUT));

    if let Err(e) = stream_a.set_nonblocking(true) {
        eprintln!("[proxy-guard] Warning: Failed to set client nonblocking: {e}");
    }
    if let Err(e) = stream_b.set_nonblocking(true) {
        eprintln!("[proxy-guard] Warning: Failed to set upstream nonblocking: {e}");
    }

    let mut read_buf = [0u8; SPLICE_BUF_SIZE];
    let mut tx_queue: Vec<u8> = Vec::with_capacity(SPLICE_BUF_SIZE);
    let mut tx_pos: usize = 0;
    let mut rx_buf = [0u8; SPLICE_BUF_SIZE];
    let mut rx_pos: usize = 0;
    let mut rx_len: usize = 0;

    let mut tx_bytes = 0u64;
    let mut rx_bytes = 0u64;
    let mut a_eof = false;
    let mut b_eof = false;
    let mut b_write_closed = false;
    let mut a_write_closed = false;
    let mut abort_reason: Option<&'static str> = None;
    let mut first_tx_at: Option<Instant> = already_sent_tx_prefix.then(Instant::now);
    let mut first_rx_ttfb_ms: Option<u64> = None;

    let mut hello_buf = TlsClientHelloBuffer::new();
    if sni_blocker.is_none() {
        let _ = hello_buf.finish();
    }
    let mut win_started = Instant::now();
    let mut win_rx = 0u64;
    let mut streak = 0u8;
    let mut last_activity = Instant::now();

    #[cfg(target_os = "linux")]
    let mut zero_copy_pipes: Option<PooledSplicePipes> = None;
    #[cfg(target_os = "linux")]
    let mut zero_copy_disabled = budget.is_some();

    loop {
        #[cfg(target_os = "linux")]
        let pipes_drained = zero_copy_pipes
            .as_ref()
            .is_none_or(|p| p.a_to_b.buffered == 0 && p.b_to_a.buffered == 0);
        #[cfg(not(target_os = "linux"))]
        let pipes_drained = true;

        if a_eof && tx_pos >= tx_queue.len() && b_eof && rx_pos >= rx_len && pipes_drained {
            break;
        }

        let mut did_work = false;

        #[cfg(target_os = "linux")]
        if !zero_copy_disabled
            && zero_copy_pipes.is_none()
            && hello_buf.is_done()
            && tx_pos >= tx_queue.len()
            && rx_pos >= rx_len
            && tx_bytes.saturating_add(rx_bytes) >= ZERO_COPY_PROMOTION_BYTES
        {
            zero_copy_pipes = PooledSplicePipes::checkout();
            if zero_copy_pipes.is_none() {
                zero_copy_disabled = true;
            }
        }

        #[cfg(target_os = "linux")]
        if let Some(ref mut pipes) = zero_copy_pipes {
            let step_ab = splice_socket_direction(stream_a, stream_b, &mut pipes.a_to_b, a_eof);
            if step_ab.unsupported {
                zero_copy_pipes = None;
                zero_copy_disabled = true;
                continue;
            }
            if step_ab.did_work {
                did_work = true;
                last_activity = Instant::now();
                if first_tx_at.is_none() && step_ab.bytes_read_from_src > 0 {
                    first_tx_at = Some(last_activity);
                }
            }
            tx_bytes = tx_bytes.saturating_add(step_ab.bytes_read_from_src);
            a_eof = step_ab.src_eof;
            if step_ab.fatal_err {
                shutdown_tcp_quiet(stream_a, Shutdown::Both);
                shutdown_tcp_quiet(stream_b, Shutdown::Both);
                break;
            }
            if a_eof && pipes.a_to_b.buffered == 0 && !b_write_closed {
                shutdown_tcp_quiet(stream_b, Shutdown::Write);
                b_write_closed = true;
            }

            let step_ba = splice_socket_direction(stream_b, stream_a, &mut pipes.b_to_a, b_eof);
            if step_ba.unsupported && pipes.a_to_b.buffered == 0 {
                zero_copy_pipes = None;
                zero_copy_disabled = true;
                continue;
            }
            if step_ba.did_work {
                did_work = true;
                last_activity = Instant::now();
                if first_rx_ttfb_ms.is_none() && step_ba.bytes_read_from_src > 0 {
                    if let Some(t0) = first_tx_at {
                        first_rx_ttfb_ms =
                            Some(u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX));
                    }
                }
            }
            rx_bytes = rx_bytes.saturating_add(step_ba.bytes_read_from_src);
            b_eof = step_ba.src_eof;
            if step_ba.fatal_err {
                shutdown_tcp_quiet(stream_a, Shutdown::Both);
                shutdown_tcp_quiet(stream_b, Shutdown::Both);
                break;
            }
            if b_eof && pipes.b_to_a.buffered == 0 && !a_write_closed {
                shutdown_tcp_quiet(stream_a, Shutdown::Write);
                a_write_closed = true;
            }

            if !did_work {
                let elapsed = last_activity.elapsed();
                if elapsed >= idle_timeout {
                    break;
                }
                let want_read_a = !a_eof && pipes.a_to_b.buffered == 0;
                let want_write_b = pipes.a_to_b.buffered > 0;
                let want_read_b = !b_eof && pipes.b_to_a.buffered == 0;
                let want_write_a = pipes.b_to_a.buffered > 0;
                if !want_read_a && !want_write_a && !want_read_b && !want_write_b {
                    break;
                }
                let wait_dur = idle_timeout.saturating_sub(elapsed).min(MAX_POLL_SLICE);
                wait_bidirectional_ready(
                    stream_a,
                    want_read_a,
                    want_write_a,
                    stream_b,
                    want_read_b,
                    want_write_b,
                    wait_dur,
                );
            }
            continue;
        }

        // 1. Flush pending client -> upstream bytes
        if tx_pos < tx_queue.len() {
            match drain_pending_tcp_write(stream_b, &tx_queue, &mut tx_pos) {
                Ok(true) => {
                    did_work = true;
                    last_activity = Instant::now();
                }
                Ok(false) => {}
                Err(_) => {
                    shutdown_tcp_quiet(stream_a, Shutdown::Both);
                    shutdown_tcp_quiet(stream_b, Shutdown::Both);
                    break;
                }
            }
            if tx_pos >= tx_queue.len() {
                tx_queue.clear();
                tx_pos = 0;
                if a_eof && !b_write_closed {
                    shutdown_tcp_quiet(stream_b, Shutdown::Write);
                    b_write_closed = true;
                }
            }
        }

        // 2. Read client -> upstream when TX buffer is drained
        if !a_eof && tx_pos >= tx_queue.len() {
            match stream_a.read(&mut read_buf) {
                Ok(0) => {
                    a_eof = true;
                    did_work = true;
                    match hello_buf.finish_and_check(sni_blocker) {
                        HelloFeedResult::Blocked => {
                            shutdown_tcp_quiet(stream_a, Shutdown::Both);
                            shutdown_tcp_quiet(stream_b, Shutdown::Both);
                            break;
                        }
                        HelloFeedResult::Forward(tail) if !tail.is_empty() => {
                            let next_tx = tx_bytes.saturating_add(tail.len() as u64);
                            if let Some(pol) = budget {
                                if let Err(reason) = pol.account_tx(tail.len() as u64, next_tx) {
                                    abort_reason = Some(reason);
                                    shutdown_tcp_quiet(stream_a, Shutdown::Both);
                                    shutdown_tcp_quiet(stream_b, Shutdown::Both);
                                    break;
                                }
                            }
                            if first_tx_at.is_none() {
                                first_tx_at = Some(Instant::now());
                            }
                            tx_bytes = next_tx;
                            tx_queue.extend_from_slice(&tail);
                            tx_pos = 0;
                            if drain_pending_tcp_write(stream_b, &tx_queue, &mut tx_pos).is_err() {
                                shutdown_tcp_quiet(stream_a, Shutdown::Both);
                                shutdown_tcp_quiet(stream_b, Shutdown::Both);
                                break;
                            }
                            if tx_pos >= tx_queue.len() {
                                tx_queue.clear();
                                tx_pos = 0;
                            }
                        }
                        HelloFeedResult::Forward(_) | HelloFeedResult::Buffering => {}
                    }
                    if tx_pos >= tx_queue.len() && !b_write_closed {
                        shutdown_tcp_quiet(stream_b, Shutdown::Write);
                        b_write_closed = true;
                    }
                }
                Ok(n) => {
                    did_work = true;
                    last_activity = Instant::now();
                    match hello_buf.feed(&read_buf[..n], sni_blocker) {
                        HelloFeedResult::Buffering => {}
                        HelloFeedResult::Blocked => {
                            shutdown_tcp_quiet(stream_a, Shutdown::Both);
                            shutdown_tcp_quiet(stream_b, Shutdown::Both);
                            break;
                        }
                        HelloFeedResult::Forward(data) => {
                            let next_tx = tx_bytes.saturating_add(data.len() as u64);
                            if let Some(pol) = budget {
                                if let Err(reason) = pol.account_tx(data.len() as u64, next_tx) {
                                    abort_reason = Some(reason);
                                    shutdown_tcp_quiet(stream_a, Shutdown::Both);
                                    shutdown_tcp_quiet(stream_b, Shutdown::Both);
                                    break;
                                }
                            }
                            if first_tx_at.is_none() {
                                first_tx_at = Some(last_activity);
                            }
                            tx_bytes = next_tx;
                            tx_queue.extend_from_slice(&data);
                            tx_pos = 0;
                            if drain_pending_tcp_write(stream_b, &tx_queue, &mut tx_pos).is_err() {
                                shutdown_tcp_quiet(stream_a, Shutdown::Both);
                                shutdown_tcp_quiet(stream_b, Shutdown::Both);
                                break;
                            }
                            if tx_pos >= tx_queue.len() {
                                tx_queue.clear();
                                tx_pos = 0;
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                    did_work = true;
                }
                Err(_) => {
                    a_eof = true;
                    if !b_write_closed {
                        shutdown_tcp_quiet(stream_b, Shutdown::Both);
                        b_write_closed = true;
                    }
                    if b_eof {
                        break;
                    }
                }
            }
        }

        // 3. Flush pending upstream -> client bytes
        if rx_pos < rx_len {
            match drain_pending_tcp_write(stream_a, &rx_buf[..rx_len], &mut rx_pos) {
                Ok(true) => {
                    did_work = true;
                    last_activity = Instant::now();
                }
                Ok(false) => {}
                Err(_) => {
                    shutdown_tcp_quiet(stream_a, Shutdown::Both);
                    shutdown_tcp_quiet(stream_b, Shutdown::Both);
                    break;
                }
            }
            if rx_pos >= rx_len {
                rx_pos = 0;
                rx_len = 0;
                if b_eof && !a_write_closed {
                    flush_tcp_quiet(stream_a);
                    shutdown_tcp_quiet(stream_a, Shutdown::Write);
                    a_write_closed = true;
                }
            }
        }

        // 4. Read upstream -> client when RX buffer is drained
        if !b_eof && rx_pos >= rx_len {
            match stream_b.read(&mut rx_buf) {
                Ok(0) => {
                    b_eof = true;
                    did_work = true;
                    if !a_write_closed {
                        flush_tcp_quiet(stream_a);
                        shutdown_tcp_quiet(stream_a, Shutdown::Write);
                        a_write_closed = true;
                    }
                }
                Ok(n) => {
                    did_work = true;
                    last_activity = Instant::now();
                    if first_rx_ttfb_ms.is_none() {
                        if let Some(t0) = first_tx_at {
                            first_rx_ttfb_ms =
                                Some(u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX));
                        }
                    }
                    rx_bytes = rx_bytes.saturating_add(n as u64);
                    if let Some(pol) = budget {
                        if let Err(reason) = pol.account_rx(
                            n as u64,
                            rx_bytes,
                            &mut win_started,
                            &mut win_rx,
                            &mut streak,
                        ) {
                            abort_reason = Some(reason);
                            shutdown_tcp_quiet(stream_a, Shutdown::Both);
                            shutdown_tcp_quiet(stream_b, Shutdown::Both);
                            break;
                        }
                    }
                    rx_pos = 0;
                    rx_len = n;
                    if drain_pending_tcp_write(stream_a, &rx_buf[..rx_len], &mut rx_pos).is_err() {
                        shutdown_tcp_quiet(stream_a, Shutdown::Both);
                        shutdown_tcp_quiet(stream_b, Shutdown::Both);
                        break;
                    }
                    if rx_pos >= rx_len {
                        rx_pos = 0;
                        rx_len = 0;
                    }
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                    did_work = true;
                }
                Err(_) => {
                    if !a_write_closed {
                        shutdown_tcp_quiet(stream_a, Shutdown::Both);
                    }
                    break;
                }
            }
        }

        if !did_work {
            let elapsed = last_activity.elapsed();
            if elapsed >= idle_timeout {
                break;
            }
            let want_read_a = !a_eof && tx_pos >= tx_queue.len();
            let want_write_b = tx_pos < tx_queue.len();
            let want_read_b = !b_eof && rx_pos >= rx_len;
            let want_write_a = rx_pos < rx_len;
            if !want_read_a && !want_write_a && !want_read_b && !want_write_b {
                break;
            }
            let wait_dur = idle_timeout.saturating_sub(elapsed).min(MAX_POLL_SLICE);
            wait_bidirectional_ready(
                stream_a,
                want_read_a,
                want_write_a,
                stream_b,
                want_read_b,
                want_write_a_or_b_flag(want_write_b),
                wait_dur,
            );
        }
    }

    shutdown_tcp_quiet(stream_a, Shutdown::Both);
    shutdown_tcp_quiet(stream_b, Shutdown::Both);
    if let Err(e) = stream_a.set_nonblocking(false) {
        eprintln!("[proxy-guard] Warning: Failed to restore client blocking mode: {e}");
    }
    if let Err(e) = stream_b.set_nonblocking(false) {
        eprintln!("[proxy-guard] Warning: Failed to restore upstream blocking mode: {e}");
    }
    (tx_bytes, rx_bytes, abort_reason, first_rx_ttfb_ms)
}

#[inline]
const fn want_write_a_or_b_flag(flag: bool) -> bool {
    flag
}
