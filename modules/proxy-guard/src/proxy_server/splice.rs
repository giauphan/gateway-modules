//! Single-Thread Non-Blocking Bidirectional Plain-TCP Stream Splicing (`BUG-7`).
//!
//! Clean Architecture: Infrastructure Adapter Layer (Submodule of `proxy_server`).
//! Splices client and upstream TCP streams with zero `try_clone()` FD duplication and zero
//! extra OS threads per tunnel, enforcing `TunnelBudgetPolicy` and deferred SNI guards.

use super::sni_peek::{HelloFeedResult, TlsClientHelloBuffer};
use super::upstream_stream::{
    flush_tcp_quiet, shutdown_tcp_quiet, TunnelBudgetPolicy, TLS_SPLICE_IDLE_TIMEOUT,
};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

const SPLICE_BUF_SIZE: usize = 32 * 1024;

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

/// Single-thread, zero-`try_clone()` non-blocking bidirectional TCP splice (`BUG-7`).
/// Uses only the 2 original socket file descriptors and 1 OS thread (no 4x FD duplication or
/// extra helper thread per tunnel), eliminating `ulimit -n` exhaustion under high concurrency.
pub(super) fn bidirectional_splice_with_policy(
    stream_a: &mut TcpStream,
    stream_b: &mut TcpStream,
    budget: Option<&TunnelBudgetPolicy>,
    sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
) -> (u64, u64, Option<&'static str>) {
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

    let mut hello_buf = TlsClientHelloBuffer::new();
    let mut win_started = Instant::now();
    let mut win_rx = 0u64;
    let mut streak = 0u8;
    let mut last_activity = Instant::now();
    let mut idle_sleep_us = 200u64;

    while !(a_eof && tx_pos >= tx_queue.len() && b_eof && rx_pos >= rx_len) {
        let mut did_work = false;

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
                                shutdown_tcp_quiet(stream_b, Shutdown::Write);
                                b_write_closed = true;
                            }
                        }
                        HelloFeedResult::Forward(_) | HelloFeedResult::Buffering => {
                            if !b_write_closed {
                                shutdown_tcp_quiet(stream_b, Shutdown::Write);
                                b_write_closed = true;
                            }
                        }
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

        if did_work {
            idle_sleep_us = 200;
        } else {
            if last_activity.elapsed() >= idle_timeout {
                break;
            }
            thread::sleep(Duration::from_micros(idle_sleep_us));
            idle_sleep_us = (idle_sleep_us * 2).min(2_000);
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
    (tx_bytes, rx_bytes, abort_reason)
}
