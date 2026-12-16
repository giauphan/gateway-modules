//! Non-Blocking Bidirectional TLS Upstream Stream Splice (CodeRabbit Findings #2, #3, #4).
//!
//! Clean Architecture: Infrastructure Adapter Layer (Submodule of `proxy_server`).
//! Drives both directions concurrently with bounded queues so backpressure in one direction
//! never stalls reads in the other, sends TLS `close_notify` on client half-close, and
//! propagates upstream TLS EOF cleanly to the client write half.

use super::kernel_io::wait_bidirectional_ready;
use super::sni_peek::{HelloFeedResult, TlsClientHelloBuffer};
use super::splice::drain_pending_tcp_write;
use super::upstream_stream::{
    flush_tcp_quiet, shutdown_tcp_quiet, TunnelBudgetPolicy, TLS_SPLICE_BUF_SIZE,
    TLS_SPLICE_IDLE_TIMEOUT,
};
use rustls::{ClientConnection, StreamOwned};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

pub fn bidirectional_splice_tls(
    client: &mut TcpStream,
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
) -> (u64, u64) {
    let (tx, rx, _) = bidirectional_splice_tls_with_budget(client, upstream, None);
    (tx, rx)
}

pub fn bidirectional_splice_tls_with_budget(
    client: &mut TcpStream,
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
    budget: Option<&TunnelBudgetPolicy>,
) -> (u64, u64, Option<&'static str>) {
    bidirectional_splice_tls_with_policy(client, upstream, budget, None)
}

fn queue_tls_plaintext(
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
    data: &[u8],
) -> bool {
    let mut written = 0usize;
    while written < data.len() {
        match upstream.conn.writer().write(&data[written..]) {
            Ok(0) => return false,
            Ok(k) => written += k,
            Err(_) => return false,
        }
    }
    true
}

pub(super) fn bidirectional_splice_tls_with_policy(
    client: &mut TcpStream,
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
    budget: Option<&TunnelBudgetPolicy>,
    sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
) -> (u64, u64, Option<&'static str>) {
    if let Err(e) = client.set_nonblocking(true) {
        eprintln!("[proxy-guard] Warning: Failed to set client nonblocking: {e}");
    }
    if let Err(e) = upstream.get_ref().set_nonblocking(true) {
        eprintln!("[proxy-guard] Warning: Failed to set upstream TLS nonblocking: {e}");
    }

    let mut client_buf = [0u8; TLS_SPLICE_BUF_SIZE];
    let mut rx_buf = [0u8; TLS_SPLICE_BUF_SIZE];
    let mut rx_pos: usize = 0;
    let mut rx_len: usize = 0;
    let mut tx_bytes = 0u64;
    let mut rx_bytes = 0u64;
    let mut client_eof = false;
    let mut upstream_tcp_eof = false;
    let mut upstream_tls_drained = false;
    let mut client_write_closed = false;
    let mut tls_close_sent = false;
    let mut last_activity = Instant::now();
    let mut abort_reason: Option<&'static str> = None;
    let mut win_started = Instant::now();
    let mut win_rx = 0u64;
    let mut streak = 0u8;
    let mut hello_buf = TlsClientHelloBuffer::new();

    while !(client_eof && !upstream.conn.wants_write() && upstream_tls_drained && rx_pos >= rx_len)
    {
        let mut did_work = false;

        // 1. Drain any pending TLS ciphertext to upstream without blocking reads in either direction.
        if upstream.conn.wants_write() {
            match upstream.conn.write_tls(&mut upstream.sock) {
                Ok(n) if n > 0 => {
                    last_activity = Instant::now();
                    did_work = true;
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                    did_work = true;
                }
                Err(_) => break,
            }
        }

        // 2. Read client -> upstream only when upstream TLS write buffer isn't backed up.
        if !client_eof && !upstream.conn.wants_write() {
            match client.read(&mut client_buf) {
                Ok(0) => {
                    client_eof = true;
                    did_work = true;
                    match hello_buf.finish_and_check(sni_blocker) {
                        HelloFeedResult::Blocked => {
                            shutdown_tcp_quiet(client, Shutdown::Both);
                            shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                            break;
                        }
                        HelloFeedResult::Forward(tail) if !tail.is_empty() => {
                            let next_tx = tx_bytes.saturating_add(tail.len() as u64);
                            if let Some(pol) = budget {
                                if let Err(reason) = pol.account_tx(tail.len() as u64, next_tx) {
                                    abort_reason = Some(reason);
                                    shutdown_tcp_quiet(client, Shutdown::Both);
                                    shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                                    break;
                                }
                            }
                            if !queue_tls_plaintext(upstream, &tail) {
                                break;
                            }
                            tx_bytes = next_tx;
                        }
                        HelloFeedResult::Forward(_) | HelloFeedResult::Buffering => {}
                    }
                    // Queue TLS close_notify so upstream sees client half-close while we keep reading its reply.
                    if !tls_close_sent {
                        upstream.conn.send_close_notify();
                        tls_close_sent = true;
                    }
                }
                Ok(n) => {
                    match hello_buf.feed(&client_buf[..n], sni_blocker) {
                        HelloFeedResult::Buffering => {}
                        HelloFeedResult::Blocked => {
                            shutdown_tcp_quiet(client, Shutdown::Both);
                            shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                            break;
                        }
                        HelloFeedResult::Forward(data) => {
                            let next_tx = tx_bytes.saturating_add(data.len() as u64);
                            if let Some(pol) = budget {
                                if let Err(reason) = pol.account_tx(data.len() as u64, next_tx) {
                                    abort_reason = Some(reason);
                                    shutdown_tcp_quiet(client, Shutdown::Both);
                                    shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                                    break;
                                }
                            }
                            if !queue_tls_plaintext(upstream, &data) {
                                break;
                            }
                            tx_bytes = next_tx;
                        }
                    }
                    last_activity = Instant::now();
                    did_work = true;
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                    did_work = true;
                }
                Err(_) => break,
            }
        }

        // 3. Flush any pending upstream -> client plaintext bytes non-blockingly.
        if rx_pos < rx_len {
            match drain_pending_tcp_write(client, &rx_buf[..rx_len], &mut rx_pos) {
                Ok(true) => {
                    last_activity = Instant::now();
                    did_work = true;
                }
                Ok(false) => {}
                Err(_) => break,
            }
            if rx_pos >= rx_len {
                rx_pos = 0;
                rx_len = 0;
                if upstream_tls_drained && !client_write_closed {
                    flush_tcp_quiet(client);
                    shutdown_tcp_quiet(client, Shutdown::Write);
                    client_write_closed = true;
                }
            }
        }

        // 4. Read upstream TLS -> client plaintext when RX buffer is drained.
        if !upstream_tls_drained && rx_pos >= rx_len {
            if !upstream_tcp_eof && upstream.conn.wants_read() {
                match upstream.conn.read_tls(&mut upstream.sock) {
                    Ok(0) => {
                        upstream_tcp_eof = true;
                        did_work = true;
                    }
                    Ok(_) => {
                        if upstream.conn.process_new_packets().is_err() {
                            break;
                        }
                        last_activity = Instant::now();
                        did_work = true;
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                        did_work = true;
                    }
                    Err(_) => break,
                }
            }

            match upstream.conn.reader().read(&mut rx_buf) {
                Ok(0) => {
                    // rustls returns Ok(0) on clean TLS close_notify EOF; propagate to client write half.
                    upstream_tcp_eof = true;
                    upstream_tls_drained = true;
                    did_work = true;
                    if !client_write_closed {
                        flush_tcp_quiet(client);
                        shutdown_tcp_quiet(client, Shutdown::Write);
                        client_write_closed = true;
                    }
                }
                Ok(n) => {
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
                            shutdown_tcp_quiet(client, Shutdown::Both);
                            shutdown_tcp_quiet(&upstream.sock, Shutdown::Both);
                            break;
                        }
                    }
                    rx_pos = 0;
                    rx_len = n;
                    last_activity = Instant::now();
                    did_work = true;
                    if drain_pending_tcp_write(client, &rx_buf[..rx_len], &mut rx_pos).is_err() {
                        break;
                    }
                    if rx_pos >= rx_len {
                        rx_pos = 0;
                        rx_len = 0;
                    }
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    // If upstream TCP already hit EOF without close_notify and rustls has no more
                    // buffered plaintext, mark drained and close client write half immediately.
                    if upstream_tcp_eof {
                        upstream_tls_drained = true;
                        did_work = true;
                        if !client_write_closed {
                            flush_tcp_quiet(client);
                            shutdown_tcp_quiet(client, Shutdown::Write);
                            client_write_closed = true;
                        }
                    }
                }
                Err(_) => {
                    upstream_tcp_eof = true;
                    upstream_tls_drained = true;
                    if !client_write_closed {
                        flush_tcp_quiet(client);
                        shutdown_tcp_quiet(client, Shutdown::Write);
                        client_write_closed = true;
                    }
                }
            }
        }

        if !did_work {
            let elapsed = last_activity.elapsed();
            if elapsed >= TLS_SPLICE_IDLE_TIMEOUT {
                break;
            }
            let want_write_up = upstream.conn.wants_write();
            let want_read_client = !client_eof && !want_write_up;
            let want_write_client = rx_pos < rx_len;
            let want_read_up = !upstream_tcp_eof
                && !upstream_tls_drained
                && rx_pos >= rx_len
                && upstream.conn.wants_read();
            if !want_read_client && !want_write_client && !want_read_up && !want_write_up {
                break;
            }
            let wait_dur = TLS_SPLICE_IDLE_TIMEOUT
                .saturating_sub(elapsed)
                .min(Duration::from_millis(500));
            wait_bidirectional_ready(
                client,
                want_read_client,
                want_write_client,
                &upstream.sock,
                want_read_up,
                want_write_up,
                wait_dur,
            );
        }
    }

    if let Err(e) = client.set_nonblocking(false) {
        eprintln!("[proxy-guard] Warning: Failed to restore client blocking mode: {e}");
    }
    if let Err(e) = upstream.get_ref().set_nonblocking(false) {
        eprintln!("[proxy-guard] Warning: Failed to restore upstream blocking mode: {e}");
    }
    (tx_bytes, rx_bytes, abort_reason)
}
