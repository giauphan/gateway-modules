//! Zero-MITM TLS `ClientHello` Reassembly and Raw-IP SNI-First Peek Helpers.
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::sni_peek`).

use std::borrow::Cow;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

pub(super) const MAX_TLS_CLIENT_HELLO_PEEK_BYTES: usize = 8192;
const TLS_CLIENT_HELLO_PEEK_TIMEOUT: Duration = Duration::from_secs(3);

/// Returns `true` when `host_port` targets a raw IPv4 or IPv6 literal (e.g. `1.2.3.4:443` or `[::1]:443`).
pub fn is_raw_ip_host_port(host_port: &str) -> bool {
    let (host, _) = super::utils::split_host_port(host_port, 443);
    host.parse::<IpAddr>().is_ok()
}

/// Returns `true` when `host_port` is a public raw IPv4/IPv6 literal on a standard TLS port
/// eligible for SNI-first deferred upstream dialing.
pub(super) fn should_defer_raw_ip_sni_dial(host_port: &str) -> bool {
    let (host, port) = super::utils::split_host_port(host_port, 443);
    if !matches!(port, 443 | 8443 | 2053 | 2083 | 2087 | 2096) {
        return false;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => !super::utils::is_private_or_restricted(&ip),
        Err(_) => false,
    }
}

pub(super) enum HelloFeedResult<'a> {
    Buffering,
    Blocked,
    Forward(Cow<'a, [u8]>),
}

/// Incremental reassembler for fragmented TLS `ClientHello` records (e.g. Chromium PQ-TLS 1.3
/// X25519MLKEM768 spanning multiple TCP segments) capped at 8 KiB.
pub(super) struct TlsClientHelloBuffer {
    buf: Vec<u8>,
    done: bool,
}

impl TlsClientHelloBuffer {
    pub(super) fn new() -> Self {
        Self {
            buf: Vec::new(),
            done: false,
        }
    }

    /// Buffers bytes until either non-TLS is detected (`buf[0] != 0x16`), the full TLS record
    /// (`5 + rec_len`) has arrived, or `MAX_TLS_CLIENT_HELLO_PEEK_BYTES` is reached.
    pub(super) fn push(&mut self, chunk: &[u8]) -> Option<Vec<u8>> {
        if self.done {
            return Some(chunk.to_vec());
        }
        if chunk.is_empty() {
            return None;
        }
        if self.buf.is_empty() && chunk[0] != 0x16 {
            self.done = true;
            return Some(chunk.to_vec());
        }
        self.buf.extend_from_slice(chunk);
        if self.is_ready_to_inspect() {
            self.done = true;
            return Some(std::mem::take(&mut self.buf));
        }
        None
    }

    pub(super) const fn is_done(&self) -> bool {
        self.done
    }

    pub(super) fn finish(&mut self) -> Vec<u8> {
        self.done = true;
        std::mem::take(&mut self.buf)
    }

    pub(super) fn feed<'a>(
        &mut self,
        chunk: &'a [u8],
        sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
    ) -> HelloFeedResult<'a> {
        if self.done || sni_blocker.is_none() {
            self.done = true;
            return HelloFeedResult::Forward(Cow::Borrowed(chunk));
        }
        let Some(ready) = self.push(chunk) else {
            return HelloFeedResult::Buffering;
        };
        if sni_blocker.is_some_and(|b| {
            super::utils::extract_tls_client_hello_sni(&ready).is_some_and(|sni| b(&sni))
        }) {
            return HelloFeedResult::Blocked;
        }
        HelloFeedResult::Forward(Cow::Owned(ready))
    }

    pub(super) fn finish_and_check(
        &mut self,
        sni_blocker: Option<&(dyn Fn(&str) -> bool + Sync)>,
    ) -> HelloFeedResult<'static> {
        if self.done {
            return HelloFeedResult::Buffering;
        }
        let tail = self.finish();
        if tail.is_empty() {
            return HelloFeedResult::Buffering;
        }
        if sni_blocker.is_some_and(|b| {
            super::utils::extract_tls_client_hello_sni(&tail).is_some_and(|sni| b(&sni))
        }) {
            return HelloFeedResult::Blocked;
        }
        HelloFeedResult::Forward(Cow::Owned(tail))
    }

    fn is_ready_to_inspect(&self) -> bool {
        if self.buf.is_empty() {
            return false;
        }
        if self.buf[0] != 0x16 || (self.buf.len() >= 2 && self.buf[1] != 0x03) {
            return true;
        }
        if self.buf.len() >= MAX_TLS_CLIENT_HELLO_PEEK_BYTES {
            return true;
        }
        if self.buf.len() < 5 {
            return false;
        }
        let rec_len = usize::from(u16::from_be_bytes([self.buf[3], self.buf[4]]));
        let needed = 5usize
            .saturating_add(rec_len)
            .min(MAX_TLS_CLIENT_HELLO_PEEK_BYTES);
        self.buf.len() >= needed
    }
}

/// Peeks and reassembles an initial TLS `ClientHello` record from `client` (starting from any
/// already-buffered `initial_prefix` bytes). Returns `None` if the client closed with 0 bytes.
pub(super) fn peek_tls_client_hello(
    client: &mut TcpStream,
    initial_prefix: &[u8],
) -> Option<(Vec<u8>, Option<String>)> {
    let mut reassembler = TlsClientHelloBuffer::new();
    if !initial_prefix.is_empty() {
        if let Some(ready) = reassembler.push(initial_prefix) {
            let sni = super::utils::extract_tls_client_hello_sni(&ready);
            return Some((ready, sni));
        }
    }

    let prev_timeout = client.read_timeout().ok().flatten();
    let deadline = Instant::now() + TLS_CLIENT_HELLO_PEEK_TIMEOUT;
    let mut chunk = [0u8; 4096];
    let mut got_eof = false;

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }
        if let Err(e) = client.set_read_timeout(Some(remaining)) {
            eprintln!("[proxy-guard] Warning: Failed to set TLS SNI peek timeout: {e}");
        }
        match client.read(&mut chunk) {
            Ok(0) => {
                got_eof = true;
                break;
            }
            Ok(n) => {
                if let Some(ready) = reassembler.push(&chunk[..n]) {
                    if let Err(e) = client.set_read_timeout(prev_timeout) {
                        eprintln!("[proxy-guard] Warning: Failed to restore read timeout: {e}");
                    }
                    let sni = super::utils::extract_tls_client_hello_sni(&ready);
                    return Some((ready, sni));
                }
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    if let Err(e) = client.set_read_timeout(prev_timeout) {
        eprintln!("[proxy-guard] Warning: Failed to restore read timeout: {e}");
    }
    let bytes = reassembler.finish();
    if bytes.is_empty() && got_eof {
        return None;
    }
    let sni = super::utils::extract_tls_client_hello_sni(&bytes);
    Some((bytes, sni))
}
