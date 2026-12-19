//! Zero-MITM TLS `ClientHello` Reassembly (Multi-Segment & Multi-Record PQ-TLS 1.3
//! `X25519MLKEM768`) and Raw-IP SNI-First Peek Helpers (`v1.67.0`).
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::sni_peek`).
//! Reassembles both TCP-fragmented TLS records AND handshake messages split across multiple
//! consecutive TLS `0x16` Handshake records (RFC 8446 §5.1) before SNI inspection, while
//! forwarding the client's exact unmodified wire bytes upstream (100% Zero-MITM JA3/JA4 parity).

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

/// Returns `true` when `host_port` targets a public (non-loopback, non-private/restricted)
/// raw IPv4 or IPv6 literal on any port (e.g. `157.240.1.1:5222`, `[2606:4700::1]:80`).
pub(super) fn is_public_raw_ip_host_port(host_port: &str) -> bool {
    let (host, _) = super::utils::split_host_port(host_port, 443);
    match host.parse::<IpAddr>() {
        Ok(ip) => !super::utils::is_private_or_restricted(&ip),
        Err(_) => false,
    }
}

/// Returns `true` when `host_port` is a public raw IPv4/IPv6 literal on a standard TLS port
/// eligible for SNI-first deferred upstream dialing.
pub(super) fn should_defer_raw_ip_sni_dial(host_port: &str) -> bool {
    let (_, port) = super::utils::split_host_port(host_port, 443);
    matches!(port, 443 | 8443 | 2053 | 2083 | 2087 | 2096) && is_public_raw_ip_host_port(host_port)
}

/// Defragments consecutive TLS `0x16 0x03` Handshake records into a single logical synthetic
/// single-record buffer `[0x16, 0x03, 0x01, len_hi, len_lo, hs_bytes...]` ONLY when a
/// `ClientHello` (`hs_type == 0x01`) was split across 2+ TLS records.
/// On the 99.9% single-record fast path, returns `Cow::Borrowed(buf)` with zero allocation.
pub(crate) fn coalesce_multi_record_client_hello(buf: &[u8]) -> Cow<'_, [u8]> {
    if buf.len() < 6 || buf[0] != 0x16 || buf[1] != 0x03 {
        return Cow::Borrowed(buf);
    }
    let first_rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if first_rec_len == 0 {
        return Cow::Borrowed(buf);
    }
    // Single-record fast path: Record #1 already has >= 4 handshake header bytes and holds the entire ClientHello
    if first_rec_len >= 4 && buf.len() >= 9 && buf[5] == 0x01 {
        let hs_len =
            ((usize::from(buf[6])) << 16) | ((usize::from(buf[7])) << 8) | usize::from(buf[8]);
        let hs_total = 4usize.saturating_add(hs_len);
        if first_rec_len >= hs_total || buf.len() <= 5usize.saturating_add(first_rec_len) {
            return Cow::Borrowed(buf);
        }
    } else if buf.len() <= 5usize.saturating_add(first_rec_len) {
        return Cow::Borrowed(buf);
    }

    // Multi-record slow path: concatenate consecutive 0x16 0x03 record payloads up to 8 KiB
    let mut payload = Vec::with_capacity(buf.len().min(MAX_TLS_CLIENT_HELLO_PEEK_BYTES));
    let mut pos = 0usize;
    while pos + 5 <= buf.len() && payload.len() < MAX_TLS_CLIENT_HELLO_PEEK_BYTES {
        if buf[pos] != 0x16 || buf[pos + 1] != 0x03 {
            break;
        }
        let rec_len = usize::from(u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]));
        let avail_end = (pos + 5).saturating_add(rec_len).min(buf.len());
        if avail_end <= pos + 5 {
            break;
        }
        let slice = &buf[pos + 5..avail_end];
        let room = MAX_TLS_CLIENT_HELLO_PEEK_BYTES - payload.len();
        payload.extend_from_slice(&slice[..slice.len().min(room)]);
        if avail_end < (pos + 5).saturating_add(rec_len) {
            break;
        }
        pos = avail_end;
        if payload.len() >= 4 && payload[0] == 0x01 {
            let hs_len = ((usize::from(payload[1])) << 16)
                | ((usize::from(payload[2])) << 8)
                | usize::from(payload[3]);
            if payload.len() >= 4usize.saturating_add(hs_len) {
                break;
            }
        }
    }

    if payload.len() < 4 || payload[0] != 0x01 {
        return Cow::Borrowed(buf);
    }
    let clamped_len = payload.len().min(u16::MAX as usize);
    let len_bytes = (clamped_len as u16).to_be_bytes();
    let mut synthetic = Vec::with_capacity(5 + clamped_len);
    synthetic.extend_from_slice(&[0x16, 0x03, 0x01, len_bytes[0], len_bytes[1]]);
    synthetic.extend_from_slice(&payload[..clamped_len]);
    Cow::Owned(synthetic)
}

pub(super) enum HelloFeedResult<'a> {
    Buffering,
    Blocked,
    Forward(Cow<'a, [u8]>),
}

/// Incremental reassembler for fragmented TLS `ClientHello` records (both multi-TCP-segment
/// PQ-TLS `X25519MLKEM768` records AND multi-TLS-record split `ClientHello` frames) capped at 8 KiB.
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

    /// Buffers bytes until non-TLS is detected, the complete `ClientHello` handshake (across 1 or
    /// more `0x16` records) has arrived, or `MAX_TLS_CLIENT_HELLO_PEEK_BYTES` is reached.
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

        // Walk consecutive 0x16 0x03 TLS records until we have >= 4 handshake header bytes
        // and the full `4 + hs_len` ClientHello payload (or encounter a non-Handshake record).
        let mut pos = 0usize;
        let mut hs_header = [0u8; 4];
        let mut hs_hdr_filled = 0usize;
        let mut assembled_payload = 0usize;

        while pos < self.buf.len() {
            if self.buf[pos] != 0x16 {
                return true;
            }
            if pos + 2 <= self.buf.len() && self.buf[pos + 1] != 0x03 {
                return true;
            }
            if pos + 5 > self.buf.len() {
                return false;
            }
            let rec_len = usize::from(u16::from_be_bytes([self.buf[pos + 3], self.buf[pos + 4]]));
            if rec_len == 0 {
                return true;
            }
            let rec_end = (pos + 5).saturating_add(rec_len);
            let avail_end = rec_end.min(self.buf.len());
            let chunk = &self.buf[pos + 5..avail_end];
            if hs_hdr_filled < 4 {
                let take = (4 - hs_hdr_filled).min(chunk.len());
                hs_header[hs_hdr_filled..hs_hdr_filled + take].copy_from_slice(&chunk[..take]);
                hs_hdr_filled += take;
            }
            assembled_payload = assembled_payload.saturating_add(chunk.len());

            if avail_end < rec_end {
                // Current TLS record is still arriving across TCP segments
                return false;
            }

            if hs_hdr_filled == 4 {
                if hs_header[0] != 0x01 {
                    // Handshake record is not a ClientHello
                    return true;
                }
                let hs_len = ((usize::from(hs_header[1])) << 16)
                    | ((usize::from(hs_header[2])) << 8)
                    | usize::from(hs_header[3]);
                let target_hs_bytes = 4usize
                    .saturating_add(hs_len)
                    .min(MAX_TLS_CLIENT_HELLO_PEEK_BYTES);
                if assembled_payload >= target_hs_bytes {
                    return true;
                }
            }
            pos = rec_end;
        }

        // Complete TLS record boundary reached, but ClientHello expects another 0x16 record!
        false
    }
}

/// Peeks and reassembles an initial TLS `ClientHello` handshake from `client` (starting from any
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
        eprintln!("[proxy-guard] Warning: Failed to restore read timeout after SNI peek: {e}");
    }
    let tail = reassembler.finish();
    if tail.is_empty() && got_eof {
        return None;
    }
    let sni = super::utils::extract_tls_client_hello_sni(&tail);
    Some((tail, sni))
}
