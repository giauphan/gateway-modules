//! HTTP Streaming I/O, Chunked Framing State Machine, and Residential Quotas.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

pub(super) use super::http_media_guard::{
    detect_heavy_media_http_response, detect_http_block_status, is_http_407_prefix,
    needs_first_body_probe, send_blocked_response, send_heavy_media_aborted_response,
    UpstreamBlockStatus,
};
use super::utils::{find_header_end, is_chunked_transfer_encoding, parse_content_length};
use crate::service::SlidingQuotaBucket;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

const HTTP_STREAM_BUF_SIZE: usize = 32 * 1024;

/// Default maximum HTTP/CONNECT response payload allowed on pay-per-GB Residential pools (`4 MiB`).
pub(super) const DEFAULT_RESI_MAX_PAYLOAD_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum initial HTTP response header bytes read in a loop before Layer-2 inspection (`16 KiB`).
pub(super) const MAX_INITIAL_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

pub(super) enum RequestBodyForwardError {
    Io,
    BodyCapExceeded(u64),
}

pub(super) struct ResiQuotas {
    session: Option<Arc<SlidingQuotaBucket>>,
    ip: Option<Arc<SlidingQuotaBucket>>,
}

impl ResiQuotas {
    pub(super) fn new(
        session: Option<Arc<SlidingQuotaBucket>>,
        ip: Option<Arc<SlidingQuotaBucket>>,
    ) -> Self {
        Self { session, ip }
    }

    pub(super) fn deduct(&self, bytes: u64) {
        if let Some(ref q) = self.session {
            q.deduct(bytes);
        }
        if let Some(ref q) = self.ip {
            let aliased = self.session.as_ref().is_some_and(|sq| Arc::ptr_eq(sq, q));
            if !aliased {
                q.deduct(bytes);
            }
        }
    }

    pub(super) fn try_deduct_live(&self, delta: u64) -> bool {
        super::upstream_stream::deduct_quota_buckets(self.session.as_ref(), self.ip.as_ref(), delta)
            .is_ok()
    }

    pub(super) fn check_pre_forward(
        &self,
        header_bytes: &[u8],
        body_prefix: &[u8],
        max_body_bytes: u64,
    ) -> Option<&'static str> {
        if self.session.as_ref().is_some_and(|q| q.remaining() == 0) {
            return Some("resi-session-quota-exhausted");
        }
        if self.ip.as_ref().is_some_and(|q| q.remaining() == 0) {
            return Some("resi-ip-quota-exhausted");
        }
        let declared_len = parse_content_length(header_bytes).unwrap_or(0) as u64;
        if declared_len > max_body_bytes || (body_prefix.len() as u64) > max_body_bytes {
            return Some("resi-request-body-exceeded");
        }
        None
    }

    pub(super) fn effective_pipe_cap(
        &self,
        max_resi_rx: Option<u64>,
        bytes_tx: u64,
    ) -> Option<u64> {
        let mut cap = max_resi_rx?;
        if let Some(ref q) = self.session {
            cap = cap.min(q.remaining().saturating_sub(bytes_tx));
        }
        if let Some(ref q) = self.ip {
            cap = cap.min(q.remaining().saturating_sub(bytes_tx));
        }
        Some(cap)
    }
}

/// Reads initial upstream HTTP response bytes in a loop up to 16 KiB until the header
/// terminator (`\r\n\r\n` or `\n\n`) is found (or EOF / I/O error).
pub(super) fn read_initial_response_headers<R: Read>(upstream: &mut R) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    while buf.len() < MAX_INITIAL_RESPONSE_HEADER_BYTES {
        let to_read = (MAX_INITIAL_RESPONSE_HEADER_BYTES - buf.len()).min(chunk.len());
        match upstream.read(&mut chunk[..to_read]) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if find_header_end(&buf).is_some() {
                    break;
                }
            }
        }
    }
    buf
}

pub(super) enum BoundedResponseRead {
    Complete(Vec<u8>),
    Overflow(Vec<u8>),
    IoError,
}

/// RFC 9112 §7.1 compliant incremental chunked-transfer framing tracker.
/// Prevents false early termination when a chunk length ending in `0` (`1000\r\n`) has a payload
/// starting with `\r\n`, and properly consumes optional trailing headers (`0\r\nTrailer: v\r\n\r\n`).
enum ChunkFrameState {
    ReadingSizeLine,
    ReadingData { remaining: usize },
    ReadingDataCr,
    ReadingDataLf,
    ReadingTrailers,
    Done,
}

struct ChunkedBodyTracker {
    state: ChunkFrameState,
    line_buf: Vec<u8>,
}

impl ChunkedBodyTracker {
    fn new() -> Self {
        Self {
            state: ChunkFrameState::ReadingSizeLine,
            line_buf: Vec::with_capacity(64),
        }
    }

    fn feed(&mut self, mut slice: &[u8]) -> Result<bool, ()> {
        while !slice.is_empty() {
            match self.state {
                ChunkFrameState::Done => return Ok(true),
                ChunkFrameState::ReadingData { remaining } => {
                    let take = remaining.min(slice.len());
                    slice = &slice[take..];
                    let left = remaining - take;
                    if left == 0 {
                        self.state = ChunkFrameState::ReadingDataCr;
                    } else {
                        self.state = ChunkFrameState::ReadingData { remaining: left };
                    }
                }
                ChunkFrameState::ReadingDataCr => {
                    if slice[0] == b'\r' {
                        slice = &slice[1..];
                        self.state = ChunkFrameState::ReadingDataLf;
                    } else if slice[0] == b'\n' {
                        slice = &slice[1..];
                        self.state = ChunkFrameState::ReadingSizeLine;
                    } else {
                        return Err(());
                    }
                }
                ChunkFrameState::ReadingDataLf => {
                    if slice[0] != b'\n' {
                        return Err(());
                    }
                    slice = &slice[1..];
                    self.state = ChunkFrameState::ReadingSizeLine;
                }
                ChunkFrameState::ReadingSizeLine => {
                    if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                        if self.line_buf.len().saturating_add(nl_pos) > 4096 {
                            return Err(());
                        }
                        self.line_buf.extend_from_slice(&slice[..nl_pos]);
                        slice = &slice[nl_pos + 1..];
                        let line_str = std::str::from_utf8(&self.line_buf).map_err(|_| ())?;
                        let size_hex = line_str
                            .trim_end_matches('\r')
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim();
                        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;
                        self.line_buf.clear();
                        if chunk_size == 0 {
                            self.state = ChunkFrameState::ReadingTrailers;
                        } else {
                            self.state = ChunkFrameState::ReadingData {
                                remaining: chunk_size,
                            };
                        }
                    } else {
                        if self.line_buf.len().saturating_add(slice.len()) > 4096 {
                            return Err(());
                        }
                        self.line_buf.extend_from_slice(slice);
                        break;
                    }
                }
                ChunkFrameState::ReadingTrailers => {
                    if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                        if self.line_buf.len().saturating_add(nl_pos) > 16384 {
                            return Err(());
                        }
                        self.line_buf.extend_from_slice(&slice[..nl_pos]);
                        slice = &slice[nl_pos + 1..];
                        let is_empty_line = self.line_buf.is_empty()
                            || (self.line_buf.len() == 1 && self.line_buf[0] == b'\r');
                        self.line_buf.clear();
                        if is_empty_line {
                            self.state = ChunkFrameState::Done;
                            return Ok(true);
                        }
                    } else {
                        if self.line_buf.len().saturating_add(slice.len()) > 16384 {
                            return Err(());
                        }
                        self.line_buf.extend_from_slice(slice);
                        break;
                    }
                }
            }
        }
        Ok(matches!(self.state, ChunkFrameState::Done))
    }
}

pub(super) fn is_chunked_body_complete(body: &[u8]) -> bool {
    let mut tracker = ChunkedBodyTracker::new();
    matches!(tracker.feed(body), Ok(true))
}

fn forward_chunked_body<W: Write>(
    client: &mut TcpStream,
    upstream: &mut W,
    body_prefix: &[u8],
    max_body_bytes: Option<u64>,
) -> Result<u64, RequestBodyForwardError> {
    let mut tracker = ChunkedBodyTracker::new();
    let mut streamed = body_prefix.len() as u64;
    if tracker
        .feed(body_prefix)
        .map_err(|()| RequestBodyForwardError::Io)?
    {
        return Ok(streamed);
    }

    let mut chunk_buf = [0u8; 8192];
    loop {
        match client.read(&mut chunk_buf) {
            Ok(0) => break,
            Err(_) => return Err(RequestBodyForwardError::Io),
            Ok(n) => {
                let next_total = streamed.saturating_add(n as u64);
                if max_body_bytes.is_some_and(|cap| next_total > cap) {
                    return Err(RequestBodyForwardError::BodyCapExceeded(streamed));
                }
                if upstream.write_all(&chunk_buf[..n]).is_err() {
                    return Err(RequestBodyForwardError::Io);
                }
                streamed = next_total;
                if tracker
                    .feed(&chunk_buf[..n])
                    .map_err(|()| RequestBodyForwardError::Io)?
                {
                    break;
                }
            }
        }
    }
    Ok(streamed)
}

fn forward_content_length_body<W: Write>(
    client: &mut TcpStream,
    upstream: &mut W,
    prefix_len: usize,
    remaining_bytes: usize,
    max_body_bytes: Option<u64>,
) -> Result<u64, RequestBodyForwardError> {
    let mut remaining = remaining_bytes;
    let mut total = prefix_len as u64;
    let mut buf = [0u8; HTTP_STREAM_BUF_SIZE];
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        match client.read(&mut buf[..to_read]) {
            Ok(0) | Err(_) => return Err(RequestBodyForwardError::Io),
            Ok(n) => {
                let next_total = total.saturating_add(n as u64);
                if max_body_bytes.is_some_and(|cap| next_total > cap) {
                    return Err(RequestBodyForwardError::BodyCapExceeded(total));
                }
                if upstream.write_all(&buf[..n]).is_err() {
                    return Err(RequestBodyForwardError::Io);
                }
                total = next_total;
                remaining -= n;
            }
        }
    }
    Ok(total)
}

/// Forwards the HTTP request body (buffered prefix + remaining socket stream) and returns
/// the exact total body bytes transmitted to upstream.
pub(super) fn forward_request_body<W: Write>(
    client: &mut TcpStream,
    upstream: &mut W,
    header_bytes: &[u8],
    body_prefix: &[u8],
    max_body_bytes: Option<u64>,
) -> Result<u64, RequestBodyForwardError> {
    let prefix_len = body_prefix.len() as u64;
    if max_body_bytes.is_some_and(|cap| prefix_len > cap) {
        return Err(RequestBodyForwardError::BodyCapExceeded(0));
    }
    if !body_prefix.is_empty() && upstream.write_all(body_prefix).is_err() {
        return Err(RequestBodyForwardError::Io);
    }

    let content_len = parse_content_length(header_bytes).unwrap_or(0);
    if is_chunked_transfer_encoding(header_bytes) {
        forward_chunked_body(client, upstream, body_prefix, max_body_bytes)
    } else if body_prefix.len() < content_len {
        forward_content_length_body(
            client,
            upstream,
            body_prefix.len(),
            content_len - body_prefix.len(),
            max_body_bytes,
        )
    } else {
        Ok(prefix_len)
    }
}

/// Pipes upstream HTTP response bytes to the client with optional cache capture and
/// optional `max_rx_bytes` circuit breaker (returns `(total_rx, captured_opt, saw_407, abort_reason)`).
pub(super) fn pipe_response_with_prefix<R: Read>(
    initial_chunk: &[u8],
    upstream: &mut R,
    client: &mut TcpStream,
    max_capture_bytes: usize,
    max_rx_bytes: Option<u64>,
    live_quotas: Option<&ResiQuotas>,
) -> (u64, Option<Vec<u8>>, bool, Option<&'static str>) {
    let mut resp_buf = [0u8; HTTP_STREAM_BUF_SIZE];
    let mut total_rx = 0u64;
    let mut saw_407 = false;
    let mut abort_reason: Option<&'static str> = None;
    let mut captured = if max_capture_bytes > 0 {
        Some(Vec::with_capacity(max_capture_bytes.min(65536)))
    } else {
        None
    };

    if !initial_chunk.is_empty() {
        if is_http_407_prefix(initial_chunk) {
            saw_407 = true;
        }
        total_rx = initial_chunk.len() as u64;
        let cap_exceeded = max_rx_bytes.is_some_and(|cap| total_rx > cap);
        let quota_exceeded =
            !cap_exceeded && live_quotas.is_some_and(|q| !q.try_deduct_live(total_rx));
        if cap_exceeded || quota_exceeded {
            let reason = if quota_exceeded {
                "resi-session-quota-exhausted"
            } else {
                "resi-response-cap-exceeded"
            };
            return (total_rx, None, saw_407, Some(reason));
        }
        if let Some(ref mut buf) = captured {
            if initial_chunk.len() <= max_capture_bytes {
                buf.extend_from_slice(initial_chunk);
            } else {
                captured = None;
            }
        }
        if client.write_all(initial_chunk).is_err() {
            let _ = client.flush();
            return (total_rx, None, saw_407, None);
        }
    }

    loop {
        match upstream.read(&mut resp_buf) {
            Ok(0) => break,
            Ok(n) => {
                if total_rx == 0 && is_http_407_prefix(&resp_buf[..n]) {
                    saw_407 = true;
                }
                total_rx = total_rx.saturating_add(n as u64);
                let cap_exceeded = max_rx_bytes.is_some_and(|cap| total_rx > cap);
                let quota_exceeded =
                    !cap_exceeded && live_quotas.is_some_and(|q| !q.try_deduct_live(n as u64));
                if cap_exceeded || quota_exceeded {
                    captured = None;
                    abort_reason = Some(if quota_exceeded {
                        "resi-session-quota-exhausted"
                    } else {
                        "resi-response-cap-exceeded"
                    });
                    break;
                }
                if let Some(ref mut buf) = captured {
                    if buf.len().saturating_add(n) <= max_capture_bytes {
                        buf.extend_from_slice(&resp_buf[..n]);
                    } else {
                        captured = None;
                    }
                }
                if client.write_all(&resp_buf[..n]).is_err() {
                    captured = None;
                    break;
                }
            }
            Err(_) => {
                captured = None;
                break;
            }
        }
    }
    let _ = client.flush();
    (total_rx, captured, saw_407, abort_reason)
}

pub(super) fn read_bounded_response<R: Read>(
    upstream: &mut R,
    max_bytes: usize,
) -> BoundedResponseRead {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; HTTP_STREAM_BUF_SIZE];
    loop {
        match upstream.read(&mut chunk) {
            Ok(0) => return BoundedResponseRead::Complete(buf),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > max_bytes {
                    return BoundedResponseRead::Overflow(buf);
                }
            }
            Err(_) => {
                return if buf.is_empty() {
                    BoundedResponseRead::IoError
                } else {
                    BoundedResponseRead::Complete(buf)
                };
            }
        }
    }
}
