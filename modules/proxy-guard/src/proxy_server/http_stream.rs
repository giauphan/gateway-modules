//! Streaming I/O, Chunked Framing State Machine, Layer-2 Media Guard, and Mock Responses.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

use super::utils::{find_header_end, is_chunked_transfer_encoding, parse_content_length};
use crate::domain::FilterDecision;
use crate::mock_factory::MockFactory;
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

pub(super) fn send_blocked_response(client: &mut TcpStream, decision: &FilterDecision) {
    if let Some(ref mock) = decision.mock {
        if mock.content_type.starts_with("image/gif") {
            let gif_bytes = MockFactory::TRANSPARENT_GIF_BYTES;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                gif_bytes.len()
            );
            let _ = client.write_all(resp.as_bytes());
            let _ = client.write_all(gif_bytes);
        } else {
            let extra_headers = if mock.body == MockFactory::SERVICE_WORKER_NOOP_STUB_JS {
                "Service-Worker-Allowed: /\r\nCache-Control: no-store\r\n"
            } else {
                ""
            };
            let resp = format!(
                "HTTP/1.1 {} OK\r\nContent-Type: {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                mock.status,
                mock.content_type,
                extra_headers,
                mock.body.len(),
                mock.body
            );
            let _ = client.write_all(resp.as_bytes());
        }
    } else {
        let _ = client.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
    }
}

pub(super) fn send_heavy_media_aborted_response(client: &mut TcpStream, reason: &str) {
    let resp = format!(
        "HTTP/1.1 204 No Content\r\nX-Proxy-Guard-Blocked: {reason}\r\nConnection: close\r\n\r\n"
    );
    let _ = client.write_all(resp.as_bytes());
    let _ = client.flush();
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

fn parse_status_token(chunk: &[u8]) -> Option<&str> {
    let line_end = chunk
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or_else(|| chunk.len().min(128));
    let first_line = std::str::from_utf8(&chunk[..line_end]).ok()?;
    let mut parts = first_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()
}

pub(super) fn is_http_407_prefix(chunk: &[u8]) -> bool {
    parse_status_token(chunk) == Some("407")
}

/// Distinguishes IP rate limits (`429`) from anti-bot/fingerprint blocks (`403`) so HTTP retry
/// logic rotates on `429` but fails fast after 2 consecutive `403`s (`LEAK-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UpstreamBlockStatus {
    RateLimited429,
    Forbidden403,
}

impl UpstreamBlockStatus {
    pub(super) fn code(self) -> u16 {
        match self {
            Self::RateLimited429 => 429,
            Self::Forbidden403 => 403,
        }
    }
}

/// Detects HTTP 429 (IP rate-limit) vs 403 (Forbidden/WAF block) from an upstream HTTP status line.
pub(super) fn detect_http_block_status(chunk: &[u8]) -> Option<UpstreamBlockStatus> {
    match parse_status_token(chunk)? {
        "429" => Some(UpstreamBlockStatus::RateLimited429),
        "403" => Some(UpstreamBlockStatus::Forbidden403),
        _ => None,
    }
}

fn detect_media_magic_bytes(body: &[u8]) -> Option<&'static str> {
    if body.len() >= 8 && matches!(&body[4..8], b"ftyp" | b"moof" | b"styp") {
        return Some("blocked-mp4-magic-bytes");
    }
    if body.starts_with(b"\x1A\x45\xDF\xA3") {
        return Some("blocked-webm-mkv-magic-bytes");
    }
    if body.starts_with(b"FLV\x01") || body.starts_with(b"#EXTM3U") {
        return Some("blocked-stream-magic-bytes");
    }
    if body.starts_with(b"OggS") || body.starts_with(b"ID3") {
        return Some("blocked-audio-magic-bytes");
    }
    if body.len() >= 189 && body[0] == 0x47 && body[188] == 0x47 {
        return Some("blocked-mpegts-magic-bytes");
    }
    None
}

fn sniff_gzip_prefix(body: &[u8]) -> Vec<u8> {
    let mut decoder = flate2::read::GzDecoder::new(body);
    let mut out = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    while out.len() < 256 {
        let remaining = 256 - out.len();
        match decoder.read(&mut tmp[..remaining]) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
        }
    }
    out
}

/// Layer-2 Response Media & Heavy-Payload Guard:
/// Inspects upstream HTTP response headers (`Content-Type`, `Content-Length`, `Content-Range`,
/// `Content-Encoding`) and initial body magic bytes (`ftyp`/`moof`/`styp` ISO-BMFF MP4, WebM/MKV
/// EBML, FLV, `#EXTM3U` HLS, `OggS`, `ID3`, MPEG-TS `0x47`, including gzip-compressed payloads)
/// before piping expensive pay-per-GB Residential bytes to the client.
pub(super) fn detect_heavy_media_http_response(
    initial_chunk: &[u8],
    max_body_bytes: Option<u64>,
) -> Option<&'static str> {
    let hdr_end = find_header_end(initial_chunk).unwrap_or(initial_chunk.len());
    let mut is_gzip = false;
    if let Ok(hdr_str) = std::str::from_utf8(&initial_chunk[..hdr_end]) {
        for line in hdr_str.lines().skip(1) {
            let Some((name, val)) = line.split_once(':') else {
                continue;
            };
            let n_low = name.trim().to_ascii_lowercase();
            let v_low = val.trim().to_ascii_lowercase();
            if n_low == "content-type" {
                let mime = v_low.split(';').next().unwrap_or("").trim();
                if mime.starts_with("video/")
                    || mime.starts_with("audio/")
                    || matches!(
                        mime,
                        "application/mp4"
                            | "application/vnd.apple.mpegurl"
                            | "application/x-mpegurl"
                            | "audio/mpegurl"
                            | "application/dash+xml"
                    )
                {
                    return Some("blocked-video-audio-mime");
                }
            } else if n_low == "content-encoding" {
                if v_low
                    .split(',')
                    .any(|tok| matches!(tok.trim(), "gzip" | "x-gzip"))
                {
                    is_gzip = true;
                }
            } else if let Some(cap) = max_body_bytes {
                if n_low == "content-length" {
                    if let Ok(len) = v_low.parse::<u64>() {
                        if len > cap {
                            return Some("resi-content-length-exceeded");
                        }
                    }
                } else if n_low == "content-range" {
                    // Format: `bytes 0-1048575/52428800`
                    if let Some((_, total_str)) = v_low.rsplit_once('/') {
                        if let Ok(total_len) = total_str.trim().parse::<u64>() {
                            if total_len > cap {
                                return Some("resi-content-range-exceeded");
                            }
                        }
                    }
                }
            }
        }
    }

    // Inspect initial body magic bytes if headers already finished in the first chunk.
    // For Transfer-Encoding: chunked responses, strip the leading `<hex-size>\r\n` line first.
    if hdr_end < initial_chunk.len() {
        let raw_body = &initial_chunk[hdr_end..];
        let body = if is_chunked_transfer_encoding(&initial_chunk[..hdr_end]) {
            raw_body
                .iter()
                .position(|&b| b == b'\n')
                .map(|nl| &raw_body[nl + 1..])
                .unwrap_or(raw_body)
        } else {
            raw_body
        };
        if is_gzip && body.starts_with(b"\x1f\x8b") {
            let decompressed = sniff_gzip_prefix(body);
            if let Some(reason) = detect_media_magic_bytes(&decompressed) {
                return Some(reason);
            }
        } else if let Some(reason) = detect_media_magic_bytes(body) {
            return Some(reason);
        }
    }

    None
}

/// True when `chunk` ends exactly at the header terminator while the response can still carry
/// a body, so media sniffing needs one more upstream read. TCP may split headers and body into
/// separate reads; the magic-byte guard must not depend on both landing in the first chunk.
pub(super) fn needs_first_body_probe(chunk: &[u8], method: &str) -> bool {
    if method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let Some(hdr_end) = find_header_end(chunk) else {
        return false;
    };
    if !matches!(parse_status_token(chunk), Some("200" | "206")) {
        return false;
    }
    let raw_body = &chunk[hdr_end..];
    let effective_body = if is_chunked_transfer_encoding(&chunk[..hdr_end]) {
        raw_body
            .iter()
            .position(|&b| b == b'\n')
            .map_or(&[][..], |nl| &raw_body[nl + 1..])
    } else {
        raw_body
    };
    if !effective_body.is_empty() {
        return false;
    }
    let Ok(hdr_str) = std::str::from_utf8(&chunk[..hdr_end]) else {
        return false;
    };
    for line in hdr_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") && val.trim() == "0" {
                return false;
            }
        }
    }
    true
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunked_mp4_and_hls_magic_bytes_and_empty_reason_probe() {
        let chunked_mp4 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n20\r\n\x00\x00\x00\x18ftypisom";
        assert_eq!(
            detect_heavy_media_http_response(chunked_mp4, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-mp4-magic-bytes")
        );

        let chunked_hls = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n10\r\n#EXTM3U\n#EXT-X";
        assert_eq!(
            detect_heavy_media_http_response(chunked_hls, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-stream-magic-bytes")
        );

        let empty_reason_200 = b"HTTP/1.1 200\r\nContent-Type: application/octet-stream\r\n\r\n";
        assert!(needs_first_body_probe(empty_reason_200, "GET"));
        assert!(!needs_first_body_probe(empty_reason_200, "HEAD"));
    }

    #[test]
    fn test_app_mp4_audio_mpegts_gzip_magic_and_large_header_loop() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Cursor;

        // 1. application/mp4 MIME blocked
        let app_mp4 = b"HTTP/1.1 200 OK\r\nContent-Type: application/mp4\r\n\r\n";
        assert_eq!(
            detect_heavy_media_http_response(app_mp4, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-video-audio-mime")
        );

        // 2. Uncompressed OggS, ID3, MPEG-TS
        let ogg = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nOggS\x00\x02";
        assert_eq!(
            detect_heavy_media_http_response(ogg, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-audio-magic-bytes")
        );
        let id3 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nID3\x03\x00";
        assert_eq!(
            detect_heavy_media_http_response(id3, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-audio-magic-bytes")
        );
        let mut mpegts =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
        let mut ts_body = vec![0u8; 200];
        ts_body[0] = 0x47;
        ts_body[188] = 0x47;
        mpegts.extend_from_slice(&ts_body);
        assert_eq!(
            detect_heavy_media_http_response(&mpegts, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-mpegts-magic-bytes")
        );

        // 3. Gzip-compressed #EXTM3U detected via bounded 256-byte GzDecoder sniff
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:6.0,\nseg0.ts\n")
            .expect("write gzip");
        let gz_hls = enc.finish().expect("finish gzip");
        let mut gz_resp =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: GZip\r\n\r\n"
                .to_vec();
        gz_resp.extend_from_slice(&gz_hls);
        assert_eq!(
            detect_heavy_media_http_response(&gz_resp, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-stream-magic-bytes")
        );

        // 4. Large >4 KiB headers read in full loop up to 16 KiB so Content-Type is not bypassed
        let padding = "x".repeat(5000);
        let large_hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Security-Policy: {padding}\r\nContent-Type: video/mp4\r\n\r\nbody"
        );
        let mut cursor = Cursor::new(large_hdr.as_bytes());
        let initial = read_initial_response_headers(&mut cursor);
        assert!(initial.len() > 5000);
        assert_eq!(
            detect_heavy_media_http_response(&initial, Some(DEFAULT_RESI_MAX_PAYLOAD_BYTES)),
            Some("blocked-video-audio-mime")
        );
    }
}
