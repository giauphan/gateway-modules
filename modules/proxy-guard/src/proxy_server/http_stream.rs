//! Streaming I/O and Mock Response Helpers for Plain HTTP Interception.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

use super::utils::{is_chunked_transfer_encoding, parse_content_length};
use crate::domain::FilterDecision;
use crate::mock_factory::MockFactory;
use std::io::{Read, Write};
use std::net::TcpStream;

const HTTP_STREAM_BUF_SIZE: usize = 32 * 1024;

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
            let resp = format!(
                "HTTP/1.1 {} OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                mock.status,
                mock.content_type,
                mock.body.len(),
                mock.body
            );
            let _ = client.write_all(resp.as_bytes());
        }
    } else {
        let _ = client.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
    }
}

fn ends_with_chunk_terminator(tail: &[u8], len: usize) -> bool {
    len >= 5 && &tail[len - 5..len] == b"0\r\n\r\n"
}

fn forward_chunked_body<W: Write>(
    client: &mut TcpStream,
    upstream: &mut W,
    body_prefix: &[u8],
) -> Result<(), ()> {
    let mut tail = [0u8; 4];
    let mut tail_len = 0usize;

    let check_and_advance = |slice: &[u8], tail: &mut [u8; 4], tail_len: &mut usize| -> bool {
        let mut combined = [0u8; 4 + 4096];
        let mut idx = 0;
        if *tail_len > 0 {
            combined[..*tail_len].copy_from_slice(&tail[..*tail_len]);
            idx = *tail_len;
        }
        for chunk in slice.chunks(4096) {
            let total = idx + chunk.len();
            combined[idx..total].copy_from_slice(chunk);
            if combined[..total].windows(5).any(|w| w == b"0\r\n\r\n") {
                return true;
            }
            let keep = total.min(4);
            tail[..keep].copy_from_slice(&combined[total - keep..total]);
            *tail_len = keep;
            combined[..keep].copy_from_slice(&tail[..keep]);
            idx = keep;
        }
        ends_with_chunk_terminator(&combined, idx)
    };

    if check_and_advance(body_prefix, &mut tail, &mut tail_len) {
        return Ok(());
    }

    let mut chunk_buf = [0u8; 4096];
    loop {
        match client.read(&mut chunk_buf) {
            Ok(0) => break,
            Err(_) => return Err(()),
            Ok(n) => {
                if upstream.write_all(&chunk_buf[..n]).is_err() {
                    return Err(());
                }
                if check_and_advance(&chunk_buf[..n], &mut tail, &mut tail_len) {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn forward_content_length_body<W: Write>(
    client: &mut TcpStream,
    upstream: &mut W,
    remaining_bytes: usize,
) -> Result<(), ()> {
    let mut remaining = remaining_bytes;
    let mut buf = [0u8; HTTP_STREAM_BUF_SIZE];
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        match client.read(&mut buf[..to_read]) {
            Ok(0) | Err(_) => return Err(()),
            Ok(n) => {
                if upstream.write_all(&buf[..n]).is_err() {
                    return Err(());
                }
                remaining -= n;
            }
        }
    }
    Ok(())
}

pub(super) fn forward_request_body<W: Write>(
    client: &mut TcpStream,
    upstream: &mut W,
    header_bytes: &[u8],
    body_prefix: &[u8],
) -> Result<(), ()> {
    if !body_prefix.is_empty() && upstream.write_all(body_prefix).is_err() {
        return Err(());
    }

    let content_len = parse_content_length(header_bytes).unwrap_or(0);
    if is_chunked_transfer_encoding(header_bytes) {
        forward_chunked_body(client, upstream, body_prefix)
    } else if body_prefix.len() < content_len {
        forward_content_length_body(client, upstream, content_len - body_prefix.len())
    } else {
        Ok(())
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

/// Detects HTTP 429 (Too Many Requests) or 403 (Forbidden) anti-bot/rate-limit responses
/// from the initial status line of an upstream HTTP response chunk.
pub(super) fn detect_http_rate_limit_status(chunk: &[u8]) -> Option<u16> {
    match parse_status_token(chunk)? {
        "429" => Some(429),
        "403" => Some(403),
        _ => None,
    }
}

pub(super) fn pipe_response_with_prefix<R: Read>(
    initial_chunk: &[u8],
    upstream: &mut R,
    client: &mut TcpStream,
    max_capture_bytes: usize,
) -> (u64, Option<Vec<u8>>, bool) {
    let mut resp_buf = [0u8; HTTP_STREAM_BUF_SIZE];
    let mut total_rx = 0u64;
    let mut saw_407 = false;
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
        if let Some(ref mut buf) = captured {
            if initial_chunk.len() <= max_capture_bytes {
                buf.extend_from_slice(initial_chunk);
            } else {
                captured = None;
            }
        }
        if client.write_all(initial_chunk).is_err() {
            let _ = client.flush();
            return (total_rx, None, saw_407);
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
    (total_rx, captured, saw_407)
}

pub(super) fn read_bounded_response<R: Read>(
    upstream: &mut R,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; HTTP_STREAM_BUF_SIZE];
    loop {
        match upstream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return None,
        }
    }
    Some(buf)
}
