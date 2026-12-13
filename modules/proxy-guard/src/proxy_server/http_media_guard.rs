//! Layer-2 HTTP Response Media Guard, Block Status Detection, and Mock Responses.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`proxy_server`).
//! Inspects upstream HTTP status codes (`407`, `429`, `403`), media MIME headers, and binary
//! magic bytes (MP4, WebM/MKV, FLV, HLS, Ogg, ID3, MPEG-TS, including gzip-compressed payloads)
//! before piping pay-per-GB Residential bytes to the client.

use super::utils::{find_header_end, is_chunked_transfer_encoding};
use crate::domain::FilterDecision;
use crate::mock_factory::MockFactory;
use std::io::{Read, Write};
use std::net::TcpStream;

pub(super) fn send_blocked_response(client: &mut TcpStream, decision: &FilterDecision) {
    if let Some(ref mock) = decision.mock {
        if mock.content_type.starts_with("image/gif") {
            let gif_bytes = MockFactory::TRANSPARENT_GIF_BYTES;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                gif_bytes.len()
            );
            if let Err(e) = client
                .write_all(resp.as_bytes())
                .and_then(|()| client.write_all(gif_bytes))
            {
                eprintln!("[proxy-guard] Warning: Failed to write blocked GIF response: {e}");
            }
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
            if let Err(e) = client.write_all(resp.as_bytes()) {
                eprintln!("[proxy-guard] Warning: Failed to write blocked mock response: {e}");
            }
        }
    } else if let Err(e) = client.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    {
        eprintln!("[proxy-guard] Warning: Failed to write blocked 204 response: {e}");
    }
}

pub(super) fn send_heavy_media_aborted_response(client: &mut TcpStream, reason: &str) {
    let resp = format!(
        "HTTP/1.1 204 No Content\r\nX-Proxy-Guard-Blocked: {reason}\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = client
        .write_all(resp.as_bytes())
        .and_then(|()| client.flush())
    {
        eprintln!("[proxy-guard] Warning: Failed to write media-guard 204 response: {e}");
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_server::http_stream::{
        read_initial_response_headers, DEFAULT_RESI_MAX_PAYLOAD_BYTES,
    };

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
