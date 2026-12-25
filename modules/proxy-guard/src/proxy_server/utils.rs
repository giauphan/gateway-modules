//! Utility functions for HTTP header inspection, socket dialing, and encoding.
//!
//! Clean Architecture: Infrastructure Adapter Layer.

pub(super) use super::auth_routing::constant_time_eq;
pub use super::auth_routing::{
    extract_proxy_query_from_headers, extract_proxy_query_from_headers_with_password,
    extract_proxy_query_from_socks5_username, verify_proxy_auth_header,
};
use crate::domain::{evict_oldest_by_key, ProxyAuth};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(10);
const DNS_CACHE_MAX_ENTRIES: usize = 1024;

type DnsCacheMap = HashMap<String, (Option<Vec<SocketAddr>>, Instant)>;

fn dns_cache() -> &'static RwLock<DnsCacheMap> {
    static CACHE: OnceLock<RwLock<DnsCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::with_capacity(64)))
}

/// Resolves `host_port` using a fast O(1) numeric IP fast-path, a 60s positive TTL DNS cache,
/// a 10s negative (`NXDOMAIN`) TTL cache, and zero-cliff oldest-25% eviction.
pub fn resolve_cached_addrs(host_port: &str) -> Option<Vec<SocketAddr>> {
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return Some(vec![addr]);
    }
    let key = host_port.to_ascii_lowercase();
    let now = Instant::now();
    if let Ok(cache) = dns_cache().read() {
        if let Some((cached_opt, expires_at)) = cache.get(&key) {
            if now < *expires_at {
                return cached_opt.clone();
            }
        }
    }
    let resolved: Option<Vec<SocketAddr>> = host_port
        .to_socket_addrs()
        .ok()
        .map(Iterator::collect::<Vec<_>>)
        .filter(|v| !v.is_empty());
    let ttl = if resolved.is_some() {
        DNS_CACHE_TTL
    } else {
        DNS_NEGATIVE_CACHE_TTL
    };
    if let Ok(mut cache) = dns_cache().write() {
        if cache.len() >= DNS_CACHE_MAX_ENTRIES && !cache.contains_key(&key) {
            cache.retain(|_, (_, exp)| now < *exp);
            if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                evict_oldest_by_key(&mut cache, DNS_CACHE_MAX_ENTRIES, |_, (_, exp)| *exp);
            }
        }
        cache.insert(key, (resolved.clone(), now + ttl));
    }
    resolved
}

#[inline]
fn ipv4_from_u16_pair(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

fn is_restricted_ipv4_addr(v4: &Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
}

fn is_restricted_ipv6_addr(v6: &Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_restricted_ipv4_addr(&v4);
    }
    let segs = v6.segments();
    // RFC 8215 Local-Use IPv4/IPv6 Translation (`64:ff9b:1::/48`) is never globally reachable.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // RFC 4380 Teredo (`2001:0000::/32`): inspect both Teredo server IPv4 and bitwise-inverted client IPv4.
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let server_v4 = ipv4_from_u16_pair(segs[2], segs[3]);
        let client_v4 = ipv4_from_u16_pair(!segs[6], !segs[7]);
        if is_restricted_ipv4_addr(&server_v4) || is_restricted_ipv4_addr(&client_v4) {
            return true;
        }
    }
    let embedded_v4 = if (segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1))
        || segs[0..6] == [0, 0, 0, 0, 0xffff, 0]
        || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
    {
        Some(ipv4_from_u16_pair(segs[6], segs[7]))
    } else if segs[0] == 0x2002 {
        Some(ipv4_from_u16_pair(segs[1], segs[2]))
    } else {
        None
    };
    if embedded_v4.as_ref().is_some_and(is_restricted_ipv4_addr) {
        return true;
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
}

/// Returns true if an IP address belongs to loopback, private, link-local,
/// cloud instance metadata, carrier-grade NAT, NAT64/6to4/Teredo transition, or multicast ranges (SSRF protection).
pub fn is_private_or_restricted(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_ipv4_addr(v4),
        IpAddr::V6(v6) => is_restricted_ipv6_addr(v6),
    }
}

/// Validates and normalizes an IP or CIDR allowlist entry (IPv4, IPv6, `IPv4/0..=32`, `IPv6/0..=128`).
pub fn parse_and_validate_ip_allowlist_entry(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty IP allowlist entry".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "Invalid IP allowlist entry '{trimmed}': whitespace or control characters are not allowed"
        ));
    }

    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip = ip_part
            .parse::<IpAddr>()
            .map_err(|_| format!("Invalid IP address '{ip_part}' in CIDR '{trimmed}'"))?;
        let prefix = prefix_part
            .parse::<u8>()
            .map_err(|_| format!("Invalid CIDR prefix length '{prefix_part}' in '{trimmed}'"))?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(format!(
                "CIDR prefix length /{prefix} out of range (max /{max_prefix}) in '{trimmed}'"
            ));
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip = trimmed
            .parse::<IpAddr>()
            .map_err(|_| format!("Invalid IP address '{trimmed}'"))?;
        Ok(ip.to_string())
    }
}

fn ip_matches_allowlist_entry(peer_ip: IpAddr, entry: &str) -> bool {
    let normalized_peer = match peer_ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(peer_ip),
        v4 => v4,
    };

    if let Some((ip_part, prefix_part)) = entry.trim().split_once('/') {
        let Ok(net_ip) = ip_part.parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_part.parse::<u8>() else {
            return false;
        };
        match (normalized_peer, net_ip) {
            (IpAddr::V4(peer_v4), IpAddr::V4(net_v4)) if prefix <= 32 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                (u32::from(peer_v4) & mask) == (u32::from(net_v4) & mask)
            }
            (IpAddr::V6(peer_v6), IpAddr::V6(net_v6)) if prefix <= 128 => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                (u128::from(peer_v6) & mask) == (u128::from(net_v6) & mask)
            }
            _ => match (peer_ip, net_ip) {
                (IpAddr::V6(peer_v6), IpAddr::V6(net_v6)) if prefix <= 128 => {
                    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                    (u128::from(peer_v6) & mask) == (u128::from(net_v6) & mask)
                }
                _ => false,
            },
        }
    } else {
        let Ok(allowed_ip) = entry.trim().parse::<IpAddr>() else {
            return false;
        };
        let normalized_allowed = match allowed_ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(allowed_ip),
            v4 => v4,
        };
        normalized_peer == normalized_allowed || peer_ip == allowed_ip
    }
}

/// Returns `true` if `allowlist` is empty or `peer_ip` matches any exact IP or CIDR entry.
/// Handles IPv4-mapped IPv6 (`::ffff:a.b.c.d`) cleanly against IPv4 rules.
pub fn is_client_ip_allowed(peer_ip: IpAddr, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    allowlist
        .iter()
        .any(|entry| ip_matches_allowlist_entry(peer_ip, entry))
}

pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some(i + 2);
        }
    }
    None
}

pub fn extract_host_port(url_or_addr: &str, default_port: u16) -> String {
    let clean = if let Some(idx) = url_or_addr.find("://") {
        &url_or_addr[idx + 3..]
    } else {
        url_or_addr
    };

    let authority = clean.split(['/', '?', '#']).next().unwrap_or(clean);
    let host_part = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);

    if host_part.starts_with('[') {
        if let Some(close_idx) = host_part.find(']') {
            let after_bracket = &host_part[close_idx + 1..];
            if after_bracket.starts_with(':') {
                return host_part.to_string();
            }
            return format!("{}:{default_port}", &host_part[..=close_idx]);
        }
        return host_part.to_string();
    }

    if host_part.contains(':') {
        host_part.to_string()
    } else {
        format!("{host_part}:{default_port}")
    }
}

/// Splits a `host:port` (including bracketed IPv6 `[::1]:443`) into `(host, port)`.
/// Brackets around IPv6 addresses are stripped from `host` for SOCKS5/socket APIs.
pub fn split_host_port(host_port: &str, default_port: u16) -> (&str, u16) {
    if host_port.starts_with('[') {
        if let Some(close_idx) = host_port.find(']') {
            let host = &host_port[1..close_idx];
            let port = host_port[close_idx + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host, port);
        }
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (host, port);
        }
    }
    (host_port, default_port)
}

pub fn extract_host_from_headers(header_bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(header_bytes).ok()?;
    for line in s.lines() {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

fn parse_strict_content_length_tokens(
    val: &str,
    seen: &mut Option<usize>,
) -> Result<(), &'static str> {
    let mut any_token = false;
    for tok in val.split(',') {
        let t = tok.trim();
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid-content-length");
        }
        let parsed = t.parse::<usize>().map_err(|_| "invalid-content-length")?;
        any_token = true;
        match *seen {
            None => *seen = Some(parsed),
            Some(prev) if prev != parsed => return Err("conflicting-content-length"),
            Some(_) => {}
        }
    }
    if any_token {
        Ok(())
    } else {
        Err("invalid-content-length")
    }
}

/// Validates HTTP/1.1 request framing headers per RFC 9112 §5.1, §6.1, and §6.3.
/// Rejects `CL.TE` / `TE.CL` dual framing, conflicting duplicate `Content-Length`,
/// `obs-fold` continuation lines, and field-name whitespace before `:`.
pub fn has_ambiguous_http_framing(header_bytes: &[u8]) -> Option<&'static str> {
    let Ok(s) = std::str::from_utf8(header_bytes) else {
        return Some("invalid-header-encoding");
    };
    let mut lines = s.lines();
    let _request_line = lines.next()?;
    let mut has_transfer_encoding = false;
    let mut seen_content_length: Option<usize> = None;

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            return Some("obs-fold-header-rejected");
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Some("invalid-header-name-whitespace");
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if val.trim().is_empty() {
                return Some("empty-transfer-encoding");
            }
            has_transfer_encoding = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if let Err(reason) = parse_strict_content_length_tokens(val, &mut seen_content_length) {
                return Some(reason);
            }
        }
    }
    (has_transfer_encoding && seen_content_length.is_some()).then_some("ambiguous-cl-te-framing")
}

pub fn parse_content_length(header_bytes: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(header_bytes).ok()?;
    for line in s.lines() {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                return val.trim().parse::<usize>().ok();
            }
        }
    }
    None
}

pub fn is_chunked_transfer_encoding(header_bytes: &[u8]) -> bool {
    let s = match std::str::from_utf8(header_bytes) {
        Ok(v) => v,
        Err(_) => return false,
    };
    for line in s.lines() {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                return true;
            }
        }
    }
    false
}

/// Connects to a user-configured upstream proxy socket with a fast `4s` handshake timeout
/// so dead upstream proxies fail over quickly without stalling clients for 15–75 seconds.
pub fn try_connect_socket(host_port: &str) -> Option<TcpStream> {
    let addrs = resolve_cached_addrs(host_port)?;
    for addr in &addrs {
        if let Ok(stream) = TcpStream::connect_timeout(addr, Duration::from_secs(4)) {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));
            return Some(stream);
        }
    }
    None
}

/// Connects direct to an outbound destination target with strict SSRF filtering.
/// Fails closed if the destination IP is in private, loopback, or metadata ranges.
pub fn try_connect_target_socket(host_port: &str) -> Option<TcpStream> {
    let addrs = resolve_cached_addrs(host_port)?;
    for addr in &addrs {
        if is_private_or_restricted(&addr.ip()) {
            eprintln!(
                "[proxy-guard] SSRF blocked direct connection to restricted IP: {}",
                addr.ip()
            );
            continue;
        }
        if let Ok(stream) = TcpStream::connect_timeout(addr, Duration::from_secs(15)) {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
            return Some(stream);
        }
    }
    None
}

pub fn base64_encode(input: &[u8]) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(CHARSET[(b0 >> 2) as usize] as char);
        out.push(CHARSET[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(CHARSET[(((b1 & 15) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(CHARSET[(b2 & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes a standard RFC 4648 Base64 string without panicking.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(4) {
        return None;
    }

    let decode_val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let chunks = cleaned.as_chunks::<4>().0;
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = decode_val(chunk[0])?;
        let b = decode_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
        } else {
            let c = decode_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] == b'=' {
                if !is_last {
                    return None;
                }
            } else {
                let d = decode_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// Pre-warms RFC 1928 SOCKS5 method negotiation (`[0x05, 0x01, 0x02/0x00]`) on a fresh TCP socket
/// so `UpstreamPrewarmPool` saves 2 full RTTs while deferring per-session RFC 1929 credentials.
pub fn prewarm_socks5_greeting(
    mut stream: TcpStream,
    requires_auth: bool,
) -> Result<TcpStream, String> {
    let expected = if requires_auth { 0x02u8 } else { 0x00u8 };
    let greet = [0x05, 0x01, expected];
    stream
        .write_all(&greet)
        .map_err(|e| format!("SOCKS5 prewarm greeting write failed: {e}"))?;
    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .map_err(|e| format!("SOCKS5 prewarm greeting read failed: {e}"))?;
    if method_resp[0] != 0x05 || method_resp[1] != expected {
        return Err(format!(
            "SOCKS5 prewarm unexpected method reply: [{:#04x}, {:#04x}]",
            method_resp[0], method_resp[1]
        ));
    }
    Ok(stream)
}

/// Performs RFC 1928 / RFC 1929 SOCKS5 client handshake and establishes CONNECT tunnel.
/// Returns `Ok(stream)` on success, or `Err((is_auth_error, reason))` on failure.
pub fn perform_socks5_connect_detailed(
    stream: TcpStream,
    target_host: &str,
    target_port: u16,
    auth: Option<&ProxyAuth>,
) -> Result<TcpStream, (bool, String)> {
    perform_socks5_connect_with_greeting(stream, target_host, target_port, auth, false)
}

/// Variant of `perform_socks5_connect_detailed` supporting pre-greeted `UpstreamPrewarmPool` sockets.
pub fn perform_socks5_connect_with_greeting(
    mut stream: TcpStream,
    target_host: &str,
    target_port: u16,
    auth: Option<&ProxyAuth>,
    already_greeted: bool,
) -> Result<TcpStream, (bool, String)> {
    let method_resp = if already_greeted {
        [0x05, if auth.is_some() { 0x02 } else { 0x00 }]
    } else {
        let greet = if auth.is_some() {
            &[0x05, 0x02, 0x00, 0x02][..]
        } else {
            &[0x05, 0x01, 0x00][..]
        };
        stream
            .write_all(greet)
            .map_err(|e| (false, format!("SOCKS5 greeting write failed: {e}")))?;

        let mut resp = [0u8; 2];
        stream
            .read_exact(&mut resp)
            .map_err(|e| (false, format!("SOCKS5 method negotiation read failed: {e}")))?;
        if resp[0] != 0x05 {
            return Err((false, format!("Invalid SOCKS5 version byte: {}", resp[0])));
        }
        resp
    };

    // 2. Authentication if required
    if method_resp[1] == 0x02 {
        let a = auth.ok_or_else(|| {
            (
                true,
                "SOCKS5 proxy requires username/password authentication".to_string(),
            )
        })?;
        let u_bytes = a.username.as_bytes();
        let p_bytes = a.password.as_bytes();
        if u_bytes.len() > 255 || p_bytes.len() > 255 {
            return Err((
                true,
                "SOCKS5 username or password exceeds 255 bytes".to_string(),
            ));
        }
        let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
        auth_req.push(0x01);
        auth_req.push(u_bytes.len() as u8);
        auth_req.extend_from_slice(u_bytes);
        auth_req.push(p_bytes.len() as u8);
        auth_req.extend_from_slice(p_bytes);
        stream
            .write_all(&auth_req)
            .map_err(|e| (false, format!("SOCKS5 auth write failed: {e}")))?;

        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .map_err(|e| (false, format!("SOCKS5 auth response read failed: {e}")))?;
        if auth_resp[1] != 0x00 {
            return Err((
                true,
                "SOCKS5 username/password authentication failed".to_string(),
            ));
        }
    } else if method_resp[1] == 0xFF {
        return Err((
            auth.is_some(),
            "SOCKS5 proxy rejected all offered authentication methods".to_string(),
        ));
    } else if method_resp[1] != 0x00 {
        return Err((
            false,
            format!("Unsupported SOCKS5 auth method: {}", method_resp[1]),
        ));
    }

    // 3. Send CONNECT command
    let h_bytes = target_host.as_bytes();
    if h_bytes.len() > 255 {
        return Err((false, "Target hostname exceeds 255 bytes".to_string()));
    }
    let mut connect_cmd = Vec::with_capacity(7 + h_bytes.len());
    connect_cmd.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, h_bytes.len() as u8]);
    connect_cmd.extend_from_slice(h_bytes);
    connect_cmd.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&connect_cmd)
        .map_err(|e| (false, format!("SOCKS5 CONNECT write failed: {e}")))?;

    // 4. Read reply header [VER, REP, RSV, ATYP]
    let mut rep_hdr = [0u8; 4];
    stream
        .read_exact(&mut rep_hdr)
        .map_err(|e| (false, format!("SOCKS5 CONNECT reply read failed: {e}")))?;
    if rep_hdr[0] != 0x05 {
        return Err((
            false,
            format!("Invalid SOCKS5 reply version: {}", rep_hdr[0]),
        ));
    }
    if rep_hdr[1] != 0x00 {
        return Err((
            false,
            format!("SOCKS5 CONNECT failed with reply code {}", rep_hdr[1]),
        ));
    }

    // Discard bind address and port
    match rep_hdr[3] {
        0x01 => {
            let mut addr = [0u8; 4 + 2];
            stream
                .read_exact(&mut addr)
                .map_err(|e| (false, format!("SOCKS5 IPv4 bind read failed: {e}")))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| (false, format!("SOCKS5 domain bind length read failed: {e}")))?;
            let mut addr = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut addr)
                .map_err(|e| (false, format!("SOCKS5 domain bind read failed: {e}")))?;
        }
        0x04 => {
            let mut addr = [0u8; 16 + 2];
            stream
                .read_exact(&mut addr)
                .map_err(|e| (false, format!("SOCKS5 IPv6 bind read failed: {e}")))?;
        }
        other => return Err((false, format!("Invalid SOCKS5 reply ATYP: {other}"))),
    }

    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    Ok(stream)
}

/// Performs RFC 1928 / RFC 1929 SOCKS5 client handshake and establishes CONNECT tunnel.
pub fn perform_socks5_connect(
    stream: TcpStream,
    target_host: &str,
    target_port: u16,
    auth: Option<&ProxyAuth>,
) -> Option<TcpStream> {
    perform_socks5_connect_detailed(stream, target_host, target_port, auth).ok()
}

/// Zero-MITM TLS `ClientHello` SNI extractor: parses the unencrypted `server_name` extension
/// from initial client bytes (e.g. when a client tunnels to a raw IP literal on SOCKS5/CONNECT)
/// without terminating TLS or altering JA3/JA4 fingerprints.
pub fn extract_tls_client_hello_sni(raw_buf: &[u8]) -> Option<String> {
    let coalesced = super::sni_peek::coalesce_multi_record_client_hello(raw_buf);
    let buf: &[u8] = coalesced.as_ref();
    // TLS Record header: ContentType=22 (Handshake), Version=0x0301..0x0304, Length (2 bytes)
    if buf.len() < 44 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let end = buf.len().min(5usize.saturating_add(rec_len));
    // HandshakeType=1 (ClientHello) at buf[5], 3-byte length at buf[6..9], 2-byte version at buf[9..11], 32-byte random at buf[11..43]
    if end < 44 || buf[5] != 0x01 {
        return None;
    }
    let mut pos = 43usize;
    let sid_len = usize::from(*buf.get(pos)?);
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > end {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    pos = pos.checked_add(2 + cs_len)?;
    let comp_len = usize::from(*buf.get(pos)?);
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > end {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    pos += 2;
    let ext_end = end.min(pos.saturating_add(ext_total));
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // ServerNameList length (2 bytes), NameType=0 (1 byte), HostName length (2 bytes)
            let name_type = buf[pos + 2];
            let name_len = usize::from(u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]));
            if name_type == 0 && 5 + name_len <= ext_len {
                let raw_name = std::str::from_utf8(&buf[pos + 5..pos + 5 + name_len]).ok()?;
                let clean = raw_name.trim().trim_end_matches('.').to_ascii_lowercase();
                if is_valid_sni_hostname(&clean) {
                    return Some(clean);
                }
            }
        }
        pos += ext_len;
    }
    None
}

/// Validates that a normalized lowercase TLS SNI `server_name` conforms strictly to RFC 6066 §3
/// public DNS hostname syntax (preventing `:port` / `@` / `/` parser differentials, IP literals,
/// and `.local` / `localhost` destination-hijack payloads).
pub fn is_valid_sni_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || !name.contains('.') {
        return false;
    }
    if name == "localhost"
        || name.ends_with(".localhost")
        || name.ends_with(".local")
        || name.ends_with(".internal")
        || name.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    let mut last_label = "";
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    last_label.bytes().any(|b| b.is_ascii_lowercase())
}
