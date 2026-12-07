//! Utility functions for HTTP header inspection, socket dialing, and encoding.
//!
//! Clean Architecture: Infrastructure Adapter Layer.

use crate::domain::{ProxyAuth, ProxyRotationStrategy, ProxySelectionQuery};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_CACHE_MAX_ENTRIES: usize = 512;

type DnsCacheMap = HashMap<String, (Vec<SocketAddr>, Instant)>;

fn dns_cache() -> &'static RwLock<DnsCacheMap> {
    static CACHE: OnceLock<RwLock<DnsCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::with_capacity(64)))
}

/// Resolves `host_port` using a fast O(1) numeric IP fast-path and a 60s bounded TTL DNS cache
/// to avoid blocking `getaddrinfo()` calls on every CONNECT / HTTP request.
pub fn resolve_cached_addrs(host_port: &str) -> Option<Vec<SocketAddr>> {
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return Some(vec![addr]);
    }
    let key = host_port.to_ascii_lowercase();
    let now = Instant::now();
    if let Ok(cache) = dns_cache().read() {
        if let Some((addrs, expires_at)) = cache.get(&key) {
            if now < *expires_at {
                return Some(addrs.clone());
            }
        }
    }
    let addrs: Vec<SocketAddr> = host_port.to_socket_addrs().ok()?.collect();
    if addrs.is_empty() {
        return None;
    }
    if let Ok(mut cache) = dns_cache().write() {
        if cache.len() >= DNS_CACHE_MAX_ENTRIES {
            cache.retain(|_, (_, exp)| now < *exp);
            if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (addrs.clone(), now + DNS_CACHE_TTL));
    }
    Some(addrs)
}

/// Returns true if an IP address belongs to loopback, private, link-local,
/// cloud instance metadata, carrier-grade NAT, or multicast ranges (SSRF protection).
pub fn is_private_or_restricted(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || octets[0] == 0
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64) // 100.64.0.0/10 (CG-NAT)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_restricted(&IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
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

pub fn extract_proxy_query_from_headers(header_str: &str) -> ProxySelectionQuery {
    let mut query = ProxySelectionQuery::default();
    let mut auth_session: Option<String> = None;
    let mut auth_pool: Option<String> = None;
    let mut header_session: Option<String> = None;
    let mut header_pool: Option<String> = None;

    for line in header_str.lines() {
        if let Some((name, val)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            match name_lower.as_str() {
                "proxy-authorization" => {
                    if let Some(routing) = parse_proxy_auth_routing(val_trimmed) {
                        if routing.pool.is_some() {
                            auth_pool = routing.pool;
                        }
                        if routing.country.is_some() && query.country.is_none() {
                            query.country = routing.country;
                        }
                        if routing.session_id.is_some() {
                            auth_session = routing.session_id;
                        }
                        if routing.preferred_id.is_some() && query.preferred_id.is_none() {
                            query.preferred_id = routing.preferred_id;
                        }
                        if routing.dynamic_clean {
                            query.dynamic_clean = true;
                        }
                    }
                }
                "x-proxy-session" | "x-proxy-session-id" => {
                    if !val_trimmed.is_empty() {
                        header_session = Some(val_trimmed.to_string());
                    }
                }
                "x-proxy-pool" => {
                    if !val_trimmed.is_empty() {
                        header_pool = Some(val_trimmed.to_string());
                    }
                }
                "x-proxy-country" => query.country = Some(val_trimmed.to_string()),
                "x-proxy-tag" => query.tag = Some(val_trimmed.to_string()),
                "x-proxy-id" => query.preferred_id = Some(val_trimmed.to_string()),
                "x-proxy-provider" | "x-target-provider" | "x-service-provider" => {
                    if !val_trimmed.is_empty() {
                        query.provider = Some(val_trimmed.to_ascii_lowercase());
                    }
                }
                "x-proxy-dynamic-clean" | "x-proxy-clean" => {
                    if matches!(
                        val_trimmed.to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    ) {
                        query.dynamic_clean = true;
                    }
                }
                "x-proxy-strategy" | "x-proxy-rotation-strategy" => {
                    query.strategy = ProxyRotationStrategy::parse(val_trimmed);
                }
                _ => {}
            }
        }
    }

    // Priority 1: Proxy-Authorization username (`<pool>:<session_id>` or `session-<id>`)
    // Priority 2: X-Proxy-Session / X-Proxy-Session-Id header
    query.session_id = auth_session.or(header_session);
    query.pool = auth_pool.or(header_pool);
    query
}

#[derive(Default)]
struct ProxyAuthRouting {
    pool: Option<String>,
    country: Option<String>,
    session_id: Option<String>,
    preferred_id: Option<String>,
    dynamic_clean: bool,
}

fn unescape_proxy_id(raw_id: &str) -> String {
    if raw_id.contains("%3A") || raw_id.contains("%3a") {
        raw_id.replace("%3A", ":").replace("%3a", ":")
    } else {
        raw_id.to_string()
    }
}

fn parse_username_routing(username: &str) -> Option<ProxyAuthRouting> {
    let username = username.trim();
    if username.is_empty() {
        return None;
    }

    if let Some(after_id) = username.strip_prefix("id-") {
        let unescaped = unescape_proxy_id(after_id.trim());
        if !unescaped.is_empty() {
            return Some(ProxyAuthRouting {
                preferred_id: Some(unescaped),
                ..Default::default()
            });
        }
    }

    // Check `<pool>~<COUNTRY>~<session_id>` with optional trailing `~clean` / `~dynamic_clean` mode suffix.
    // Preserves literal pool names (including pools named `clean`) when no trailing mode suffix is present,
    // and preserves `~` characters inside `<session_id>` (e.g. `residential~US~worker~east~clean`).
    if username.contains('~') {
        let mut core = username;
        let mut dynamic_clean = false;
        if username.matches('~').count() >= 3 {
            if let Some((prefix, last)) = username.rsplit_once('~') {
                let last_trimmed = last.trim();
                if last_trimmed.eq_ignore_ascii_case("clean")
                    || last_trimmed.eq_ignore_ascii_case("dynamic_clean")
                    || last_trimmed.eq_ignore_ascii_case("clean_balance")
                {
                    core = prefix;
                    dynamic_clean = true;
                }
            }
        }
        let mut segs = core.splitn(3, '~');
        let p = segs.next().unwrap_or("").trim();
        let cc = segs.next().unwrap_or("").trim();
        let s = segs.next().unwrap_or("").trim();
        return Some(ProxyAuthRouting {
            pool: (!p.is_empty()).then(|| p.to_string()),
            country: (cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()))
                .then(|| cc.to_ascii_uppercase()),
            session_id: (!s.is_empty()).then(|| s.to_string()),
            preferred_id: None,
            dynamic_clean,
        });
    }

    if username.eq_ignore_ascii_case("clean")
        || username.eq_ignore_ascii_case("dynamic_clean")
        || username.eq_ignore_ascii_case("clean_balance")
    {
        return Some(ProxyAuthRouting {
            dynamic_clean: true,
            ..Default::default()
        });
    }

    if let Some(cc) = username
        .strip_prefix("clean-")
        .or_else(|| username.strip_prefix("dynamic_clean-"))
    {
        let cc_trimmed = cc.trim();
        if cc_trimmed.len() == 2 && cc_trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
            return Some(ProxyAuthRouting {
                country: Some(cc_trimmed.to_ascii_uppercase()),
                dynamic_clean: true,
                ..Default::default()
            });
        }
    }

    if let Some(cc) = username
        .strip_prefix("cc-")
        .or_else(|| username.strip_prefix("country-"))
    {
        let cc_trimmed = cc.trim();
        if cc_trimmed.len() == 2 && cc_trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
            return Some(ProxyAuthRouting {
                country: Some(cc_trimmed.to_ascii_uppercase()),
                ..Default::default()
            });
        }
    }

    if let Some(rest) = username.strip_prefix("session-") {
        let trimmed_rest = rest.trim();
        if !trimmed_rest.is_empty() {
            return Some(ProxyAuthRouting {
                session_id: Some(trimmed_rest.to_string()),
                ..Default::default()
            });
        }
    }

    if username.eq_ignore_ascii_case("auto") || username.eq_ignore_ascii_case("default") {
        return None;
    }

    // Bare 2-letter ISO country code username (e.g. `http://us:x@host:3128` -> country = "US")
    if username.len() == 2 && username.chars().all(|c| c.is_ascii_alphabetic()) {
        return Some(ProxyAuthRouting {
            country: Some(username.to_ascii_uppercase()),
            ..Default::default()
        });
    }

    Some(ProxyAuthRouting {
        session_id: Some(username.to_string()),
        ..Default::default()
    })
}

/// Parses an inbound SOCKS5 RFC 1929 username into a `ProxySelectionQuery`.
/// Preserves colons inside `id-<proxy_id>` (e.g. `id-host:443:user1`) while unescaping `%3A`.
pub fn extract_proxy_query_from_socks5_username(username: &str) -> ProxySelectionQuery {
    let Some(routing) = parse_username_routing(username) else {
        return ProxySelectionQuery::default();
    };
    ProxySelectionQuery {
        pool: routing.pool,
        country: routing.country,
        session_id: routing.session_id,
        preferred_id: routing.preferred_id,
        dynamic_clean: routing.dynamic_clean,
        ..Default::default()
    }
}

/// Parses `Basic <base64>` from a client `Proxy-Authorization` header into
/// structured pool / country / session / preferred-id routing fields.
/// Supported username conventions:
/// - `<pool>:<session_id>` (e.g. `residential:sheerid-01`)
/// - `<pool>~<COUNTRY>~<session_id>` (e.g. `surfshark~US~s1`, or `~US~` for country only)
/// - `cc-<COUNTRY>` or `country-<COUNTRY>`
/// - `id-<proxy_id>` (pins to exact registered proxy ID)
/// - `session-<id>` (e.g. `session-abc123`)
/// - `<session_id>` (any non-empty username except `auto`/`default`)
fn parse_proxy_auth_routing(header_val: &str) -> Option<ProxyAuthRouting> {
    let mut parts = header_val.split_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let encoded = parts.next()?;
    let decoded_bytes = base64_decode(encoded)?;
    let decoded = std::str::from_utf8(&decoded_bytes).ok()?;
    let trimmed_decoded = decoded.trim();
    if let Some(after_id) = trimmed_decoded.strip_prefix("id-") {
        let raw_id = after_id
            .rsplit_once(':')
            .map(|(id_part, _pass)| id_part)
            .unwrap_or(after_id)
            .trim();
        let unescaped = unescape_proxy_id(raw_id);
        if !unescaped.is_empty() {
            return Some(ProxyAuthRouting {
                preferred_id: Some(unescaped),
                ..Default::default()
            });
        }
    }

    let username = trimmed_decoded
        .split(':')
        .next()
        .unwrap_or(trimmed_decoded)
        .trim();
    if username.is_empty() {
        return None;
    }

    // Check `<pool>:<session_id>:<password>` first for backward compatibility
    if let Some((first, rest)) = trimmed_decoded.split_once(':') {
        if let Some((second, _third)) = rest.split_once(':') {
            let p = first.trim();
            let s = second.trim();
            if !p.is_empty() && !s.is_empty() {
                return Some(ProxyAuthRouting {
                    pool: Some(p.to_string()),
                    session_id: Some(s.to_string()),
                    ..Default::default()
                });
            }
        }
    }

    parse_username_routing(username)
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates inbound client `Proxy-Authorization: Basic ...` credentials against
/// `expected_password`. Supports routing accounts containing colons (e.g. `id-host:443:user`).
pub fn verify_proxy_auth_header(header_str: &str, expected_password: &str) -> bool {
    if expected_password.is_empty() {
        return true;
    }
    for line in header_str.lines() {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let mut parts = val.split_whitespace();
        let Some(scheme) = parts.next() else {
            continue;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            continue;
        }
        let Some(encoded) = parts.next() else {
            continue;
        };
        let Some(decoded_bytes) = base64_decode(encoded) else {
            continue;
        };
        let Ok(decoded) = std::str::from_utf8(&decoded_bytes) else {
            continue;
        };

        if !expected_password.contains(':') {
            let Some((user, pass)) = decoded.rsplit_once(':') else {
                continue;
            };
            if !user.trim().is_empty()
                && constant_time_eq(pass.as_bytes(), expected_password.as_bytes())
            {
                return true;
            }
        } else if decoded.len() > expected_password.len() + 1 {
            let split_idx = decoded.len() - expected_password.len() - 1;
            if decoded.is_char_boundary(split_idx) && decoded.as_bytes()[split_idx] == b':' {
                let user = &decoded[..split_idx];
                let pass = &decoded[split_idx + 1..];
                if !user.trim().is_empty()
                    && constant_time_eq(pass.as_bytes(), expected_password.as_bytes())
                {
                    return true;
                }
            }
        }
    }
    false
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
            if name.trim().eq_ignore_ascii_case("transfer-encoding") {
                return val.to_ascii_lowercase().contains("chunked");
            }
        }
    }
    false
}

/// Connects to a user-configured upstream proxy socket (may be in local subnet or Docker).
pub fn try_connect_socket(host_port: &str) -> Option<TcpStream> {
    let addrs = resolve_cached_addrs(host_port)?;
    for addr in &addrs {
        if let Ok(stream) = TcpStream::connect_timeout(addr, Duration::from_secs(15)) {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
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
    for chunk in cleaned.as_chunks::<4>().0 {
        let a = decode_val(chunk[0])?;
        let b = decode_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = decode_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = decode_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// Performs RFC 1928 / RFC 1929 SOCKS5 client handshake and establishes CONNECT tunnel.
pub fn perform_socks5_connect(
    mut stream: TcpStream,
    target_host: &str,
    target_port: u16,
    auth: Option<&ProxyAuth>,
) -> Option<TcpStream> {
    // 1. Send method negotiation
    if auth.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).ok()?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).ok()?;
    }

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).ok()?;
    if method_resp[0] != 0x05 {
        return None;
    }

    // 2. Authentication if required
    if method_resp[1] == 0x02 {
        let a = auth?;
        let u_bytes = a.username.as_bytes();
        let p_bytes = a.password.as_bytes();
        if u_bytes.len() > 255 || p_bytes.len() > 255 {
            return None;
        }
        let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
        auth_req.push(0x01);
        auth_req.push(u_bytes.len() as u8);
        auth_req.extend_from_slice(u_bytes);
        auth_req.push(p_bytes.len() as u8);
        auth_req.extend_from_slice(p_bytes);
        stream.write_all(&auth_req).ok()?;

        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).ok()?;
        if auth_resp[1] != 0x00 {
            return None;
        }
    } else if method_resp[1] != 0x00 {
        return None;
    }

    // 3. Send CONNECT command
    let h_bytes = target_host.as_bytes();
    if h_bytes.len() > 255 {
        return None;
    }
    let mut connect_cmd = Vec::with_capacity(7 + h_bytes.len());
    connect_cmd.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, h_bytes.len() as u8]);
    connect_cmd.extend_from_slice(h_bytes);
    connect_cmd.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&connect_cmd).ok()?;

    // 4. Read reply header [VER, REP, RSV, ATYP]
    let mut rep_hdr = [0u8; 4];
    stream.read_exact(&mut rep_hdr).ok()?;
    if rep_hdr[0] != 0x05 || rep_hdr[1] != 0x00 {
        return None;
    }

    // Discard bind address and port
    match rep_hdr[3] {
        0x01 => {
            let mut addr = [0u8; 4 + 2];
            stream.read_exact(&mut addr).ok()?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).ok()?;
            let mut addr = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut addr).ok()?;
        }
        0x04 => {
            let mut addr = [0u8; 16 + 2];
            stream.read_exact(&mut addr).ok()?;
        }
        _ => return None,
    }

    Some(stream)
}
