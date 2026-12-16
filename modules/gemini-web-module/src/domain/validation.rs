//! Pure Domain Validation, Hashing, Cookie Parsing, and Trusted Google Domain SSRF Rules.

use super::{DomainError, ThreadMode};
use serde_json::Value;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn normalize_opt_str(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub fn validate_metadata_json(raw: Option<&str>) -> Result<String, DomainError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("{}".to_string());
    };
    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|e| DomainError::Validation(format!("Invalid metadata_json: {e}")))?;
    if !parsed.is_object() {
        return Err(DomainError::Validation(
            "metadata_json must be a JSON object".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn extract_candidate_id_from_metadata(metadata_json: &str) -> Option<String> {
    let parsed: Value = serde_json::from_str(metadata_json).ok()?;
    normalize_opt_str(parsed.get("candidate_id").and_then(Value::as_str))
}

pub fn merge_candidate_id_into_metadata(metadata_json: &str, candidate_id: Option<&str>) -> String {
    let Some(cid) = normalize_opt_str(candidate_id) else {
        return if metadata_json.trim().is_empty() {
            "{}".to_string()
        } else {
            metadata_json.to_string()
        };
    };
    let mut map = serde_json::from_str::<Value>(metadata_json)
        .ok()
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default();
    map.insert("candidate_id".to_string(), Value::String(cid));
    serde_json::to_string(&Value::Object(map)).unwrap_or_else(|_| "{}".to_string())
}

pub fn extract_thread_mode_from_metadata(metadata_json: &str) -> ThreadMode {
    serde_json::from_str::<Value>(metadata_json)
        .ok()
        .and_then(|v| {
            v.get("thread_mode")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .and_then(|s| ThreadMode::parse(&s).ok())
        .unwrap_or(ThreadMode::Auto)
}

pub fn merge_thread_mode_into_metadata(metadata_json: &str, mode: ThreadMode) -> String {
    let mut map = serde_json::from_str::<Value>(metadata_json)
        .ok()
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default();
    map.insert(
        "thread_mode".to_string(),
        Value::String(mode.as_str().to_string()),
    );
    serde_json::to_string(&Value::Object(map)).unwrap_or_else(|_| "{}".to_string())
}

pub fn validate_header_safe(field_name: &str, value: &str) -> Result<(), DomainError> {
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(DomainError::Validation(format!(
            "Field '{field_name}' must not contain CR, LF, or NUL control characters"
        )));
    }
    Ok(())
}

/// Returns current UNIX epoch seconds as a deterministic string timestamp.
pub fn now_iso_or_epoch() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .to_string()
}

/// Truncates a UTF-8 string cleanly at `max_chars` Unicode scalar values without byte-slice panics.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(max_chars.saturating_add(3));
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

/// Derives a concise task title from the prompt when no explicit title is supplied.
pub fn derive_title_from_prompt(prompt: &str) -> String {
    let first_line = prompt.lines().next().unwrap_or("").trim();
    let out = truncate_chars(first_line, 60);
    if out.is_empty() {
        "Untitled Gemini Task".to_string()
    } else {
        out
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Normalizes an `https://` or `http://` URL/origin string into a strict RFC 6454 origin (`scheme://host[:port]`).
fn normalize_rfc6454_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        let r = trimmed.strip_prefix("http://")?;
        ("http", r)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = parse_host_and_port(authority).ok()?;
    let lower_host = host.to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    match port {
        Some(p) if p != default_port => Some(format!("{scheme}://{lower_host}:{p}")),
        _ => Some(format!("{scheme}://{lower_host}")),
    }
}

/// Computes Google's `SAPISIDHASH <ts>_<sha1(ts + " " + sapisid + " " + origin)>_u` value
/// using a strict RFC 6454 origin (`https://host[:port]`, never including paths).
pub fn compute_sapisidhash(sapisid: &str, origin: &str, timestamp_secs: u64) -> Option<String> {
    let sid = sapisid.trim();
    if sid.is_empty() {
        return None;
    }
    let orig = normalize_rfc6454_origin(origin)?;
    let mut hasher = Sha1::new(); // NOSONAR: Google's SAPISIDHASH wire protocol strictly mandates SHA-1
    hasher.update(format!("{timestamp_secs} {sid} {orig}").as_bytes());
    let hex = encode_lower_hex(&hasher.finalize());
    Some(format!("SAPISIDHASH {timestamp_secs}_{hex}_u"))
}

/// Computes a deterministic SHA-256 fingerprint for an imported conversation turn.
pub fn compute_turn_fingerprint(
    conversation_id: &str,
    response_id: Option<&str>,
    prompt: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(conversation_id.trim().as_bytes());
    hasher.update(b"\x1f");
    if let Some(rid) = normalize_opt_str(response_id) {
        hasher.update(b"rid:");
        hasher.update(rid.as_bytes());
    } else {
        hasher.update(b"prompt:");
        hasher.update(prompt.trim().as_bytes());
    }
    encode_lower_hex(&hasher.finalize())
}

/// Extracts `SAPISID` (falling back to `__Secure-3PAPISID` or `__Secure-1PAPISID`) from a `Cookie` header.
pub fn extract_sapisid_from_cookie(cookie: &str) -> Option<String> {
    for prefix in ["SAPISID=", "__Secure-3PAPISID=", "__Secure-1PAPISID="] {
        for part in cookie.split(';') {
            if let Some(val) = part.trim().strip_prefix(prefix) {
                let clean = val.trim();
                if !clean.is_empty() && !clean.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

/// Masks a secret token for safe UI display (e.g. `ANboWQ6V...7602`), never exposing full secrets.
pub fn mask_secret_preview(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 12 {
        return format!("{}...", chars.iter().take(4).collect::<String>());
    }
    let head: String = chars.iter().take(8).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{head}...{tail}")
}

/// Returns `(cookie_count, safe_masked_summary)` for a Cookie header without leaking raw token values.
pub fn summarize_cookie_preview(cookie: &str) -> (usize, String) {
    let mut count = 0usize;
    let mut highlights: Vec<String> = Vec::new();
    for part in cookie.split(';') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        count += 1;
        if matches!(key, "__Secure-1PSID" | "SAPISID" | "__Secure-1PSIDTS") && highlights.len() < 3
        {
            highlights.push(format!("{key}={}", mask_secret_preview(val)));
        }
    }
    if count == 0 {
        return (0, String::new());
    }
    let summary = if highlights.is_empty() {
        format!("{count} cookie(s)")
    } else {
        format!("{count} cookie(s): {}", highlights.join("; "))
    };
    (count, summary)
}

/// Validates an upstream URL and restricts it to trusted Google Gemini domains
/// (`gemini.google.com`, `*.google.com`, `*.googleapis.com`) over `https://`.
pub fn validate_upstream_url(raw_url: &str) -> Result<String, DomainError> {
    parse_validated_google_origin(raw_url)?;
    Ok(raw_url.trim().to_string())
}

/// Validates a `base_url` against trusted Google domains, rejects non-root paths/queries/fragments,
/// and returns its canonical RFC 6454 origin (`https://host[:port]`).
pub fn validate_base_origin(raw_url: &str) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    let origin = parse_validated_google_origin(trimmed)?;
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| DomainError::Validation("base_url must start with https://".to_string()))?;
    if rest.contains(['?', '#']) {
        return Err(DomainError::Validation(
            "base_url must not contain query parameters or fragments".to_string(),
        ));
    }
    if let Some((_, path_tail)) = rest.split_once('/') {
        if !path_tail.is_empty() {
            return Err(DomainError::Validation(
                "base_url must be a pure origin (https://host[:port]) without a path".to_string(),
            ));
        }
    }
    Ok(origin)
}

/// Extracts a validated RFC 6454 origin (`https://host[:port]`) from a trusted Google URL,
/// stripping any path, query, or fragment.
pub fn extract_https_origin(raw_url: &str) -> Result<String, DomainError> {
    parse_validated_google_origin(raw_url)
}

fn parse_validated_google_origin(raw_url: &str) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DomainError::Validation(
            "Upstream URL must not contain whitespace or control characters".to_string(),
        ));
    }
    if trimmed.contains('\\') {
        return Err(DomainError::Validation(
            "Upstream URL must not contain backslashes".to_string(),
        ));
    }
    let rest = trimmed.strip_prefix("https://").ok_or_else(|| {
        DomainError::Validation(format!(
            "Upstream URL must start with https://: '{trimmed}'"
        ))
    })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(DomainError::Validation(
            "Upstream URL must not contain userinfo '@'".to_string(),
        ));
    }
    let (host, port) = parse_host_and_port(authority)?;
    if host.ends_with('.') {
        return Err(DomainError::Validation(format!(
            "Upstream URL host must not have a trailing dot: '{host}'"
        )));
    }
    let lower = host.to_ascii_lowercase();
    if lower.is_empty() {
        return Err(DomainError::Validation(
            "Upstream URL has an empty host".to_string(),
        ));
    }
    if lower == "localhost"
        || lower == "metadata"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err(DomainError::Validation(format!(
            "Blocked private/local upstream host: '{host}'"
        )));
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        let kind = if is_non_public_ip(ip) {
            "non-public IP"
        } else {
            "IP literal"
        };
        return Err(DomainError::Validation(format!(
            "Blocked {kind} upstream host: '{host}'"
        )));
    }
    if !is_trusted_google_domain(&lower) {
        return Err(DomainError::Validation(format!(
            "Untrusted upstream host '{host}': only gemini.google.com, *.google.com, and *.googleapis.com are permitted"
        )));
    }
    match port {
        Some(p) if p != 443 => Ok(format!("https://{lower}:{p}")),
        _ => Ok(format!("https://{lower}")),
    }
}

fn is_trusted_google_domain(lower_host: &str) -> bool {
    if !lower_host.split('.').all(is_valid_dns_label) {
        return false;
    }
    lower_host == "gemini.google.com"
        || (lower_host.ends_with(".google.com") && lower_host.len() > ".google.com".len())
        || (lower_host.ends_with(".googleapis.com") && lower_host.len() > ".googleapis.com".len())
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn parse_host_and_port(authority: &str) -> Result<(&str, Option<u16>), DomainError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6_host, remainder) = after_open.split_once(']').ok_or_else(|| {
            DomainError::Validation("Malformed bracketed IPv6 host in upstream URL".to_string())
        })?;
        let port = parse_optional_port(remainder)?;
        return Ok((ipv6_host, port));
    }
    let (host, port) = if let Some((h, p_str)) = authority.split_once(':') {
        let p = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| {
                DomainError::Validation("Invalid port in upstream URL authority".to_string())
            })?;
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err(DomainError::Validation(
            "Upstream URL has an empty host".to_string(),
        ));
    }
    Ok((host, port))
}

fn parse_optional_port(remainder: &str) -> Result<Option<u16>, DomainError> {
    if remainder.is_empty() {
        return Ok(None);
    }
    let port_str = remainder.strip_prefix(':').ok_or_else(|| {
        DomainError::Validation(
            "Invalid port suffix after IPv6 literal in upstream URL".to_string(),
        )
    })?;
    let p = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| {
            DomainError::Validation("Invalid port in upstream URL authority".to_string())
        })?;
    Ok(Some(p))
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

const fn is_non_public_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    let is_this_net = octets[0] == 0;
    let is_reserved = octets[0] >= 240;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_this_net
        || is_reserved
}

fn is_non_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped_v4);
    }
    let seg0 = v6.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    let is_doc = seg0 == 0x2001 && v6.segments()[1] == 0x0db8;
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || is_ula
        || is_link_local
        || is_doc
}

/// Validates an optional outbound HTTP/HTTPS proxy URL (`http://[user:pass@]host:port`).
pub fn validate_optional_proxy_url(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    validate_header_safe("proxy_url", trimmed)?;
    if trimmed.chars().any(char::is_whitespace) {
        return Err(DomainError::Validation(
            "proxy_url cannot contain whitespace".to_string(),
        ));
    }
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
        DomainError::Validation("proxy_url must start with http:// or https://".to_string())
    })?;
    let lower_scheme = scheme.to_ascii_lowercase();
    if lower_scheme != "http" && lower_scheme != "https" {
        return Err(DomainError::Validation(format!(
            "Unsupported proxy_url scheme '{scheme}': expected http or https"
        )));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = match authority.rsplit_once('@') {
        Some((_userinfo, hp)) => hp,
        None => authority,
    };
    let (_host, _port) = parse_host_and_port(host_port)?;
    Ok(trimmed.to_string())
}

/// Masks any `user:password@` credentials in a proxy URL before exposing it in `/config`.
pub fn mask_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "[REDACTED]".to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let suffix = &rest[end..];
    if let Some((userinfo, host_port)) = authority.rsplit_once('@') {
        if let Some((user, _pass)) = userinfo.split_once(':') {
            format!("{scheme}://{user}:***@{host_port}{suffix}")
        } else {
            format!("{scheme}://***@{host_port}{suffix}")
        }
    } else {
        trimmed.to_string()
    }
}
