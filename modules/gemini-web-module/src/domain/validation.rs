//! Pure Domain Validation, Hashing, Cookie Parsing, and SSRF Rules.

use super::DomainError;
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

/// Computes Google's `SAPISIDHASH <ts>_<sha1(ts + " " + sapisid + " " + origin)>_u` value.
pub fn compute_sapisidhash(sapisid: &str, origin: &str, timestamp_secs: u64) -> Option<String> {
    let sid = sapisid.trim();
    let orig = origin.trim().trim_end_matches('/');
    if sid.is_empty() || orig.is_empty() {
        return None;
    }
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

/// SSRF validation: requires `https://` and blocks loopback, link-local, metadata, and private IPv4/IPv6 hosts.
pub fn validate_upstream_url(raw_url: &str) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DomainError::Validation(
            "Upstream URL must not contain whitespace or control characters".to_string(),
        ));
    }
    let rest = trimmed.strip_prefix("https://").ok_or_else(|| {
        DomainError::Validation(format!(
            "Upstream URL must start with https://: '{trimmed}'"
        ))
    })?;
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(DomainError::Validation(
            "Upstream URL must not contain userinfo '@'".to_string(),
        ));
    }
    let host = extract_host_from_authority(authority)?;
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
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
        if is_non_public_ip(ip) {
            return Err(DomainError::Validation(format!(
                "Blocked non-public IP upstream host: '{host}'"
            )));
        }
    }
    Ok(trimmed.to_string())
}

fn extract_host_from_authority(authority: &str) -> Result<&str, DomainError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6_host, remainder) = after_open.split_once(']').ok_or_else(|| {
            DomainError::Validation("Malformed bracketed IPv6 host in upstream URL".to_string())
        })?;
        if !remainder.is_empty() && !remainder.starts_with(':') {
            return Err(DomainError::Validation(
                "Invalid port suffix after IPv6 literal in upstream URL".to_string(),
            ));
        }
        return Ok(ipv6_host);
    }
    let host = authority.split(':').next().unwrap_or("");
    if host.is_empty() {
        return Err(DomainError::Validation(
            "Upstream URL has an empty host".to_string(),
        ));
    }
    Ok(host)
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
