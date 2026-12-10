//! SSRF protection and URL boundary validation.

use crate::domain::error::DomainError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Checks if an IPv4 address belongs to loopback, private RFC1918, link-local, or reserved ranges.
#[must_use]
pub fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        // 100.64.0.0/10 (CGNAT)
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        // 192.0.0.0/24, 198.18.0.0/15 benchmarking
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
}

/// Checks if an IPv6 address is loopback, unique-local (`fc00::/7`), link-local (`fe80::/10`), or mapped private IPv4.
#[must_use]
pub fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
}

fn extract_host_from_url(url: &str) -> Result<&str, DomainError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "contains whitespace or control characters",
        });
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "must use http:// or https:// scheme",
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "missing authority/host",
        });
    }
    // Strip optional userinfo (`user:pass@host`)
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed
            .split(']')
            .next()
            .unwrap_or("")
            .trim()
    } else {
        host_port.split(':').next().unwrap_or("").trim()
    };
    if host.is_empty() {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "empty hostname",
        });
    }
    Ok(host)
}

/// Validates an outbound HTTP/HTTPS URL and enforces SSRF protection unless `allow_private` is true.
///
/// # Errors
/// Returns `DomainError::InvalidUrl` for malformed URLs or `DomainError::SsrfBlocked` for private/loopback targets.
pub fn validate_external_url(raw_url: &str, allow_private: bool) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    let host = extract_host_from_url(trimmed)?;

    if !allow_private {
        let lower = host.to_ascii_lowercase();
        if lower == "localhost"
            || lower.ends_with(".localhost")
            || std::path::Path::new(&lower)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("local"))
            || lower.ends_with(".internal")
            || lower == "metadata.google.internal"
        {
            return Err(DomainError::SsrfBlocked {
                url: trimmed.to_string(),
            });
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let blocked = match ip {
                IpAddr::V4(v4) => is_private_ipv4(v4),
                IpAddr::V6(v6) => is_private_ipv6(v6),
            };
            if blocked {
                return Err(DomainError::SsrfBlocked {
                    url: trimmed.to_string(),
                });
            }
        }
    }

    Ok(trimmed.to_string())
}

/// Validates a Git repository URL (`https://`, `http://`, or `ssh://`/`git@`).
///
/// # Errors
/// Returns `DomainError::InvalidUrl` or `DomainError::SsrfBlocked`.
pub fn validate_repo_url(raw_url: &str, allow_private: bool) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(DomainError::InvalidUrl {
            url: raw_url.to_string(),
            reason: "empty or contains whitespace/control chars",
        });
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return validate_external_url(trimmed, allow_private);
    }
    if trimmed.starts_with("git@") && trimmed.contains(':') {
        return Ok(trimmed.to_string());
    }
    Err(DomainError::InvalidUrl {
        url: raw_url.to_string(),
        reason: "repository URL must use https://, http://, or git@host:path",
    })
}
