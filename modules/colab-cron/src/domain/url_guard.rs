//! SSRF protection, URL boundary validation, and Git ref / relative path guards.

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
        || octets[0] == 0
        // 100.64.0.0/10 (CGNAT)
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        // 192.0.0.0/24, 198.18.0.0/15 benchmarking
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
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
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "contains unsafe, whitespace, or control characters",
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
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("").trim()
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
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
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
        if let Ok(ip) = lower.parse::<IpAddr>() {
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

/// Validates a Git repository URL (requiring `https://` unless `allow_private` is enabled, passing SSRF guard, no leading `-`).
///
/// # Errors
/// Returns `DomainError::InvalidUrl` or `DomainError::SsrfBlocked`.
pub fn validate_repo_url(raw_url: &str, allow_private: bool) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(DomainError::InvalidUrl {
            url: raw_url.to_string(),
            reason: "empty, starts with '-', or contains whitespace/control chars",
        });
    }
    if trimmed.starts_with("https://") || (allow_private && trimmed.starts_with("http://")) {
        return validate_external_url(trimmed, allow_private);
    }
    Err(DomainError::InvalidUrl {
        url: raw_url.to_string(),
        reason: "repository URL must use https://",
    })
}

/// Strictly validates a Git branch name against argument/shell injection and ref-format traversal.
///
/// # Errors
/// Returns `DomainError::Validation` when empty, over 255 chars, starting with `-`, containing `..`,
/// control chars, whitespace, or shell/git metacharacters.
pub fn validate_git_branch(raw: &str) -> Result<String, DomainError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(DomainError::Validation(
            "git branch must be 1..=255 characters".to_string(),
        ));
    }
    let bad_affix = raw.starts_with('-')
        || raw.starts_with('/')
        || raw.starts_with('.')
        || raw.ends_with('/')
        || raw.ends_with('.')
        || std::path::Path::new(raw)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"));
    let bad_seq = raw.contains("..") || raw.contains("//") || raw.contains("@{");
    let bad_char = raw.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                ';' | '$'
                    | '&'
                    | '|'
                    | '`'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\\'
                    | '\''
                    | '"'
                    | '~'
                    | '^'
                    | ':'
                    | '?'
                    | '*'
                    | '['
            )
    });
    if bad_affix || bad_seq || bad_char {
        return Err(DomainError::Validation(format!(
            "invalid or unsafe git branch name '{raw}'"
        )));
    }
    Ok(raw.to_string())
}

/// Strictly validates a Git commit SHA (`7..=64` ASCII hexadecimal characters).
///
/// # Errors
/// Returns `DomainError::Validation` if length or character set is invalid.
pub fn validate_commit_sha(raw: &str) -> Result<String, DomainError> {
    if !(7..=64).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::Validation(format!(
            "invalid commit_sha '{raw}': expected 7..=64 ASCII hex characters"
        )));
    }
    Ok(raw.to_string())
}

/// Validates a relative workspace/cache subpath (no leading `/`, `~`, `-`, `\`, or `..` traversal).
///
/// # Errors
/// Returns `DomainError::Validation` if the path is absolute, empty, or traverses upward.
pub fn validate_relative_subpath(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || trimmed.starts_with('-')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return Err(DomainError::Validation(format!(
            "unsafe relative path '{raw}'"
        )));
    }
    Ok(trimmed.to_string())
}
