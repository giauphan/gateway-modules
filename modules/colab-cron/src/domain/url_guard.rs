//! SSRF protection, URL boundary validation, and Git ref / relative path guards.

use crate::domain::error::DomainError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Checks if an IPv4 address belongs to loopback, private RFC1918, link-local, multicast, or reserved ranges.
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
        // 192.0.0.0/24 (IETF), 192.0.2.0/24 (TEST-NET-1)
        || (octets[0] == 192 && octets[1] == 0 && (octets[2] == 0 || octets[2] == 2))
        // 198.18.0.0/15 (benchmarking), 198.51.100.0/24 (TEST-NET-2)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        // 203.0.113.0/24 (TEST-NET-3)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        // 240.0.0.0/4 (Reserved / Class E, includes 255.255.255.255)
        || octets[0] >= 240
}

/// Checks if an IPv6 address is non-public-unicast (loopback, ULA `fc00::/7`, link-local `fe80::/10`,
/// NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, IPv4-compatible `::/96`, SIIT `::ffff:0:0/96`,
/// documentation `2001:db8::/32`, Teredo `2001::/32`, or mapped/6to4 private IPv4).
#[must_use]
pub fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    let segs = ip.segments();
    // IPv4-compatible IPv6 (::/96, deprecated RFC 4291, includes :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    // SIIT IPv4-translated (::ffff:0:0/96, RFC 2765)
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return true;
    }
    // NAT64 Well-Known Prefix (64:ff9b::/96, RFC 6052) and Local-Use NAT64 (64:ff9b:1::/48, RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2..6] == [0, 0, 0, 0] || segs[2] == 0x0001) {
        return true;
    }
    // 6to4 (2002::/16) embedding a private/reserved IPv4 address
    if segs[0] == 0x2002 {
        let b0 = u8::try_from(segs[1] >> 8).unwrap_or(0);
        let b1 = u8::try_from(segs[1] & 0xff).unwrap_or(0);
        let b2 = u8::try_from(segs[2] >> 8).unwrap_or(0);
        let b3 = u8::try_from(segs[2] & 0xff).unwrap_or(0);
        if is_private_ipv4(Ipv4Addr::new(b0, b1, b2, b3)) {
            return true;
        }
    }

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] == 0x2001 && (segs[1] == 0x0db8 || segs[1] == 0x0000))
}

/// Checks if any `IpAddr` (IPv4 or IPv6) is private, loopback, link-local, NAT64, or non-public-unicast.
#[must_use]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// Extracts `(host, port)` from an `http://` or `https://` URL while rejecting userinfo, zone IDs, and malformed ports.
///
/// # Errors
/// Returns `DomainError::InvalidUrl` on syntax issues or `DomainError::SsrfBlocked` on zone-ID/obfuscated IP bypasses when `!allow_private`.
pub fn extract_url_host_port(url: &str, allow_private: bool) -> Result<(String, u16), DomainError> {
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
    let (rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (r, 443_u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (r, 80_u16)
    } else {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "must use http:// or https:// scheme",
        });
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "missing or userinfo-bearing authority",
        });
    }

    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((inside, after)) = bracketed.split_once(']') else {
            return Err(DomainError::InvalidUrl {
                url: url.to_string(),
                reason: "unclosed IPv6 bracket in host",
            });
        };
        if inside.contains('%') {
            return if allow_private {
                Err(DomainError::InvalidUrl {
                    url: url.to_string(),
                    reason: "IPv6 zone identifiers are not permitted in URLs",
                })
            } else {
                Err(DomainError::SsrfBlocked {
                    url: trimmed.to_string(),
                })
            };
        }
        let v6 = inside
            .parse::<Ipv6Addr>()
            .map_err(|_| DomainError::InvalidUrl {
                url: url.to_string(),
                reason: "invalid IPv6 literal in brackets",
            })?;
        let port = parse_optional_port(after, default_port, url)?;
        if !allow_private && is_private_ipv6(v6) {
            return Err(DomainError::SsrfBlocked {
                url: trimmed.to_string(),
            });
        }
        return Ok((v6.to_string(), port));
    }

    if authority.contains('[') || authority.contains(']') || authority.contains('%') {
        return if authority.contains('%') && !allow_private {
            Err(DomainError::SsrfBlocked {
                url: trimmed.to_string(),
            })
        } else {
            Err(DomainError::InvalidUrl {
                url: url.to_string(),
                reason: "malformed host authority",
            })
        };
    }

    let (host_raw, port) = if let Some((h, p_raw)) = authority.split_once(':') {
        if p_raw.contains(':') {
            return Err(DomainError::InvalidUrl {
                url: url.to_string(),
                reason: "IPv6 literal must be enclosed in brackets",
            });
        }
        let p = parse_port_digits(p_raw, url)?;
        (h.trim(), p)
    } else {
        (authority.trim(), default_port)
    };

    if host_raw.is_empty() {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "empty hostname",
        });
    }

    Ok((host_raw.to_string(), port))
}

fn parse_optional_port(after: &str, default_port: u16, url: &str) -> Result<u16, DomainError> {
    if after.is_empty() {
        return Ok(default_port);
    }
    let Some(p_raw) = after.strip_prefix(':') else {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "unexpected characters after IPv6 bracket",
        });
    };
    parse_port_digits(p_raw, url)
}

fn parse_port_digits(p_raw: &str, url: &str) -> Result<u16, DomainError> {
    if p_raw.is_empty() || !p_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "invalid URL port",
        });
    }
    let port = p_raw.parse::<u16>().map_err(|_| DomainError::InvalidUrl {
        url: url.to_string(),
        reason: "URL port out of range",
    })?;
    if port == 0 {
        return Err(DomainError::InvalidUrl {
            url: url.to_string(),
            reason: "URL port cannot be 0",
        });
    }
    Ok(port)
}

/// Validates an outbound HTTP/HTTPS URL and enforces SSRF protection unless `allow_private` is true.
///
/// # Errors
/// Returns `DomainError::InvalidUrl` for malformed URLs or `DomainError::SsrfBlocked` for private/loopback targets.
pub fn validate_external_url(raw_url: &str, allow_private: bool) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    let (host, _port) = extract_url_host_port(trimmed, allow_private)?;

    if !allow_private {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty()
            || lower == "localhost"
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
            if is_private_ip(ip) {
                return Err(DomainError::SsrfBlocked {
                    url: trimmed.to_string(),
                });
            }
        } else if lower
            .rsplit('.')
            .next()
            .and_then(|tld| tld.bytes().next())
            .is_some_and(|b| b.is_ascii_digit())
        {
            // Reject octal/hex/shorthand/dword IPv4 obfuscations (e.g. 0177.0.0.1, 127.1, 2130706433, 0x7f000001)
            return Err(DomainError::SsrfBlocked {
                url: trimmed.to_string(),
            });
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
