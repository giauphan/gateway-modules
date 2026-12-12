//! HTTP Cache Header Inspection & Safety Predicate Helpers.
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`http_cache`).

use super::HttpCacheConfig;
use sha2::{Digest, Sha256};

const SENSITIVE_PATH_KEYWORDS: &[&str] = &[
    "login", "signin", "signup", "auth", "oauth", "token", "verify", "submit", "checkout",
    "password", "session",
];

const NEVER_CACHE_HOSTS: &[&str] = &[
    "api.ipify.org",
    "ipinfo.io",
    "ip-api.com",
    "accounts.google.com",
    "one.google.com",
    "challenges.cloudflare.com",
    "safelinks.protection.outlook.com",
    "services.sheerid.com",
    "services.domain.example",
    "dt.sheerid.com",
    "api.muse.ai",
    "auth.muse.ai",
    "api.app.example",
    "auth.app.example",
    "auth.meta.com",
    "m.stripe.com",
    "m.stripe.network",
    "api.stripe.com",
    "online-metrix.net",
];

pub(super) fn is_never_cache_host(host: &str) -> bool {
    !host.is_empty()
        && NEVER_CACHE_HOSTS
            .iter()
            .any(|blocked| host_matches_domain(host, blocked))
}

pub(super) fn host_matches_domain(host: &str, domain: &str) -> bool {
    let clean_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let clean = domain
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean_host.is_empty() || clean.is_empty() {
        return false;
    }
    clean_host == clean
        || (clean_host.ends_with(&clean)
            && clean_host
                .strip_suffix(&clean)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

pub(super) fn has_sensitive_path(url: &str) -> bool {
    let without_proto = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let path_and_query = without_proto
        .find('/')
        .map(|idx| &without_proto[idx..])
        .unwrap_or("");
    let path_only = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_query)
        .to_ascii_lowercase();

    SENSITIVE_PATH_KEYWORDS
        .iter()
        .any(|kw| path_only.contains(kw))
}

pub(super) fn has_auth_or_cookie_header(request_headers: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(request_headers) else {
        return true; // Fail closed on non-UTF8 headers
    };
    for line in s.lines().skip(1) {
        if let Some((name, _)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if lower == "authorization" || lower == "cookie" {
                return true;
            }
        }
    }
    false
}

/// Computes an optional credential/encoding scope suffix for `cache_key_for_request` so
/// `auth_whitelisted_domains` entries never leak responses across distinct `Authorization`
/// or `Cookie` principals, and explicit non-gzip `Accept-Encoding` (e.g. `identity`) does
/// not collide with gzip-compressed entries.
pub(super) fn extract_request_cache_scope(request_headers: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(request_headers).ok()?;
    let mut auth_vals: Vec<&str> = Vec::new();
    let mut cookie_vals: Vec<&str> = Vec::new();
    let mut custom_encoding: Option<String> = None;

    for line in s.lines().skip(1) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        match lower.as_str() {
            "authorization" => auth_vals.push(trimmed),
            "cookie" => cookie_vals.push(trimmed),
            "accept-encoding" => {
                let ae_lower = trimmed.to_ascii_lowercase();
                if !ae_lower.contains("gzip") || ae_lower.contains("gzip;q=0") {
                    custom_encoding = Some(ae_lower);
                }
            }
            _ => {}
        }
    }

    if auth_vals.is_empty() && cookie_vals.is_empty() && custom_encoding.is_none() {
        return None;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"auth:");
    for a in auth_vals {
        hasher.update(a.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"cookie:");
    for c in cookie_vals {
        hasher.update(c.as_bytes());
        hasher.update(b"\0");
    }
    if let Some(ae) = custom_encoding {
        hasher.update(b"ae:");
        hasher.update(ae.as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Some(hex)
}

pub(super) fn request_has_no_store(request_headers: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(request_headers) else {
        return true;
    };
    for line in s.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("cache-control") {
                for directive in val.to_ascii_lowercase().split(',') {
                    let d = directive.trim();
                    if d == "no-store" || d == "no-cache" || d == "max-age=0" {
                        return true;
                    }
                }
            } else if trimmed_name.eq_ignore_ascii_case("pragma")
                && val.to_ascii_lowercase().contains("no-cache")
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn is_cacheable_status(status_line: &str) -> bool {
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next();
    matches!(parts.next(), Some("200"))
}

pub(super) fn parse_response_cache_headers(
    header_str: &str,
) -> (bool, Option<u64>, Option<String>) {
    let mut allow = true;
    let mut max_age: Option<u64> = None;
    let mut etag: Option<String> = None;

    for line in header_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            match name_lower.as_str() {
                "cache-control" => {
                    let lower = val_trimmed.to_ascii_lowercase();
                    for directive in lower.split(',') {
                        let d = directive.trim();
                        if d == "no-store" || d == "private" || d == "no-cache" {
                            allow = false;
                        } else if let Some(secs_str) = d
                            .strip_prefix("s-maxage=")
                            .or_else(|| d.strip_prefix("max-age="))
                        {
                            if let Ok(secs) = secs_str.trim().parse::<u64>() {
                                if secs == 0 {
                                    allow = false;
                                } else {
                                    max_age = Some(max_age.map_or(secs, |prev| prev.min(secs)));
                                }
                            }
                        }
                    }
                }
                "pragma" => {
                    if val_trimmed.to_ascii_lowercase().contains("no-cache") {
                        allow = false;
                    }
                }
                "vary" => {
                    for token in val_trimmed.split(',') {
                        if token.trim() == "*" {
                            allow = false;
                        }
                    }
                }
                "etag" => {
                    if !val_trimmed.is_empty() {
                        etag = Some(val_trimmed.to_string());
                    }
                }
                "set-cookie" => {
                    // Never cache responses that set session/auth cookies
                    allow = false;
                }
                _ => {}
            }
        }
    }

    (allow, max_age, etag)
}

pub(super) fn resolve_ttl_secs(
    config: &HttpCacheConfig,
    host: &str,
    max_age_opt: Option<u64>,
) -> u64 {
    let best_override = config
        .domain_ttl_overrides
        .iter()
        .filter(|(domain, _)| host_matches_domain(host, domain))
        .max_by(|(d1, _), (d2, _)| {
            let norm1 = d1
                .trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let norm2 = d2
                .trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            norm1
                .len()
                .cmp(&norm2.len())
                .then_with(|| norm1.cmp(&norm2))
        })
        .map(|(_, ttl)| *ttl);

    match (best_override, max_age_opt) {
        // Never exceed shorter origin-provided freshness limits (RFC 9111).
        (Some(override_ttl), Some(origin_max_age)) => origin_max_age.min(override_ttl),
        (Some(override_ttl), None) => override_ttl,
        (None, Some(origin_max_age)) => origin_max_age.min(config.default_ttl_secs.max(60)),
        (None, None) => config.default_ttl_secs,
    }
}

/// Checks if a raw HTTP response starts with status `304 Not Modified` without decoding binary body bytes.
pub fn is_not_modified_response(raw_response: &[u8]) -> bool {
    let line_end = raw_response
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or_else(|| raw_response.len().min(128));
    let Ok(first_line) = std::str::from_utf8(&raw_response[..line_end]) else {
        return false;
    };
    let mut parts = first_line.split_whitespace();
    let Some(proto) = parts.next() else {
        return false;
    };
    proto.starts_with("HTTP/") && matches!(parts.next(), Some("304"))
}

/// Normalizes stored HTTP response headers so cached hits always advertise `Connection: close`
/// (rewriting `Connection: keep-alive` or inserting `Connection: close` when missing) so
/// Keep-Alive clients never stall or fail when the proxy closes the socket after serving a hit.
pub(super) fn normalize_cached_response_connection_close(
    header_str: &str,
    body_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(header_str.len() + body_bytes.len() + 24);
    let mut lines = header_str.lines();
    if let Some(status_line) = lines.next() {
        out.extend_from_slice(status_line.trim_end_matches('\r').as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    let mut emitted_connection = false;
    for line in lines {
        let trimmed_cr = line.trim_end_matches('\r');
        if trimmed_cr.is_empty() {
            break;
        }
        if let Some((name, _)) = trimmed_cr.split_once(':') {
            let name_trimmed = name.trim();
            if name_trimmed.eq_ignore_ascii_case("connection") {
                if !emitted_connection {
                    out.extend_from_slice(b"Connection: close\r\n");
                    emitted_connection = true;
                }
                continue;
            }
            if name_trimmed.eq_ignore_ascii_case("keep-alive")
                || name_trimmed.eq_ignore_ascii_case("proxy-connection")
            {
                continue;
            }
        }
        out.extend_from_slice(trimmed_cr.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    if !emitted_connection {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body_bytes);
    out
}
