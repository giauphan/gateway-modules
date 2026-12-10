//! HTTP Cache Header Inspection & Safety Predicate Helpers.
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`http_cache`).

use super::HttpCacheConfig;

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
];

pub(super) fn is_never_cache_host(host: &str) -> bool {
    !host.is_empty()
        && NEVER_CACHE_HOSTS
            .iter()
            .any(|blocked| host_matches_domain(host, blocked))
}

pub(super) fn host_matches_domain(host: &str, domain: &str) -> bool {
    let clean = domain.trim().trim_start_matches("*.").to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    host.eq_ignore_ascii_case(&clean)
        || (host.ends_with(&clean)
            && host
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
        .split('?')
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

pub(super) fn request_has_no_store(request_headers: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(request_headers) else {
        return true;
    };
    for line in s.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("cache-control")
                && val.to_ascii_lowercase().contains("no-store")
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
                        if d == "no-store" || d == "private" {
                            allow = false;
                        } else if let Some(secs_str) = d.strip_prefix("max-age=") {
                            if let Ok(secs) = secs_str.trim().parse::<u64>() {
                                if secs == 0 {
                                    allow = false;
                                } else {
                                    max_age = Some(secs);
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
            let norm1 = d1.trim().trim_start_matches("*.").to_ascii_lowercase();
            let norm2 = d2.trim().trim_start_matches("*.").to_ascii_lowercase();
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

/// Checks if a raw HTTP response starts with status `304 Not Modified`.
pub fn is_not_modified_response(raw_response: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(raw_response) else {
        return false;
    };
    let Some(first_line) = s.lines().next() else {
        return false;
    };
    let mut parts = first_line.split_whitespace();
    let _proto = parts.next();
    matches!(parts.next(), Some("304"))
}
