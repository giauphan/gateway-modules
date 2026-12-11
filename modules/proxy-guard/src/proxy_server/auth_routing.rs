//! Inbound Proxy Authentication and Routing Parser (`Proxy-Authorization` & SOCKS5 RFC 1929).
//!
//! Clean Architecture: Infrastructure Adapter Layer.

use super::utils::base64_decode;
use crate::domain::{ProxyRotationStrategy, ProxySelectionQuery};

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
                        if routing.provider.is_some() && query.provider.is_none() {
                            query.provider = routing.provider;
                        }
                        if routing.preferred_id.is_some() && query.preferred_id.is_none() {
                            query.preferred_id = routing.preferred_id;
                        }
                        if routing.dynamic_clean {
                            query.dynamic_clean = true;
                        }
                        if routing.round_robin {
                            query.round_robin = true;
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
                "x-proxy-round-robin" | "x-proxy-rr" | "x-proxy-round_robin" => {
                    if matches!(
                        val_trimmed.to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    ) {
                        query.round_robin = true;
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
    provider: Option<String>,
    preferred_id: Option<String>,
    dynamic_clean: bool,
    round_robin: bool,
}

fn is_dynamic_clean_token(s: &str) -> bool {
    s.eq_ignore_ascii_case("clean")
        || s.eq_ignore_ascii_case("dynamic_clean")
        || s.eq_ignore_ascii_case("clean_balance")
}

fn is_round_robin_token(s: &str) -> bool {
    s.eq_ignore_ascii_case("rr")
        || s.eq_ignore_ascii_case("round_robin")
        || s.eq_ignore_ascii_case("roundrobin")
        || s.eq_ignore_ascii_case("round-robin")
}

fn parse_prefixed_cc_provider(rest: &str) -> Option<(String, Option<String>)> {
    let rest_trimmed = rest.trim();
    if rest_trimmed.len() == 2 && rest_trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
        return Some((rest_trimmed.to_ascii_uppercase(), None));
    }
    if let Some((cc, prov)) = rest_trimmed.split_once('-') {
        let cc_trimmed = cc.trim();
        let prov_trimmed = prov.trim();
        if cc_trimmed.len() == 2
            && cc_trimmed.chars().all(|c| c.is_ascii_alphabetic())
            && !prov_trimmed.is_empty()
        {
            return Some((
                cc_trimmed.to_ascii_uppercase(),
                Some(prov_trimmed.to_ascii_lowercase()),
            ));
        }
    }
    None
}

fn unescape_proxy_id(raw_id: &str) -> String {
    if raw_id.contains("%3A") || raw_id.contains("%3a") {
        raw_id.replace("%3A", ":").replace("%3a", ":")
    } else {
        raw_id.to_string()
    }
}

fn parse_tilde_routing(username: &str) -> ProxyAuthRouting {
    let mut core = username;
    let mut dynamic_clean = false;
    let mut round_robin = false;
    if username.matches('~').count() >= 3 {
        if let Some((prefix, last)) = username.rsplit_once('~') {
            let last_trimmed = last.trim();
            if is_dynamic_clean_token(last_trimmed) {
                core = prefix;
                dynamic_clean = true;
            } else if is_round_robin_token(last_trimmed) {
                core = prefix;
                round_robin = true;
            }
        }
    }

    let (base_core, provider) = if core.matches('~').count() >= 3 {
        if let Some((left, raw_prov)) = core.rsplit_once('~') {
            let prov_trimmed = raw_prov.trim();
            let prov_opt = (!prov_trimmed.is_empty()).then(|| prov_trimmed.to_ascii_lowercase());
            (left, prov_opt)
        } else {
            (core, None)
        }
    } else {
        (core, None)
    };

    let mut segs = base_core.splitn(3, '~');
    let p = segs.next().unwrap_or("").trim();
    let cc = segs.next().unwrap_or("").trim();
    let s = segs.next().unwrap_or("").trim();
    ProxyAuthRouting {
        pool: (!p.is_empty()).then(|| p.to_string()),
        country: (cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()))
            .then(|| cc.to_ascii_uppercase()),
        session_id: (!s.is_empty()).then(|| s.to_string()),
        provider,
        preferred_id: None,
        dynamic_clean,
        round_robin,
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

    // Check `<pool>~<COUNTRY>~<session_id>[~<provider>][~clean]`
    if username.contains('~') {
        return Some(parse_tilde_routing(username));
    }

    if is_dynamic_clean_token(username) {
        return Some(ProxyAuthRouting {
            dynamic_clean: true,
            ..Default::default()
        });
    }

    if is_round_robin_token(username) {
        return Some(ProxyAuthRouting {
            round_robin: true,
            ..Default::default()
        });
    }

    if let Some(rest) = username
        .strip_prefix("clean-")
        .or_else(|| username.strip_prefix("dynamic_clean-"))
    {
        if let Some((cc, prov)) = parse_prefixed_cc_provider(rest) {
            return Some(ProxyAuthRouting {
                country: Some(cc),
                provider: prov,
                dynamic_clean: true,
                ..Default::default()
            });
        }
    }

    if let Some(rest) = username
        .strip_prefix("rr-")
        .or_else(|| username.strip_prefix("round_robin-"))
        .or_else(|| username.strip_prefix("roundrobin-"))
        .or_else(|| username.strip_prefix("round-robin-"))
    {
        if let Some((cc, prov)) = parse_prefixed_cc_provider(rest) {
            return Some(ProxyAuthRouting {
                country: Some(cc),
                provider: prov,
                round_robin: true,
                ..Default::default()
            });
        }
    }

    if let Some(rest) = username
        .strip_prefix("cc-")
        .or_else(|| username.strip_prefix("country-"))
    {
        if let Some((cc, prov)) = parse_prefixed_cc_provider(rest) {
            return Some(ProxyAuthRouting {
                country: Some(cc),
                provider: prov,
                ..Default::default()
            });
        }
    }

    if let Some(prov) = username
        .strip_prefix("provider-")
        .or_else(|| username.strip_prefix("prov-"))
    {
        let prov_trimmed = prov.trim();
        if !prov_trimmed.is_empty() {
            return Some(ProxyAuthRouting {
                provider: Some(prov_trimmed.to_ascii_lowercase()),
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
        provider: routing.provider,
        preferred_id: routing.preferred_id,
        dynamic_clean: routing.dynamic_clean,
        round_robin: routing.round_robin,
        ..Default::default()
    }
}

/// Parses `Basic <base64>` from a client `Proxy-Authorization` header into
/// structured pool / country / session / provider / preferred-id routing fields.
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
