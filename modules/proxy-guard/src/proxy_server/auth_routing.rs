//! Inbound Proxy Authentication and Routing Parser (`Proxy-Authorization` & SOCKS5 RFC 1929).
//!
//! Clean Architecture: Infrastructure Adapter Layer.

use super::utils::base64_decode;
use crate::domain::{CleanProxyTier, ProxyRotationStrategy, ProxySelectionQuery};

pub fn extract_proxy_query_from_headers(header_str: &str) -> ProxySelectionQuery {
    extract_proxy_query_from_headers_with_password(header_str, None)
}

pub fn extract_proxy_query_from_headers_with_password(
    header_str: &str,
    expected_password: Option<&str>,
) -> ProxySelectionQuery {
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
                    if let Some(routing) =
                        parse_proxy_auth_routing_with_password(val_trimmed, expected_password)
                    {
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
                        if routing.clean_tier != CleanProxyTier::Standard {
                            query.set_clean_tier(routing.clean_tier);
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
                "x-proxy-tier" | "x-clean-tier" => {
                    if let Some(tier) = CleanProxyTier::parse(val_trimmed) {
                        query.set_clean_tier(tier);
                    }
                }
                "x-proxy-dynamic-clean" | "x-proxy-clean" => {
                    if matches!(
                        val_trimmed.to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on" | "prefer"
                    ) {
                        query.dynamic_clean = true;
                        if query.clean_tier() == CleanProxyTier::Standard {
                            query.set_clean_tier(CleanProxyTier::CleanPrefer);
                        }
                    } else if val_trimmed.eq_ignore_ascii_case("strict") {
                        query.set_clean_tier(CleanProxyTier::CleanStrict);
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
    clean_tier: CleanProxyTier,
}

fn is_round_robin_token(s: &str) -> bool {
    s.eq_ignore_ascii_case("rr")
        || s.eq_ignore_ascii_case("round_robin")
        || s.eq_ignore_ascii_case("roundrobin")
        || s.eq_ignore_ascii_case("round-robin")
}

fn unescape_proxy_id(raw_id: &str) -> String {
    if raw_id.contains("%3A") || raw_id.contains("%3a") {
        raw_id.replace("%3A", ":").replace("%3a", ":")
    } else {
        raw_id.to_string()
    }
}

fn parse_clean_suffix_token(tok: &str) -> Option<CleanProxyTier> {
    match tok.trim().to_ascii_lowercase().as_str() {
        "clean_strict" | "clean-strict" | "strict_clean" | "strict-clean" | "strictclean" => {
            Some(CleanProxyTier::CleanStrict)
        }
        "clean" | "clean_prefer" | "clean-prefer" | "prefer_clean" | "preferclean"
        | "dynamic_clean" | "clean_balance" => Some(CleanProxyTier::CleanPrefer),
        _ => None,
    }
}

fn is_two_letter_cc(s: &str) -> bool {
    let t = s.trim();
    t.len() == 2 && t.chars().all(|c| c.is_ascii_alphabetic())
}

/// Parses `<CC>` or `<CC>-<provider>` suffixes used by `cc-`, `country-`, `clean-` and
/// `rr-` routing prefixes.
fn parse_prefixed_cc_provider(rest: &str) -> Option<(String, Option<String>)> {
    let rest_trimmed = rest.trim();
    if is_two_letter_cc(rest_trimmed) {
        return Some((rest_trimmed.to_ascii_uppercase(), None));
    }
    if let Some((cc, prov)) = rest_trimmed.split_once('-') {
        let cc_trimmed = cc.trim();
        let prov_trimmed = prov.trim();
        if is_two_letter_cc(cc_trimmed) && !prov_trimmed.is_empty() {
            return Some((
                cc_trimmed.to_ascii_uppercase(),
                Some(prov_trimmed.to_ascii_lowercase()),
            ));
        }
    }
    None
}

fn parse_tilde_routing(username: &str) -> ProxyAuthRouting {
    let mut core = username.trim();
    let mut dynamic_clean = false;
    let mut round_robin = false;
    let mut clean_tier = CleanProxyTier::Standard;

    // Recognize trailing `~clean`, `~clean_strict`, `~clean_prefer`, `~rr` regardless of tilde count
    if let Some((prefix, last)) = core.rsplit_once('~') {
        if let Some(tier) = parse_clean_suffix_token(last) {
            core = prefix;
            dynamic_clean = true;
            clean_tier = tier;
        } else if is_round_robin_token(last.trim()) {
            core = prefix;
            round_robin = true;
        }
    }

    let parts: Vec<&str> = core.split('~').map(str::trim).collect();
    match parts.as_slice() {
        // `US~sess1` (2 segments after stripping optional `~clean`)
        [cc, sess] if is_two_letter_cc(cc) => ProxyAuthRouting {
            pool: None,
            country: Some(cc.to_ascii_uppercase()),
            session_id: (!sess.is_empty()).then(|| (*sess).to_string()),
            provider: None,
            preferred_id: None,
            dynamic_clean,
            round_robin,
            clean_tier,
        },
        // `<pool>~<session_id>` (2 segments where first is a pool name)
        [pool, sess] => ProxyAuthRouting {
            pool: (!pool.is_empty()).then(|| (*pool).to_string()),
            country: None,
            session_id: (!sess.is_empty()).then(|| (*sess).to_string()),
            provider: None,
            preferred_id: None,
            dynamic_clean,
            round_robin,
            clean_tier,
        },
        // `<pool>~<COUNTRY>~<session_id>` (3 segments)
        [pool, cc, sess] => ProxyAuthRouting {
            pool: (!pool.is_empty()).then(|| (*pool).to_string()),
            country: is_two_letter_cc(cc).then(|| cc.to_ascii_uppercase()),
            session_id: (!sess.is_empty()).then(|| (*sess).to_string()),
            provider: None,
            preferred_id: None,
            dynamic_clean,
            round_robin,
            clean_tier,
        },
        // `<pool>~<COUNTRY>~<session_id>~<provider>` (4+ segments)
        [pool, cc, rest @ ..] if rest.len() >= 2 => {
            let prov = rest.last().copied().unwrap_or("");
            let sess_joined = rest[..rest.len() - 1].join("~");
            ProxyAuthRouting {
                pool: (!pool.is_empty()).then(|| (*pool).to_string()),
                country: is_two_letter_cc(cc).then(|| cc.to_ascii_uppercase()),
                session_id: (!sess_joined.is_empty()).then_some(sess_joined),
                provider: (!prov.is_empty()).then(|| prov.to_ascii_lowercase()),
                preferred_id: None,
                dynamic_clean,
                round_robin,
                clean_tier,
            }
        }
        [single] => ProxyAuthRouting {
            session_id: (!single.is_empty()).then(|| (*single).to_string()),
            dynamic_clean,
            round_robin,
            clean_tier,
            ..Default::default()
        },
        _ => ProxyAuthRouting {
            dynamic_clean,
            round_robin,
            clean_tier,
            ..Default::default()
        },
    }
}

fn parse_clean_prefix_username(username: &str) -> Option<(CleanProxyTier, &str)> {
    let lower = username.to_ascii_lowercase();
    for (prefix, tier) in [
        ("clean_strict-", CleanProxyTier::CleanStrict),
        ("clean-strict-", CleanProxyTier::CleanStrict),
        ("strict_clean-", CleanProxyTier::CleanStrict),
        ("strictclean-", CleanProxyTier::CleanStrict),
        ("preferclean-", CleanProxyTier::CleanPrefer),
        ("clean_prefer-", CleanProxyTier::CleanPrefer),
        ("dynamic_clean-", CleanProxyTier::CleanPrefer),
        ("clean-", CleanProxyTier::CleanPrefer),
    ] {
        if lower.starts_with(prefix) && username.is_char_boundary(prefix.len()) {
            return Some((tier, &username[prefix.len()..]));
        }
    }
    None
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

    if username.contains('~') {
        return Some(parse_tilde_routing(username));
    }

    if let Some(tier) = parse_clean_suffix_token(username) {
        return Some(ProxyAuthRouting {
            dynamic_clean: true,
            clean_tier: tier,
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
        .strip_prefix("rr-")
        .or_else(|| username.strip_prefix("round_robin-"))
        .or_else(|| username.strip_prefix("roundrobin-"))
        .or_else(|| username.strip_prefix("round-robin-"))
    {
        let rest_trimmed = rest.trim();
        if is_two_letter_cc(rest_trimmed) {
            return Some(ProxyAuthRouting {
                country: Some(rest_trimmed.to_ascii_uppercase()),
                round_robin: true,
                ..Default::default()
            });
        }
        if let Some((cc, prov)) = rest_trimmed.split_once('-') {
            let cc_trimmed = cc.trim();
            let prov_trimmed = prov.trim();
            if is_two_letter_cc(cc_trimmed) && !prov_trimmed.is_empty() {
                return Some(ProxyAuthRouting {
                    country: Some(cc_trimmed.to_ascii_uppercase()),
                    provider: Some(prov_trimmed.to_ascii_lowercase()),
                    round_robin: true,
                    ..Default::default()
                });
            }
        }
    }

    if let Some((tier, rest)) = parse_clean_prefix_username(username) {
        let rest_trimmed = rest.trim();
        if is_two_letter_cc(rest_trimmed) {
            return Some(ProxyAuthRouting {
                country: Some(rest_trimmed.to_ascii_uppercase()),
                dynamic_clean: true,
                clean_tier: tier,
                ..Default::default()
            });
        }
        if let Some((cc, prov)) = rest_trimmed.split_once('-') {
            let cc_trimmed = cc.trim();
            let prov_trimmed = prov.trim();
            if is_two_letter_cc(cc_trimmed) && !prov_trimmed.is_empty() {
                return Some(ProxyAuthRouting {
                    country: Some(cc_trimmed.to_ascii_uppercase()),
                    provider: Some(prov_trimmed.to_ascii_lowercase()),
                    dynamic_clean: true,
                    clean_tier: tier,
                    ..Default::default()
                });
            }
        }
    }

    if let Some(cc) = username
        .strip_prefix("cc-")
        .or_else(|| username.strip_prefix("country-"))
    {
        if let Some((cc, prov)) = parse_prefixed_cc_provider(cc) {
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

    if is_two_letter_cc(username) {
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
pub fn extract_proxy_query_from_socks5_username(username: &str) -> ProxySelectionQuery {
    let Some(routing) = parse_username_routing(username) else {
        return ProxySelectionQuery::default();
    };
    let mut q = ProxySelectionQuery {
        pool: routing.pool,
        country: routing.country,
        session_id: routing.session_id,
        provider: routing.provider,
        preferred_id: routing.preferred_id,
        dynamic_clean: routing.dynamic_clean,
        round_robin: routing.round_robin,
        ..Default::default()
    };
    q.set_clean_tier(routing.clean_tier);
    q
}

/// Strips the trailing `:password` accurately—even when `expected_password` itself contains colons!
fn strip_known_or_last_password<'a>(decoded: &'a str, expected_password: Option<&str>) -> &'a str {
    if let Some(pw) = expected_password.filter(|p| !p.is_empty()) {
        if decoded.len() > pw.len() + 1 {
            let split_idx = decoded.len() - pw.len() - 1;
            if decoded.is_char_boundary(split_idx)
                && decoded.as_bytes()[split_idx] == b':'
                && &decoded[split_idx + 1..] == pw
            {
                return decoded[..split_idx].trim();
            }
        }
    }
    decoded
        .rsplit_once(':')
        .map_or(decoded, |(user_part, _)| user_part)
        .trim()
}

fn parse_proxy_auth_routing_with_password(
    header_val: &str,
    expected_password: Option<&str>,
) -> Option<ProxyAuthRouting> {
    let mut parts = header_val.split_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let encoded = parts.next()?;
    let decoded_bytes = base64_decode(encoded)?;
    let decoded = std::str::from_utf8(&decoded_bytes).ok()?;
    let trimmed_decoded = decoded.trim();

    let user_part = strip_known_or_last_password(trimmed_decoded, expected_password);
    if user_part.is_empty() {
        return None;
    }

    if let Some(after_id) = user_part.strip_prefix("id-") {
        let unescaped = unescape_proxy_id(after_id.trim());
        if !unescaped.is_empty() {
            return Some(ProxyAuthRouting {
                preferred_id: Some(unescaped),
                ..Default::default()
            });
        }
    }

    // Backward-compatible `<pool>:<session_id>` inside `user_part` (after password was stripped)
    if let Some((pool_seg, sess_seg)) = user_part.split_once(':') {
        let p = pool_seg.trim();
        let s = sess_seg.trim();
        if !p.is_empty() && !s.is_empty() {
            return Some(ProxyAuthRouting {
                pool: Some(p.to_string()),
                session_id: Some(s.to_string()),
                ..Default::default()
            });
        }
    }

    parse_username_routing(user_part)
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
/// `expected_password`. Supports routing accounts and passwords containing colons.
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
