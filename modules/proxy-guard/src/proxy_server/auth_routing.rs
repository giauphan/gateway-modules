//! Inbound Proxy Authentication and Routing Parser (`Proxy-Authorization` & SOCKS5 RFC 1929).
//!
//! Clean Architecture: Infrastructure Adapter Layer.

use super::utils::base64_decode;
use crate::domain::{
    normalize_region_code, CleanProxyTier, ProxyRotationStrategy, ProxySelectionQuery,
};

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
                        if routing.region.is_some() && query.region.is_none() {
                            query.region = routing.region;
                        }
                        if routing.tag.is_some() && query.tag.is_none() {
                            query.tag = routing.tag;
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
                "x-proxy-country" => {
                    if !val_trimmed.is_empty() {
                        query.country = Some(val_trimmed.to_string());
                    }
                }
                "x-proxy-region" => {
                    if !val_trimmed.is_empty() {
                        query.region = Some(
                            normalize_region_code(val_trimmed)
                                .unwrap_or(val_trimmed)
                                .to_string(),
                        );
                    }
                }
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
    region: Option<String>,
    tag: Option<String>,
    session_id: Option<String>,
    provider: Option<String>,
    preferred_id: Option<String>,
    dynamic_clean: bool,
    round_robin: bool,
    clean_tier: CleanProxyTier,
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix_lower: &str) -> Option<&'a str> {
    if s.len() < prefix_lower.len() {
        return None;
    }
    let head = s.as_bytes().get(..prefix_lower.len())?;
    if head.eq_ignore_ascii_case(prefix_lower.as_bytes()) && s.is_char_boundary(prefix_lower.len())
    {
        Some(&s[prefix_lower.len()..])
    } else {
        None
    }
}

fn parse_heavy_tag_token(tok: &str) -> Option<&'static str> {
    match tok.trim().to_ascii_lowercase().as_str() {
        "allow_heavy" | "allowheavy" | "allow-heavy" => Some("allow_heavy"),
        "unmetered" => Some("unmetered"),
        _ => None,
    }
}

fn parse_region_routing_token(tok: &str) -> Option<String> {
    let trimmed = tok.trim();
    for prefix in ["region-", "region:", "region_", "reg-", "reg:", "reg_"] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, prefix) {
            return normalize_region_code(rest).map(str::to_string);
        }
    }
    None
}

fn parse_prefixed_region_provider(rest: &str) -> Option<(String, Option<String>)> {
    let rest_trimmed = rest.trim();
    if let Some(reg) = normalize_region_code(rest_trimmed) {
        return Some((reg.to_string(), None));
    }
    if let Some((reg_part, prov)) = rest_trimmed.split_once('-') {
        let prov_trimmed = prov.trim();
        if let Some(reg) = normalize_region_code(reg_part) {
            if !prov_trimmed.is_empty() {
                return Some((reg.to_string(), Some(prov_trimmed.to_ascii_lowercase())));
            }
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

fn parse_id_routing(after_id: &str) -> Option<ProxyAuthRouting> {
    let trimmed = after_id.trim();
    let (raw_id, provider) = match trimmed.rsplit_once('~') {
        Some((id_part, tail)) => match strip_prefix_ignore_ascii_case(tail.trim(), "prov-")
            .or_else(|| strip_prefix_ignore_ascii_case(tail.trim(), "provider-"))
        {
            Some(p) if !p.trim().is_empty() => {
                (id_part.trim(), Some(p.trim().to_ascii_lowercase()))
            }
            _ => (trimmed, None),
        },
        None => (trimmed, None),
    };
    let unescaped = unescape_proxy_id(raw_id);
    if unescaped.is_empty() {
        return None;
    }
    Some(ProxyAuthRouting {
        preferred_id: Some(unescaped),
        provider,
        ..Default::default()
    })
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

fn is_round_robin_token(s: &str) -> bool {
    let t = s.trim();
    t.eq_ignore_ascii_case("rr")
        || t.eq_ignore_ascii_case("round_robin")
        || t.eq_ignore_ascii_case("roundrobin")
        || t.eq_ignore_ascii_case("round-robin")
}

fn is_two_letter_cc(s: &str) -> bool {
    let t = s.trim();
    t.len() == 2 && t.chars().all(|c| c.is_ascii_alphabetic())
}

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
    let mut tag: Option<String> = None;
    let mut trailing_region: Option<String> = None;
    let mut dynamic_clean = false;
    let mut round_robin = false;
    let mut clean_tier = CleanProxyTier::Standard;

    while let Some((prefix, last)) = core.rsplit_once('~') {
        if !dynamic_clean {
            if let Some(tier) = parse_clean_suffix_token(last) {
                core = prefix;
                dynamic_clean = true;
                clean_tier = tier;
                continue;
            }
        }
        if !round_robin && is_round_robin_token(last) {
            core = prefix;
            round_robin = true;
            continue;
        }
        if tag.is_none() {
            if let Some(heavy_tag) = parse_heavy_tag_token(last) {
                core = prefix;
                tag = Some(heavy_tag.to_string());
                continue;
            }
        }
        if trailing_region.is_none() {
            if let Some(reg) = parse_region_routing_token(last) {
                core = prefix;
                trailing_region = Some(reg);
                continue;
            }
        }
        break;
    }

    let parts: Vec<&str> = core.split('~').map(str::trim).collect();
    match parts.as_slice() {
        ["", loc] if is_two_letter_cc(loc) || parse_region_routing_token(loc).is_some() => {
            ProxyAuthRouting {
                pool: None,
                country: is_two_letter_cc(loc).then(|| loc.to_ascii_uppercase()),
                region: parse_region_routing_token(loc).or(trailing_region),
                tag,
                session_id: None,
                provider: None,
                preferred_id: None,
                dynamic_clean,
                round_robin,
                clean_tier,
            }
        }
        [loc, sess] if is_two_letter_cc(loc) || parse_region_routing_token(loc).is_some() => {
            ProxyAuthRouting {
                pool: None,
                country: is_two_letter_cc(loc).then(|| loc.to_ascii_uppercase()),
                region: parse_region_routing_token(loc).or(trailing_region),
                tag,
                session_id: (!sess.is_empty()).then(|| (*sess).to_string()),
                provider: None,
                preferred_id: None,
                dynamic_clean,
                round_robin,
                clean_tier,
            }
        }
        [pool, loc]
            if !pool.is_empty()
                && (is_two_letter_cc(loc) || parse_region_routing_token(loc).is_some()) =>
        {
            ProxyAuthRouting {
                pool: Some((*pool).to_string()),
                country: is_two_letter_cc(loc).then(|| loc.to_ascii_uppercase()),
                region: parse_region_routing_token(loc).or(trailing_region),
                tag,
                session_id: None,
                provider: None,
                preferred_id: None,
                dynamic_clean,
                round_robin,
                clean_tier,
            }
        }
        [pool, sess] => ProxyAuthRouting {
            pool: (!pool.is_empty()).then(|| (*pool).to_string()),
            country: None,
            region: trailing_region,
            tag,
            session_id: (!sess.is_empty()).then(|| (*sess).to_string()),
            provider: None,
            preferred_id: None,
            dynamic_clean,
            round_robin,
            clean_tier,
        },
        [pool, loc, sess] => ProxyAuthRouting {
            pool: (!pool.is_empty()).then(|| (*pool).to_string()),
            country: is_two_letter_cc(loc).then(|| loc.to_ascii_uppercase()),
            region: parse_region_routing_token(loc).or(trailing_region),
            tag,
            session_id: (!sess.is_empty()).then(|| (*sess).to_string()),
            provider: None,
            preferred_id: None,
            dynamic_clean,
            round_robin,
            clean_tier,
        },
        [pool, loc, rest @ ..] if rest.len() >= 2 => {
            let prov = rest.last().copied().unwrap_or("");
            let sess_joined = rest[..rest.len() - 1].join("~");
            ProxyAuthRouting {
                pool: (!pool.is_empty()).then(|| (*pool).to_string()),
                country: is_two_letter_cc(loc).then(|| loc.to_ascii_uppercase()),
                region: parse_region_routing_token(loc).or(trailing_region),
                tag,
                session_id: (!sess_joined.is_empty()).then_some(sess_joined),
                provider: (!prov.is_empty()).then(|| prov.to_ascii_lowercase()),
                preferred_id: None,
                dynamic_clean,
                round_robin,
                clean_tier,
            }
        }
        [single] => {
            if is_two_letter_cc(single) {
                ProxyAuthRouting {
                    country: Some(single.to_ascii_uppercase()),
                    region: trailing_region,
                    tag,
                    dynamic_clean,
                    round_robin,
                    clean_tier,
                    ..Default::default()
                }
            } else if let Some(reg) = parse_region_routing_token(single) {
                ProxyAuthRouting {
                    region: Some(reg),
                    tag,
                    dynamic_clean,
                    round_robin,
                    clean_tier,
                    ..Default::default()
                }
            } else {
                ProxyAuthRouting {
                    region: trailing_region,
                    tag,
                    session_id: (!single.is_empty()).then(|| (*single).to_string()),
                    dynamic_clean,
                    round_robin,
                    clean_tier,
                    ..Default::default()
                }
            }
        }
        _ => ProxyAuthRouting {
            region: trailing_region,
            tag,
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

    if let Some(after_id) = strip_prefix_ignore_ascii_case(username, "id-") {
        if let Some(parsed_id) = parse_id_routing(after_id) {
            return Some(parsed_id);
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

    if let Some((tier, rest)) = parse_clean_prefix_username(username) {
        if let Some(reg_rest) = strip_prefix_ignore_ascii_case(rest, "region-")
            .or_else(|| strip_prefix_ignore_ascii_case(rest, "reg-"))
        {
            if let Some((reg, prov)) = parse_prefixed_region_provider(reg_rest) {
                return Some(ProxyAuthRouting {
                    region: Some(reg),
                    provider: prov,
                    dynamic_clean: true,
                    clean_tier: tier,
                    ..Default::default()
                });
            }
        }
        if let Some((cc, prov)) = parse_prefixed_cc_provider(rest) {
            return Some(ProxyAuthRouting {
                country: Some(cc),
                provider: prov,
                dynamic_clean: true,
                clean_tier: tier,
                ..Default::default()
            });
        }
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(username, "rr-")
        .or_else(|| strip_prefix_ignore_ascii_case(username, "round_robin-"))
        .or_else(|| strip_prefix_ignore_ascii_case(username, "roundrobin-"))
        .or_else(|| strip_prefix_ignore_ascii_case(username, "round-robin-"))
    {
        if let Some(reg_rest) = strip_prefix_ignore_ascii_case(rest, "region-")
            .or_else(|| strip_prefix_ignore_ascii_case(rest, "reg-"))
        {
            if let Some((reg, prov)) = parse_prefixed_region_provider(reg_rest) {
                return Some(ProxyAuthRouting {
                    region: Some(reg),
                    provider: prov,
                    round_robin: true,
                    ..Default::default()
                });
            }
        }
        if let Some((cc, prov)) = parse_prefixed_cc_provider(rest) {
            return Some(ProxyAuthRouting {
                country: Some(cc),
                provider: prov,
                round_robin: true,
                ..Default::default()
            });
        }
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(username, "region-")
        .or_else(|| strip_prefix_ignore_ascii_case(username, "reg-"))
    {
        if let Some((reg, prov)) = parse_prefixed_region_provider(rest) {
            return Some(ProxyAuthRouting {
                region: Some(reg),
                provider: prov,
                ..Default::default()
            });
        }
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(username, "cc-")
        .or_else(|| strip_prefix_ignore_ascii_case(username, "country-"))
    {
        if let Some((cc, prov)) = parse_prefixed_cc_provider(rest) {
            return Some(ProxyAuthRouting {
                country: Some(cc),
                provider: prov,
                ..Default::default()
            });
        }
    }

    if let Some(prov) = strip_prefix_ignore_ascii_case(username, "provider-")
        .or_else(|| strip_prefix_ignore_ascii_case(username, "prov-"))
    {
        let prov_trimmed = prov.trim();
        if !prov_trimmed.is_empty() {
            return Some(ProxyAuthRouting {
                provider: Some(prov_trimmed.to_ascii_lowercase()),
                ..Default::default()
            });
        }
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(username, "session-") {
        let trimmed_rest = rest.trim();
        if !trimmed_rest.is_empty() {
            return Some(ProxyAuthRouting {
                session_id: Some(trimmed_rest.to_string()),
                ..Default::default()
            });
        }
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(username, "tag-") {
        let tag_trimmed = rest.trim();
        if !tag_trimmed.is_empty() {
            return Some(ProxyAuthRouting {
                tag: Some(tag_trimmed.to_string()),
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

pub fn extract_proxy_query_from_socks5_username(username: &str) -> ProxySelectionQuery {
    let Some(routing) = parse_username_routing(username) else {
        return ProxySelectionQuery::default();
    };
    let mut q = ProxySelectionQuery {
        pool: routing.pool,
        country: routing.country,
        region: routing.region,
        tag: routing.tag,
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

    if let Some(after_id) = strip_prefix_ignore_ascii_case(user_part, "id-") {
        if let Some(parsed_id) = parse_id_routing(after_id) {
            return Some(parsed_id);
        }
    }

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
        };
        let mut parts = val.split_whitespace();
        let Some(scheme) = parts.next() else {
            continue;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            continue;
        };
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

#[cfg(test)]
#[path = "auth_routing_tests.rs"]
mod tests;
