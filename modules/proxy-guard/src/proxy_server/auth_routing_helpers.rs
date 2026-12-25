//! Pure Token & Modifier Helpers for Inbound `:3128` Proxy Auth Routing (`auth_routing.rs`).
//!
//! Clean Architecture: Infrastructure Adapter Layer (`proxy_server`).

use crate::domain::{
    extract_inline_session_token_from_id, is_residential_pool_or_tag, is_static_or_unmetered_pool,
    normalize_iso_country, normalize_optional_country_list, normalize_region_code, CleanProxyTier,
};

#[derive(Default)]
pub(super) struct ProxyAuthRouting {
    pub pool: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub tag: Option<String>,
    pub session_id: Option<String>,
    pub provider: Option<String>,
    pub preferred_id: Option<String>,
    pub dynamic_clean: bool,
    pub round_robin: bool,
    pub clean_tier: CleanProxyTier,
    pub exclude_countries: Vec<String>,
}

pub(super) fn strip_prefix_ignore_ascii_case<'a>(
    s: &'a str,
    prefix_lower: &str,
) -> Option<&'a str> {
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

pub(super) fn parse_heavy_tag_token(tok: &str) -> Option<&'static str> {
    match tok.trim().to_ascii_lowercase().as_str() {
        "allow_heavy" | "allowheavy" | "allow-heavy" => Some("allow_heavy"),
        "unmetered" => Some("unmetered"),
        _ => None,
    }
}

pub(super) fn parse_region_routing_token(tok: &str) -> Option<String> {
    let trimmed = tok.trim();
    for prefix in ["region-", "region:", "region_", "reg-", "reg:", "reg_"] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, prefix) {
            return normalize_region_code(rest).map(str::to_string);
        }
    }
    None
}

pub(super) fn parse_exclude_countries_routing_token(tok: &str) -> Option<Vec<String>> {
    let trimmed = tok.trim();
    for prefix in [
        "excl-", "excl:", "excl_", "exclude-", "exclude:", "exclude_",
    ] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, prefix) {
            let list = normalize_optional_country_list(Some(rest));
            if !list.is_empty() && list.iter().all(|c| is_two_letter_cc(c)) {
                return Some(list);
            }
        }
    }
    None
}

fn clean_prefixed_provider_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = strip_prefix_ignore_ascii_case(trimmed, "prov-")
        .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "provider-"))
        .unwrap_or(trimmed)
        .trim();
    (!stripped.is_empty()).then(|| stripped.to_ascii_lowercase())
}

pub(super) fn parse_prefixed_region_provider(rest: &str) -> Option<(String, Option<String>)> {
    let rest_trimmed = rest.trim();
    if let Some(reg) = normalize_region_code(rest_trimmed) {
        return Some((reg.to_string(), None));
    }
    if let Some((reg_part, prov)) = rest_trimmed.split_once('-') {
        if let (Some(reg), Some(clean_prov)) = (
            normalize_region_code(reg_part),
            clean_prefixed_provider_token(prov),
        ) {
            return Some((reg.to_string(), Some(clean_prov)));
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

/// Parses `id-<proxy_id>` plus any trailing `~prov-<p>`, `~cc-<CC>`, `~country-<CC>`,
/// `~pool-<pool>`, `~region-<REG>`, or `~excl-<CC,CC>` modifiers so `:3128` bridging preserves caller scope.
pub(super) fn parse_id_routing(after_id: &str) -> Option<ProxyAuthRouting> {
    let mut core = after_id.trim();
    let mut provider: Option<String> = None;
    let mut country: Option<String> = None;
    let mut pool: Option<String> = None;
    let mut region: Option<String> = None;
    let mut exclude_countries: Vec<String> = Vec::new();

    while let Some((head, tail)) = core.rsplit_once('~') {
        let t = tail.trim();
        if exclude_countries.is_empty() {
            if let Some(excl) = parse_exclude_countries_routing_token(t) {
                exclude_countries = excl;
                core = head.trim();
                continue;
            }
        }
        if provider.is_none() {
            if let Some(p) = strip_prefix_ignore_ascii_case(t, "prov-")
                .or_else(|| strip_prefix_ignore_ascii_case(t, "provider-"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                provider = Some(p.to_ascii_lowercase());
                core = head.trim();
                continue;
            }
        }
        if country.is_none() {
            if let Some(raw_cc) = strip_prefix_ignore_ascii_case(t, "cc-")
                .or_else(|| strip_prefix_ignore_ascii_case(t, "country-"))
                .and_then(parse_country_or_csv_token)
            {
                country = Some(raw_cc);
                core = head.trim();
                continue;
            }
        }
        if pool.is_none() {
            if let Some(raw_pool) = strip_prefix_ignore_ascii_case(t, "pool-")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                pool = Some(raw_pool.to_string());
                core = head.trim();
                continue;
            }
        }
        if region.is_none() {
            if let Some(reg) = parse_region_routing_token(t) {
                region = Some(reg);
                core = head.trim();
                continue;
            }
        }
        break;
    }

    let unescaped = unescape_proxy_id(core);
    if unescaped.is_empty() {
        return None;
    }
    Some(ProxyAuthRouting {
        preferred_id: Some(unescaped),
        provider,
        country,
        pool,
        region,
        exclude_countries,
        ..Default::default()
    })
}

pub(super) fn parse_clean_suffix_token(tok: &str) -> Option<CleanProxyTier> {
    match tok.trim().to_ascii_lowercase().as_str() {
        "clean_strict" | "clean-strict" | "strict_clean" | "strict-clean" | "strictclean" => {
            Some(CleanProxyTier::CleanStrict)
        }
        "clean" | "clean_prefer" | "clean-prefer" | "prefer_clean" | "preferclean"
        | "dynamic_clean" | "clean_balance" => Some(CleanProxyTier::CleanPrefer),
        _ => None,
    }
}

pub(super) fn is_round_robin_token(s: &str) -> bool {
    let t = s.trim();
    t.eq_ignore_ascii_case("rr")
        || t.eq_ignore_ascii_case("round_robin")
        || t.eq_ignore_ascii_case("roundrobin")
        || t.eq_ignore_ascii_case("round-robin")
}

pub(super) fn is_two_letter_cc(s: &str) -> bool {
    let t = s.trim();
    t.len() == 2 && t.chars().all(|c| c.is_ascii_alphabetic())
}

/// Normalizes a single 2-letter ISO code, recognized country alias (`Japan`, `USA`, `UK`),
/// or comma/pipe-separated multi-country token (`JP,KR`) into canonical uppercase CSV (`"JP"` or `"JP,KR"`).
pub(super) fn parse_country_or_csv_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains([',', '|']) {
        let list = normalize_optional_country_list(Some(trimmed));
        if !list.is_empty() && list.iter().all(|c| is_two_letter_cc(c)) {
            return Some(list.join(","));
        }
        return None;
    }
    if is_two_letter_cc(trimmed) {
        return Some(normalize_iso_country(trimmed));
    }
    let norm = normalize_iso_country(trimmed);
    (norm.len() == 2
        && norm.bytes().all(|b| b.is_ascii_uppercase())
        && norm != trimmed.to_ascii_uppercase())
    .then_some(norm)
}

pub(super) fn parse_prefixed_cc_provider(rest: &str) -> Option<(String, Option<String>)> {
    let rest_trimmed = rest.trim();
    if let Some(cc) = parse_country_or_csv_token(rest_trimmed) {
        return Some((cc, None));
    }
    if let Some((cc_raw, prov)) = rest_trimmed.split_once('-') {
        if let (Some(cc), Some(clean_prov)) = (
            parse_country_or_csv_token(cc_raw),
            clean_prefixed_provider_token(prov),
        ) {
            return Some((cc, Some(clean_prov)));
        }
    }
    None
}

pub(super) fn is_known_pool_token(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    low == "default" || is_residential_pool_or_tag(&low) || is_static_or_unmetered_pool(&low)
}

/// Parses inline `<prefix>-cc-<CC>` / `<prefix>-country-<CC>` usernames on `:3128`
/// (e.g. `user-cc-jp`, `static_ip-country-kr`, `worker1-session-abc-cc-de`).
pub(super) fn parse_inline_cc_marker_username(username: &str) -> Option<ProxyAuthRouting> {
    let lower = username.to_ascii_lowercase();
    for marker in ["-cc-", "_cc_", "-country-", "_country-", "_country_"] {
        let Some(pos) = lower.find(marker) else {
            continue;
        };
        if pos == 0 {
            continue;
        }
        let prefix = username[..pos].trim();
        let after = &username[pos + marker.len()..];
        let cc_raw: String = after
            .chars()
            .take_while(char::is_ascii_alphabetic)
            .collect();
        let Some(cc) = parse_country_or_csv_token(&cc_raw) else {
            continue;
        };
        let pool = is_known_pool_token(prefix).then(|| prefix.to_string());
        let session_id = extract_inline_session_token_from_id(username)
            .map(str::to_string)
            .or_else(|| pool.is_none().then(|| prefix.to_string()));
        return Some(ProxyAuthRouting {
            pool,
            country: Some(cc),
            session_id,
            ..Default::default()
        });
    }
    None
}

/// Parses colon-separated `Proxy-Authorization` usernames like `country:JP`, `cc:KR`,
/// `region:EU`, `static_ip:JP`, or `<pool>:<session_id>`.
pub(super) fn parse_colon_user_routing(left: &str, right: &str) -> Option<ProxyAuthRouting> {
    let p = left.trim();
    let s = right.trim();
    if p.is_empty() || s.is_empty() {
        return None;
    }
    if p.eq_ignore_ascii_case("country") || p.eq_ignore_ascii_case("cc") {
        if let Some(cc) = parse_country_or_csv_token(s) {
            return Some(ProxyAuthRouting {
                country: Some(cc),
                ..Default::default()
            });
        }
    }
    if p.eq_ignore_ascii_case("region") || p.eq_ignore_ascii_case("reg") {
        if let Some(reg) = normalize_region_code(s) {
            return Some(ProxyAuthRouting {
                region: Some(reg.to_string()),
                ..Default::default()
            });
        }
    }
    if is_known_pool_token(p) {
        if let Some(cc) = parse_country_or_csv_token(s) {
            return Some(ProxyAuthRouting {
                pool: Some(p.to_string()),
                country: Some(cc),
                ..Default::default()
            });
        }
    }
    Some(ProxyAuthRouting {
        pool: Some(p.to_string()),
        session_id: Some(s.to_string()),
        ..Default::default()
    })
}
