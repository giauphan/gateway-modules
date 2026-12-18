//! Pure Parsing & Username Adaptation Helpers for Upstream Proxies.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain::proxy`).

use super::proxy::{ProxyAuth, ProxyProtocol};
use super::proxy_region::{is_unambiguous_region_token, normalize_region_code};
use super::proxy_tls_sni::extract_tls_sni_from_url_query;

pub(crate) type ParsedProxyComponents = (
    ProxyProtocol,
    String,
    u16,
    Option<ProxyAuth>,
    Option<String>,
    Option<String>,
);

pub(crate) fn is_rayobyte_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "rayobyte.com" || h.ends_with(".rayobyte.com")
}

pub(crate) fn is_rayobyte_password_routed_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    (h == "rayobyte.com" || h.ends_with(".rayobyte.com")) && !h.starts_with("dc.")
}

pub(crate) fn compute_proxy_id(
    host: &str,
    port: u16,
    auth: Option<&ProxyAuth>,
    country: Option<&str>,
) -> String {
    let Some(a) = auth else {
        return format!("{host}:{port}");
    };
    let password_routed = extract_country_from_username(&a.username).is_none()
        && (extract_country_from_username(&a.password).is_some()
            || is_rayobyte_password_routed_host(host));
    if password_routed {
        if let Some(cc) = country.map(str::trim).filter(|s| !s.is_empty()) {
            return format!(
                "{host}:{port}:{}-country-{}",
                a.username,
                cc.to_ascii_uppercase()
            );
        }
    }
    format!("{host}:{port}:{}", a.username)
}

pub(crate) fn extract_country_from_auth(auth: &ProxyAuth) -> Option<String> {
    extract_country_from_username(&auth.username)
        .or_else(|| extract_country_from_username(&auth.password))
}

pub(crate) fn infer_proxy_tier_tag(host: &str, username: Option<&str>) -> Option<&'static str> {
    let h = host.to_ascii_lowercase();
    let u = username.unwrap_or("").to_ascii_lowercase();
    if h.starts_with("dc.") || u.starts_with("user-dc") || u.contains("-dc_") || u.contains("_dc_")
    {
        Some("datacenter")
    } else if super::proxy_types::is_residential_provider_host(&h)
        || (is_rayobyte_host(&h) && !h.starts_with("dc."))
        || u.starts_with("customer-")
        || u.contains("resi")
    {
        Some("residential")
    } else {
        None
    }
}

pub(crate) fn is_country_acronym(s: &str) -> bool {
    let t = s.trim();
    t.len() == 2 && t.chars().all(|c| c.is_ascii_alphabetic())
}

pub fn normalize_iso_country(code: &str) -> String {
    let upper = code.trim().to_ascii_uppercase();
    match upper.as_str() {
        "UK" | "GBR" | "GREAT BRITAIN" | "UNITED KINGDOM" | "ENGLAND" | "BRITAIN" => {
            "GB".to_string()
        }
        "USA" | "UNITED STATES" | "AMERICA" | "U.S." | "U.S.A." => "US".to_string(),
        "CAN" | "CANADA" => "CA".to_string(),
        "JPN" | "JAPAN" => "JP".to_string(),
        "KOR" | "KOREA" | "SOUTH KOREA" | "KRW" => "KR".to_string(),
        "SGP" | "SINGAPORE" => "SG".to_string(),
        "DEU" | "GER" | "GERMANY" => "DE".to_string(),
        "FRA" | "FRANCE" => "FR".to_string(),
        "HKG" | "HONG KONG" | "HONGKONG" => "HK".to_string(),
        "TWN" | "TAIWAN" => "TW".to_string(),
        "VNM" | "VIETNAM" | "VIET NAM" => "VN".to_string(),
        "AUS" | "AUSTRALIA" => "AU".to_string(),
        "NLD" | "NETHERLANDS" | "HOLLAND" => "NL".to_string(),
        _ => upper,
    }
}

pub fn countries_match(a: &str, b: &str) -> bool {
    normalize_iso_country(a) == normalize_iso_country(b)
}

pub(crate) fn infer_provider_host_country(host: &str) -> Option<String> {
    let lower = host.trim().to_ascii_lowercase();
    if lower.ends_with(".surfshark.com") || lower.ends_with(".totallyacdn.com") {
        let first_label = lower.split('.').next()?;
        let (cc_prefix, _) = first_label.split_once('-')?;
        if cc_prefix.len() == 2 && cc_prefix.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Some(if cc_prefix == "uk" {
                "GB".to_string()
            } else {
                cc_prefix.to_ascii_uppercase()
            });
        }
    }
    None
}

pub fn parse_country_input(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in &["-cc-", "_cc_"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let cc = rest.trim();
            if is_country_acronym(cc) {
                return Some((cc.to_ascii_uppercase(), true));
            }
        }
    }
    Some((trimmed.to_ascii_uppercase(), false))
}

pub(crate) fn strip_cli_proxy_prefix(raw: &str) -> &str {
    let mut s = raw.trim();
    if let Some(rest) = s
        .strip_prefix("curl")
        .filter(|r| r.starts_with(char::is_whitespace))
    {
        s = rest.trim_start();
        for (idx, _) in s.match_indices(char::is_whitespace) {
            let tail = s[idx..].trim_start();
            if tail.starts_with("--proxy=")
                || tail.starts_with("-x=")
                || tail
                    .strip_prefix("--proxy")
                    .is_some_and(|r| r.starts_with(char::is_whitespace))
                || tail
                    .strip_prefix("-x")
                    .is_some_and(|r| r.starts_with(char::is_whitespace))
            {
                s = tail;
                break;
            }
        }
    }
    for flag in ["--proxy=", "-x="] {
        if let Some(rest) = s.strip_prefix(flag) {
            s = rest.trim_start();
            break;
        }
    }
    for flag in ["--proxy", "-x"] {
        if let Some(rest) = s
            .strip_prefix(flag)
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            s = rest.trim_start();
            break;
        }
    }
    if s.starts_with('"') || s.starts_with('\'') {
        let quote = s.as_bytes()[0] as char;
        if let Some(end_idx) = s[1..].find(quote) {
            s = s[1..1 + end_idx].trim();
        }
    } else if s.contains(char::is_whitespace) {
        s = s.split_whitespace().next().unwrap_or(s);
    }
    s
}

pub(crate) fn extract_cli_proxy_auth(raw: &str) -> Option<ProxyAuth> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        let cred_raw = if let Some(rest) = tok
            .strip_prefix("--proxy-user=")
            .or_else(|| tok.strip_prefix("-U="))
            .or_else(|| tok.strip_prefix("--user="))
            .or_else(|| tok.strip_prefix("-u="))
        {
            Some(rest)
        } else if matches!(tok, "-U" | "--proxy-user" | "-u" | "--user") && i + 1 < tokens.len() {
            i += 1;
            Some(tokens[i])
        } else {
            None
        };
        if let Some(raw_cred) = cred_raw {
            let unquoted = raw_cred.trim_matches(['"', '\'']);
            if let Some((u, p)) = unquoted.split_once(':') {
                if !u.is_empty() {
                    return Some(ProxyAuth {
                        username: url_decode(u),
                        password: url_decode(p),
                    });
                }
            }
        }
        i += 1;
    }
    None
}

pub(crate) type SplitInlineGeo = (&'static str, Option<String>);

fn classify_inline_geo_marker(marker: &str) -> Option<SplitInlineGeo> {
    let trimmed = marker.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_unambiguous_region_token(trimmed) {
        if let Some(reg) = normalize_region_code(trimmed) {
            return Some(("region", Some(reg.to_string())));
        }
        return Some(("region_auto", None));
    }
    if is_country_acronym(trimmed) {
        return Some(("country", Some(trimmed.to_ascii_uppercase())));
    }
    None
}

pub(crate) fn split_inline_geo_and_tag(
    s: &str,
) -> (&str, Option<String>, Option<String>, Option<String>) {
    if let Some((base, frag)) = s.rsplit_once('#') {
        let after_userinfo = base.rfind('@').map(|idx| &base[idx + 1..]).unwrap_or(base);
        let frag_trimmed = frag.trim();
        if !base.trim().is_empty() && !after_userinfo.is_empty() {
            match classify_inline_geo_marker(frag_trimmed) {
                Some(("country", cc)) => return (base.trim(), cc, None, None),
                Some(("region", reg)) => return (base.trim(), None, reg, None),
                Some(("region_auto", _)) => return (base.trim(), None, None, None),
                _ => {}
            }
            let tag = (!frag_trimmed.is_empty()).then(|| frag_trimmed.to_string());
            return (base.trim(), None, None, tag);
        }
    }
    if let Some((base, suffix)) = s.rsplit_once('|') {
        if !base.trim().is_empty() {
            match classify_inline_geo_marker(suffix) {
                Some(("country", cc)) => return (base.trim(), cc, None, None),
                Some(("region", reg)) => return (base.trim(), None, reg, None),
                _ => {}
            }
        }
    }
    if let Some((prefix, rest)) = s.split_once('|') {
        if !rest.trim().is_empty() {
            match classify_inline_geo_marker(prefix) {
                Some(("country", cc)) => return (rest.trim(), cc, None, None),
                Some(("region", reg)) => return (rest.trim(), None, reg, None),
                _ => {}
            }
        }
    }
    (s, None, None, None)
}

fn format_ip_host(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

pub(crate) fn parse_proxy_components(s: &str) -> Result<ParsedProxyComponents, String> {
    if s.contains("://") {
        let parts: Vec<&str> = s.splitn(2, "://").collect();
        let protocol = ProxyProtocol::parse(parts[0]);
        let rest = parts[1];

        let (auth, host_port) = if let Some(idx) = rest.rfind('@') {
            let auth_part = &rest[..idx];
            let hp = &rest[idx + 1..];
            let creds: Vec<&str> = auth_part.splitn(2, ':').collect();
            let auth = if creds.len() == 2 {
                let decoded_user = url_decode(creds[0]);
                if decoded_user.trim().is_empty() || has_malformed_auth_username(&decoded_user) {
                    return Err("Proxy username cannot be empty or malformed".to_string());
                }
                Some(ProxyAuth {
                    username: decoded_user,
                    password: url_decode(creds[1]),
                })
            } else {
                None
            };
            (auth, hp)
        } else {
            (None, rest)
        };

        let parsed_tls_sni = match host_port.split_once('?') {
            Some((_, query)) => extract_tls_sni_from_url_query(query)?,
            None => None,
        };

        let clean_hp = host_port.split(['/', '?', '#']).next().unwrap_or(host_port);
        if auth.is_none() && !clean_hp.starts_with('[') {
            let segments: Vec<&str> = clean_hp.split(':').collect();
            if segments.len() == 4 && !segments[0].is_empty() && !segments[2].is_empty() {
                let port: u16 = segments[1]
                    .parse()
                    .map_err(|_| "Invalid proxy port".to_string())?;
                let colon_auth = Some(ProxyAuth {
                    username: url_decode(segments[2]),
                    password: url_decode(segments[3]),
                });
                return Ok((
                    protocol,
                    segments[0].to_string(),
                    port,
                    colon_auth,
                    None,
                    parsed_tls_sni,
                ));
            }
            if segments.len() == 5
                && !segments[0].is_empty()
                && !segments[2].is_empty()
                && is_country_acronym(segments[4])
            {
                let port: u16 = segments[1]
                    .parse()
                    .map_err(|_| "Invalid proxy port".to_string())?;
                let colon_auth = Some(ProxyAuth {
                    username: url_decode(segments[2]),
                    password: url_decode(segments[3]),
                });
                return Ok((
                    protocol,
                    segments[0].to_string(),
                    port,
                    colon_auth,
                    Some(segments[4].to_ascii_uppercase()),
                    parsed_tls_sni,
                ));
            }
        }
        let (host, port) = parse_host_port(clean_hp)?;

        Ok((protocol, host, port, auth, None, parsed_tls_sni))
    } else if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        Ok((
            ProxyProtocol::Http,
            format_ip_host(ip),
            8080,
            None,
            None,
            None,
        ))
    } else if s.starts_with('[') {
        let (host, remainder) = if let Some(close_idx) = s.find(']') {
            (s[..=close_idx].to_string(), &s[close_idx + 1..])
        } else {
            return Err("Mismatched brackets in IPv6 address".to_string());
        };
        if remainder.is_empty() {
            let inner = &host[1..host.len().saturating_sub(1)];
            inner
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| "Invalid IPv6 proxy address".to_string())?;
            return Ok((ProxyProtocol::Http, host, 8080, None, None, None));
        }
        let rest = remainder
            .strip_prefix(':')
            .ok_or_else(|| "Invalid IPv6 proxy format".to_string())?;
        let segments: Vec<&str> = rest.split(':').collect();
        match segments.len() {
            1 => {
                let port: u16 = segments[0]
                    .parse()
                    .map_err(|_| "Invalid proxy port".to_string())?;
                Ok((ProxyProtocol::Http, host, port, None, None, None))
            }
            3 => {
                let port: u16 = segments[0]
                    .parse()
                    .map_err(|_| "Invalid proxy port".to_string())?;
                let auth = Some(ProxyAuth {
                    username: segments[1].to_string(),
                    password: segments[2].to_string(),
                });
                Ok((ProxyProtocol::Http, host, port, auth, None, None))
            }
            4 if is_country_acronym(segments[3]) => {
                let port: u16 = segments[0]
                    .parse()
                    .map_err(|_| "Invalid proxy port".to_string())?;
                let auth = Some(ProxyAuth {
                    username: segments[1].to_string(),
                    password: segments[2].to_string(),
                });
                Ok((
                    ProxyProtocol::Http,
                    host,
                    port,
                    auth,
                    Some(segments[3].to_ascii_uppercase()),
                    None,
                ))
            }
            _ => Err(
                "Invalid IPv6 proxy format. Expected '[ipv6]:port' or '[ipv6]:port:user:pass[:CC]'"
                    .to_string(),
            ),
        }
    } else if let Some(at_idx) = s.rfind('@').filter(|&idx| {
        let before = &s[..idx];
        let after = &s[idx + 1..];
        let is_vendor_host_port_prefix = {
            let segs: Vec<&str> = s.splitn(4, ':').collect();
            segs.len() == 4
                && !segs[0].is_empty()
                && !segs[0].contains('@')
                && !segs[2].contains('@')
                && segs[1].parse::<u16>().is_ok()
        };
        !is_vendor_host_port_prefix
            && before.contains(':')
            && (after.parse::<std::net::IpAddr>().is_ok()
                || after.contains(':')
                || after.starts_with('['))
    }) {
        let auth_part = &s[..at_idx];
        let hp = &s[at_idx + 1..];
        let creds: Vec<&str> = auth_part.splitn(2, ':').collect();
        let auth = if creds.len() == 2 && !creds[0].is_empty() {
            Some(ProxyAuth {
                username: url_decode(creds[0]),
                password: url_decode(creds[1]),
            })
        } else {
            return Err("Invalid proxy credentials before '@'".to_string());
        };
        let (host, port) = if let Ok(ip) = hp.parse::<std::net::IpAddr>() {
            (format_ip_host(ip), 8080)
        } else if hp.contains(':') || hp.starts_with('[') {
            parse_host_port(hp)?
        } else {
            return Err(
                "Invalid proxy format. Expected 'protocol://host:port' or 'host:port:user:pass[:CC]'"
                    .to_string(),
            );
        };
        Ok((ProxyProtocol::Http, host, port, auth, None, None))
    } else {
        let segments: Vec<&str> = s.split(':').collect();
        match segments.len() {
            2 => {
                let host = segments[0].to_string();
                let port: u16 = segments[1]
                    .parse()
                    .map_err(|_| "Invalid proxy port".to_string())?;
                Ok((ProxyProtocol::Http, host, port, None, None, None))
            }
            4 => {
                let host = segments[0].to_string();
                let port: u16 = segments[1]
                    .parse()
                    .map_err(|_| "Invalid proxy port".to_string())?;
                let auth = Some(ProxyAuth {
                    username: segments[2].to_string(),
                    password: segments[3].to_string(),
                });
                Ok((ProxyProtocol::Http, host, port, auth, None, None))
            }
            5 if is_country_acronym(segments[4]) => {
                let host = segments[0].to_string();
                let port: u16 = segments[1]
                    .parse()
                    .map_err(|_| "Invalid proxy port".to_string())?;
                let auth = Some(ProxyAuth {
                    username: segments[2].to_string(),
                    password: segments[3].to_string(),
                });
                Ok((
                    ProxyProtocol::Http,
                    host,
                    port,
                    auth,
                    Some(segments[4].to_ascii_uppercase()),
                    None,
                ))
            }
            _ => Err(
                "Invalid proxy format. Expected 'protocol://host:port' or 'host:port:user:pass[:CC]'"
                    .to_string(),
            ),
        }
    }
}

pub(crate) fn is_bracketed_ipv6_prefix(s: &str) -> bool {
    if !s.starts_with('[') {
        return false;
    }
    match s.find(']') {
        Some(close_idx) => s[1..close_idx].contains(':'),
        None => true,
    }
}

fn parse_host_port(hp: &str) -> Result<(String, u16), String> {
    if is_bracketed_ipv6_prefix(hp) {
        if let Some(close_idx) = hp.find(']') {
            let host = hp[..=close_idx].to_string();
            let remainder = &hp[close_idx + 1..];
            let port = if let Some(stripped) = remainder.strip_prefix(':') {
                stripped
                    .parse::<u16>()
                    .map_err(|_| "Invalid proxy port".to_string())?
            } else {
                8080
            };
            Ok((host, port))
        } else {
            Err("Mismatched brackets in IPv6 address".to_string())
        }
    } else {
        let hp_parts: Vec<&str> = hp.split(':').collect();
        if hp_parts.is_empty() || hp_parts[0].is_empty() {
            return Err("Invalid proxy host".to_string());
        }
        let host = hp_parts[0].to_string();
        let port: u16 = if hp_parts.len() > 1 {
            hp_parts[1]
                .parse()
                .map_err(|_| "Invalid proxy port".to_string())?
        } else {
            8080
        };
        Ok((host, port))
    }
}

pub(crate) fn url_decode(s: &str) -> String {
    let mut decoded = Vec::with_capacity(s.len());
    let mut bytes = s.as_bytes().iter();
    while let Some(&b) = bytes.next() {
        if b == b'%' {
            if let (Some(&h1), Some(&h2)) = (bytes.next(), bytes.next()) {
                let hex_str = [h1, h2];
                if let Ok(hex) = std::str::from_utf8(&hex_str) {
                    if let Ok(byte) = u8::from_str_radix(hex, 16) {
                        decoded.push(byte);
                        continue;
                    }
                }
                decoded.push(b'%');
                decoded.push(h1);
                decoded.push(h2);
            } else {
                decoded.push(b'%');
            }
        } else {
            decoded.push(b);
        }
    }
    String::from_utf8(decoded).unwrap_or_else(|_| s.to_string())
}

pub(crate) fn url_encode_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                const HEX_CHARS: &[u8; 16] = b"0123456789ABCDEF";
                out.push(HEX_CHARS[(b >> 4) as usize] as char);
                out.push(HEX_CHARS[(b & 0x0F) as usize] as char);
            }
        }
    }
    out
}

pub(crate) fn has_malformed_auth_username(username: &str) -> bool {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    const DYNAMIC_PREFIXES: &[&str] = &[
        "-country-",
        "_country-",
        "_country_",
        "-cc-",
        "_cc_",
        "-zone-",
        "-session-",
        "_session_",
        "-sessid-",
        "-sesstime-",
        "-quality-",
        "-time-",
        "-ttl-",
        "-lifetime-",
    ];
    DYNAMIC_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

pub(crate) fn strip_dynamic_username_suffix<'a>(username: &'a str, template: &str) -> &'a str {
    if !template.contains("{base_user}") || template.trim() == "{base_user}" {
        return username;
    }
    let introduces_dynamic_params = template.contains("{country}")
        || template.contains("{COUNTRY}")
        || template.contains("{session_id}")
        || template.contains("{ttl_secs}")
        || template.contains("{ttl_mins}");
    if !introduces_dynamic_params {
        return username;
    }

    let lower = username.to_ascii_lowercase();
    const SUFFIX_MARKERS: &[&str] = &[
        "-country-",
        "_country-",
        "_country_",
        "-cc-",
        "_cc_",
        "-session-",
        "_session_",
        "-sessid-",
        "-sesstime-",
        "-quality-",
        "-time-",
        "-ttl-",
        "-lifetime-",
        "_cr.",
        "_sid.",
        "_ttl.",
    ];

    let earliest = SUFFIX_MARKERS
        .iter()
        .filter_map(|marker| lower.find(marker))
        .filter(|&idx| idx > 0)
        .min();

    match earliest {
        Some(idx) => &username[..idx],
        None => username,
    }
}

pub(crate) fn extract_country_from_username(username: &str) -> Option<String> {
    let u = username.to_ascii_lowercase();
    for pattern in &["-cc-", "_cc_", "-country-", "_country-", "-zone-"] {
        if let Some(pos) = u.find(pattern) {
            let after = &u[pos + pattern.len()..];
            let code: String = after
                .chars()
                .take_while(char::is_ascii_alphabetic)
                .collect();
            if code.len() == 2 {
                return Some(code.to_ascii_uppercase());
            }
        }
    }
    None
}

pub(crate) fn replace_existing_country_marker(input: &str, target_country: &str) -> Option<String> {
    let lower = input.to_ascii_lowercase();
    let target = target_country.trim().to_ascii_lowercase();
    if target.len() != 2 || !target.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    for pattern in &["-cc-", "_cc_", "-country-", "_country-", "-zone-"] {
        if let Some(pos) = lower.find(pattern) {
            let prefix = &input[..pos + pattern.len()];
            let remainder = &input[pos + pattern.len()..];
            let code_len = remainder
                .chars()
                .take_while(char::is_ascii_alphabetic)
                .count();
            if code_len == 2 {
                let existing_code = &remainder[..code_len];
                let suffix = &remainder[code_len..];
                let formatted = if existing_code.chars().all(|c| c.is_ascii_uppercase()) {
                    target.to_ascii_uppercase()
                } else if existing_code.chars().all(|c| c.is_ascii_lowercase()) {
                    target.clone()
                } else if *pattern == "-country-" || *pattern == "_country-" {
                    target.to_ascii_uppercase()
                } else {
                    target.clone()
                };
                return Some(format!("{prefix}{formatted}{suffix}"));
            }
        }
    }
    None
}

pub(crate) fn replace_country_in_username(username: &str, target_country: &str) -> Option<String> {
    if let Some(replaced) = replace_existing_country_marker(username, target_country) {
        return Some(replaced);
    }
    let u_lower = username.to_ascii_lowercase();
    let target = target_country.trim().to_ascii_lowercase();
    if target.len() != 2 || !target.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if (u_lower.starts_with("user-dc") || u_lower.contains("-dc_") || u_lower.contains("_dc_"))
        && !u_lower.contains("-country-")
    {
        let target_upper = target.to_ascii_uppercase();
        return Some(format!("{username}-country-{target_upper}"));
    }
    if (u_lower.starts_with("customer-") || u_lower.contains("resi")) && !u_lower.contains("-cc-") {
        return Some(format!("{username}-cc-{target}"));
    }
    None
}

pub(crate) use super::proxy_structured::{build_url_from_structured_fields, parse_structured_port};
