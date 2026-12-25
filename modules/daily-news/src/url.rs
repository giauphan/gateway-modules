//! URL sanitization, domain extraction, and cryptographic hashing utilities.
//!
//! Enforces SSRF boundary protection, tracking parameter elimination, and SHA-256 signatures.

use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const DEFAULT_ALLOWED_DOMAINS: &[&str] = &[
    "docs.anthropic.com",
    "docs.github.com",
    "modelcontextprotocol.io",
    "microsoft.github.io",
    "openai.com",
    "arxiv.org",
    "github.com",
    "git-scm.com",
    "news.ycombinator.com",
    "producthunt.com",
    "techcrunch.com",
    "theverge.com",
    "wired.com",
    "arstechnica.com",
    "venturebeat.com",
];

pub const TRACKING_QUERY_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "msclkid",
    "ref",
    "source",
    "rss",
];

pub fn clean_html_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    let mut tag_buf = String::new();
    for ch in raw.chars() {
        if ch == '<' {
            in_tag = true;
            tag_buf.clear();
        } else if ch == '>' && in_tag {
            in_tag = false;
            let tag_lower = tag_buf.trim().to_ascii_lowercase();
            if tag_lower == "p" || tag_lower == "/p" || tag_lower.starts_with("br") {
                out.push(' ');
            }
        } else if in_tag {
            tag_buf.push(ch);
        } else {
            out.push(ch);
        }
    }
    let decoded = crate::domain::clean_html_entities(&out);
    decoded.split_whitespace().collect::<Vec<&str>>().join(" ")
}

pub fn extract_hn_item_id(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("hn_") {
        return rest.parse::<u64>().ok();
    }
    if let Some(rest) = trimmed.strip_prefix("newsnow_hackernews_") {
        return rest.parse::<u64>().ok();
    }
    if trimmed.contains("news.ycombinator.com/item") {
        if let Some((_, query)) = trimmed.split_once("id=") {
            let digits: String = query.chars().take_while(char::is_ascii_digit).collect();
            return digits.parse::<u64>().ok();
        }
    }
    None
}

fn strip_http_scheme(url: &str) -> Option<(&str, bool)> {
    let bytes = url.as_bytes();
    if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        url.get(8..).map(|rest| (rest, true))
    } else if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        url.get(7..).map(|rest| (rest, false))
    } else {
        None
    }
}

pub fn extract_domain(url: &str) -> String {
    let trimmed = url.trim();
    let without_scheme = strip_http_scheme(trimmed)
        .map(|(rest, _)| rest)
        .unwrap_or(trimmed);
    let host_part = without_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or(without_scheme);
    let host_without_user = host_part.rsplit('@').next().unwrap_or(host_part);
    if host_without_user.starts_with('[') {
        if let Some(end) = host_without_user.find(']') {
            if let Some(v6_bracketed) = host_without_user.get(..=end) {
                return v6_bracketed.to_lowercase();
            }
        }
    }
    let domain = host_without_user
        .split(':')
        .next()
        .unwrap_or(host_without_user)
        .trim_end_matches('.');
    domain.to_lowercase().trim_start_matches("www.").to_string()
}

pub fn normalize_publisher(publisher: Option<&str>) -> String {
    match publisher {
        None => "Unknown".to_string(),
        Some(s) => {
            let trimmed = s.trim().trim_end_matches('.');
            if trimmed.is_empty() {
                return "Unknown".to_string();
            }
            let mut cleaned = trimmed.to_string();
            for suffix in &[".com", ".org", ".net", ".co", ".io", ".gov", ".news", ".sh"] {
                if cleaned.to_lowercase().ends_with(suffix) {
                    cleaned.truncate(cleaned.len() - suffix.len());
                    break;
                }
            }
            let out = cleaned.trim();
            if out.is_empty() {
                "Unknown".to_string()
            } else {
                out.to_string()
            }
        }
    }
}

pub fn canonicalize_url(url: &str) -> String {
    let clean = url.trim();
    if clean.is_empty() {
        return String::new();
    }
    let without_fragment = clean.split('#').next().unwrap_or(clean);
    if let Some((base, query)) = without_fragment.split_once('?') {
        let filtered: Vec<&str> = query
            .split('&')
            .filter(|p| {
                let key = p.split('=').next().unwrap_or("").to_lowercase();
                !TRACKING_QUERY_PARAMS
                    .iter()
                    .any(|&tp| key == tp || key.starts_with("utm_"))
            })
            .collect();
        if filtered.is_empty() {
            base.trim_end_matches('/').to_string()
        } else {
            format!("{}?{}", base.trim_end_matches('/'), filtered.join("&"))
        }
    } else {
        without_fragment.trim_end_matches('/').to_string()
    }
}

pub fn compute_sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let result = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in result {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

pub fn compute_sha256(input: &str) -> String {
    compute_sha256_bytes(input.as_bytes())
}

pub fn normalize_whitespace_lower(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
        .to_lowercase()
}

pub fn compute_title_hash(title: &str) -> String {
    let norm = normalize_whitespace_lower(title);
    compute_sha256(&norm)
}

pub fn compute_content_hash(title: &str, body: Option<&str>, canonical_url: &str) -> String {
    let clean_title = normalize_whitespace_lower(title);
    let clean_url = canonical_url.trim().to_lowercase();
    let body_str = body.unwrap_or("").trim();
    let clean_body = normalize_whitespace_lower(body_str);
    let payload = format!("{clean_title}|{clean_url}|{clean_body}");
    compute_sha256(&payload)
}

const TOPIC_FAMILIES: &[(&str, &str)] = &[
    (
        "context_memory",
        "prompt caching,context window,kv cache,memory,memories,caching,state loss,token limit,tokens",
    ),
    (
        "agent_tool_use",
        "tool call,tool calls,tool-calling,tool-call,mcp,schema,function call,tools,tooling,payload parsing",
    ),
    (
        "debugging_reliability",
        "debug,debugging,retry,retries,flaky,flakiness,reliability,ci,loop,loops,crash,crashes,crashing,failure,failures,failing,trace,traces",
    ),
    (
        "agent_evaluation",
        "benchmark,benchmarks,benchmarking,eval,evals,evaluation,evaluating,score,scores,metrics,metric,test suite",
    ),
    (
        "agent_architecture",
        "agent,agents,architecture,multi-agent,orchestrator,orchestration,workflow,system prompt,planning,reasoning",
    ),
];

pub fn classify_topic_family(title: &str, text: &str) -> String {
    let combined = format!("{title} {text}").to_lowercase();
    let words: Vec<&str> = combined
        .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
        .filter(|w| !w.is_empty())
        .collect();

    let matches_phrase_or_word = |k: &str| -> bool {
        if k.contains(' ') {
            combined.contains(k)
        } else {
            words.contains(&k)
        }
    };

    for (family, keyword_csv) in TOPIC_FAMILIES {
        if keyword_csv.split(',').any(&matches_phrase_or_word) {
            return (*family).to_string();
        }
    }

    "unclassified".to_string()
}

fn parse_inet_part(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if part.len() > 1 && part.starts_with('0') {
        u32::from_str_radix(part, 8).ok()
    } else {
        part.parse::<u32>().ok()
    }
}

/// Parses standard dotted-quad as well as `inet_aton` hex, octal, and 1/2/3-part IPv4 forms.
pub fn parse_flexible_ipv4(host: &str) -> Option<Ipv4Addr> {
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() {
        return None;
    }
    if let Ok(ip) = clean.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for p in parts {
        vals.push(parse_inet_part(p)?);
    }
    let num = match vals.as_slice() {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (*a << 24) | *b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (*a << 24) | (*b << 16) | *c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(num))
}

pub fn is_local_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h == "local"
        || h.ends_with(".local")
        || h == "internal"
        || h.ends_with(".internal")
}

/// Validates URL scheme/authority and returns normalized `(host_without_brackets_or_trailing_dot, raw_authority)`.
pub fn parse_url_host_strict(url: &str, allow_http: bool) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.chars().any(char::is_control) {
        return Err("URL contains forbidden control characters".to_string());
    }
    let Some((after_scheme, is_https)) = strip_http_scheme(trimmed) else {
        return Err("URL violates security boundary: must be HTTP/HTTPS".to_string());
    };
    if !is_https && !allow_http {
        return Err("Capture URL violates security boundary: must be HTTPS".to_string());
    }
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..authority_end).unwrap_or("");
    if authority.is_empty() {
        return Err("URL host cannot be empty".to_string());
    }
    if authority.contains('\\') || authority.chars().any(char::is_whitespace) {
        return Err("URL authority contains invalid characters".to_string());
    }
    if authority.contains('@') {
        return Err("Capture target blocked: userinfo (@) is forbidden in URL".to_string());
    }

    let raw_host = if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("Malformed IPv6 bracket in URL authority".to_string());
        };
        let v6_host = rest.get(..end).unwrap_or("");
        let tail = rest.get(end + 1..).unwrap_or("");
        if let Some(port_str) = tail.strip_prefix(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| "Invalid port in URL authority".to_string())?;
            if port == 0 {
                return Err("Port 0 is forbidden in URL authority".to_string());
            }
        } else if !tail.is_empty() {
            return Err("Unexpected characters after IPv6 literal".to_string());
        }
        if v6_host.contains('%') {
            return Err("Capture target blocked: IPv6 zone identifier is forbidden".to_string());
        }
        v6_host
    } else {
        if let Some((h, port_str)) = authority.split_once(':') {
            if port_str.contains(':') {
                return Err("Unbracketed IPv6 literal in URL authority".to_string());
            }
            let port: u16 = port_str
                .parse()
                .map_err(|_| "Invalid port in URL authority".to_string())?;
            if port == 0 {
                return Err("Port 0 is forbidden in URL authority".to_string());
            }
            h
        } else {
            authority
        }
    };

    let normalized = raw_host.trim_end_matches('.').to_lowercase();
    if normalized.is_empty() {
        return Err("URL host cannot be empty".to_string());
    }
    Ok(normalized)
}

pub fn is_safe_url(url: &str, allowed_domains: Option<&HashSet<String>>) -> bool {
    let Ok(host) = parse_url_host_strict(url, true) else {
        return false;
    };

    if host == "local"
        || host.ends_with(".local")
        || host == "internal"
        || host.ends_with(".internal")
    {
        return false;
    }

    let allow_loopback = allowed_domains.is_none();

    if let Some(ip) = parse_flexible_ipv4(&host) {
        if is_restricted_ipv4(ip, allow_loopback).is_err() {
            return false;
        }
    }

    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        if is_restricted_ipv6(ip, allow_loopback).is_err() {
            return false;
        }
    }

    if let Some(allowed) = allowed_domains {
        let host_no_www = host.trim_start_matches("www.");
        return allowed.iter().any(|d| {
            let clean_d = d.trim().trim_end_matches('.').to_lowercase();
            !clean_d.is_empty()
                && (host_no_www == clean_d || host_no_www.ends_with(&format!(".{clean_d}")))
        });
    }
    true
}

pub fn is_restricted_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> Result<(), String> {
    let o = ip.octets();
    if !allow_loopback && o[0] == 127 {
        return Err("Capture target blocked: loopback IPv4 127.0.0.0/8".to_string());
    }
    if o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 198 && (18..=19).contains(&o[1]))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224
    {
        return Err(format!(
            "Capture target blocked: private/reserved IPv4 '{ip}'"
        ));
    }
    Ok(())
}

#[inline]
fn ipv4_from_segments(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new(
        (hi >> 8) as u8,
        (hi & 0xff) as u8,
        (lo >> 8) as u8,
        (lo & 0xff) as u8,
    )
}

pub fn is_restricted_ipv6(ip: Ipv6Addr, allow_loopback: bool) -> Result<(), String> {
    if ip.is_unspecified() {
        return Err("Capture target blocked: IPv6 unspecified ::".to_string());
    }
    if ip.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err("Capture target blocked: IPv6 loopback ::1".to_string());
    }
    let s = ip.segments();
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return Err("Capture target blocked: RFC 8215 local-use NAT64 64:ff9b:1::/48".to_string());
    }
    if s[0] == 0x2001 && s[1] == 0x0000 {
        is_restricted_ipv4(ipv4_from_segments(s[2], s[3]), allow_loopback)?;
        is_restricted_ipv4(ipv4_from_segments(!s[6], !s[7]), allow_loopback)?;
    }
    let mapped_v4 = match (s[0], s[1], s[2], s[3], s[4], s[5]) {
        (0, 0, 0, 0, 0, 0xffff) | (0, 0, 0, 0, 0xffff, 0) | (0, 0, 0, 0, 0, 0) => {
            Some(ipv4_from_segments(s[6], s[7]))
        }
        (0x0064, 0xff9b, 0, 0, 0, 0) => Some(ipv4_from_segments(s[6], s[7])),
        (0x2002, ..) => Some(ipv4_from_segments(s[1], s[2])),
        _ => None,
    };
    if let Some(v4) = mapped_v4 {
        return is_restricted_ipv4(v4, allow_loopback);
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return Err("Capture target blocked: IPv6 link-local fe80::/10".to_string());
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return Err("Capture target blocked: IPv6 unique local fc00::/7".to_string());
    }
    if (s[0] & 0xff00) == 0xff00 {
        return Err("Capture target blocked: IPv6 multicast ff00::/8".to_string());
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return Err("Capture target blocked: IPv6 documentation 2001:db8::/32".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod ssrf_ipv6_transition_tests {
    use super::*;

    #[test]
    fn test_teredo_local_nat64_and_6to4_ssrf_vectors() {
        for blocked in [
            "64:ff9b:1::93.184.216.34",
            "64:ff9b:1:0a00:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:80ff:fffe",
            "2001:0000:4136:e378:8000:63bf:5601:5601",
            "2001:0000:7f00:0001:8000:63bf:f7f7:f7f7",
        ] {
            let addr: Ipv6Addr = blocked.parse().expect("valid ipv6");
            assert!(
                is_restricted_ipv6(addr, false).is_err(),
                "expected transition SSRF vector to be blocked: {blocked}"
            );
        }

        for allowed_public in [
            "2606:4700:4700::1111",
            "64:ff9b::93.184.216.34",
            "2002:5db8:d822::1",
            "2001:0000:4136:e378:8000:63bf:f7f7:f7f7",
        ] {
            let addr: Ipv6Addr = allowed_public.parse().expect("valid public ipv6");
            assert!(
                is_restricted_ipv6(addr, false).is_ok(),
                "expected public IPv6 to be permitted: {allowed_public}"
            );
        }
    }
}
