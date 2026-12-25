//! TLS SNI Override Value Object, Raw-IP HTTPS Proxy Validation, and X.509 SAN Hint Helpers.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).
//! Prevents raw-IP `https://` upstream proxy TLS hostname mismatch failures (e.g. Windscribe
//! `*.totallyacdn.com`, Surfshark, NordVPN, ProtonVPN, Enzonic) by:
//! 1. Encapsulating validated DNS SNI hostnames in the [`TlsSniHostname`] Value Object ("Parse, Don't Validate").
//! 2. Rejecting raw-IP `https://` definitions for DNS-certificate-only providers when no `tls_sni` is supplied.
//! 3. Detecting permanent X.509 peer-certificate errors for instant first-failure global quarantine
//!    and extracting suggested `DnsName("...")` SAN hostnames from `rustls` handshake diagnostics.

use super::proxy::{ProxyAuth, ProxyProtocol, UpstreamProxy};
use super::proxy_parser::{has_malformed_auth_username, url_decode, url_encode_userinfo};
use super::proxy_region::normalize_region_code;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

const DNS_CERT_ONLY_PROVIDER_TAGS: &[&str] = &[
    "windscribe",
    "totallyacdn",
    "totallyacdn-and-proton",
    "surfshark",
    "nordvpn",
    "protonvpn",
    "enzonic",
    "require_tls_sni",
    "require-tls-sni",
];

/// Domain Value Object representing a normalized, RFC-valid DNS hostname for TLS Server Name Indication.
/// Guaranteed by construction (including `Deserialize`) never to be empty, never to contain
/// ports/paths/control chars/trailing dots, and never to be an IP literal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct TlsSniHostname(String);

impl<'de> Deserialize<'de> for TlsSniHostname {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Normalizes an optional `tls_sni` string during deserialization of persisted `UpstreamProxy` records.
/// Trims whitespace/trailing dots and lowercases valid DNS names while treating blank strings as `None`.
pub(crate) fn deserialize_opt_tls_sni<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        normalize_and_validate_tls_sni(trimmed).unwrap_or_else(|_| trimmed.to_ascii_lowercase()),
    ))
}

impl TlsSniHostname {
    /// Parses and validates a raw TLS SNI DNS hostname into a canonical lowercase [`TlsSniHostname`].
    pub fn parse(raw: &str) -> Result<Self, String> {
        normalize_and_validate_tls_sni(raw).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for TlsSniHostname {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TlsSniHostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TlsSniHostname {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for TlsSniHostname {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

/// Returns `true` when `host` (with optional IPv6 brackets stripped) parses as an IPv4 or IPv6 literal.
#[must_use]
pub fn is_ip_literal_host(host: &str) -> bool {
    let clean = host.trim().trim_matches(['[', ']']);
    !clean.is_empty() && clean.parse::<IpAddr>().is_ok()
}

/// Validates and normalizes an explicit TLS SNI hostname override (`tls_sni` / `?sni=`).
/// Rejects IP literals, ports, paths, control characters, and malformed DNS labels.
pub fn normalize_and_validate_tls_sni(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("Proxy 'tls_sni' hostname cannot be empty".to_string());
    }
    if trimmed.len() > 253 {
        return Err(format!(
            "Invalid 'tls_sni' '{trimmed}': hostname exceeds 253 characters"
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | ':'))
    {
        return Err(format!(
            "Invalid 'tls_sni' '{trimmed}': expected bare DNS hostname without scheme, port, or path"
        ));
    }
    if is_ip_literal_host(trimmed) {
        return Err(format!(
            "Invalid 'tls_sni' '{trimmed}': TLS SNI must be a DNS hostname (e.g. 'us-west-084.totallyacdn.com'), not an IP address"
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" {
        return Ok(lower);
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(format!(
            "Invalid 'tls_sni' '{trimmed}': expected a fully-qualified DNS hostname (e.g. 'us-west-084.totallyacdn.com')"
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "Invalid 'tls_sni' '{trimmed}': malformed DNS label '{label}'"
            ));
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.bytes().any(|b| b.is_ascii_alphabetic()) {
        return Err(format!(
            "Invalid 'tls_sni' '{trimmed}': top-level domain '{tld}' is not a valid DNS TLD"
        ));
    }
    Ok(lower)
}

/// Extracts and validates an optional `?sni=` / `?tls_sni=` / `?servername=` parameter from a URL query string.
pub(crate) fn extract_tls_sni_from_url_query(query: &str) -> Result<Option<String>, String> {
    let clean_query = query.split(['#', '|']).next().unwrap_or(query).trim();
    if clean_query.is_empty() {
        return Ok(None);
    }
    for pair in clean_query.split('&') {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        if key.eq_ignore_ascii_case("sni")
            || key.eq_ignore_ascii_case("tls_sni")
            || key.eq_ignore_ascii_case("server_name")
            || key.eq_ignore_ascii_case("servername")
        {
            let decoded = url_decode(raw_v.trim());
            if decoded.trim().is_empty() {
                return Err("Query parameter 'sni' cannot be empty".to_string());
            }
            return TlsSniHostname::parse(&decoded).map(|vo| Some(vo.into_inner()));
        }
    }
    Ok(None)
}

/// Parses an optional `tls_sni` / `sni` / `server_name` / `serverName` patch from a JSON object:
/// - `Ok(None)` when the field is absent;
/// - `Ok(Some(None))` when set to `null`, `""`, or `"none"` (clear);
/// - `Ok(Some(Some(hostname)))` when set to a valid DNS hostname.
pub(crate) fn extract_tls_sni_from_json_obj(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<Option<String>>, String> {
    let Some(val) = obj
        .get("tls_sni")
        .or_else(|| obj.get("sni"))
        .or_else(|| obj.get("server_name"))
        .or_else(|| obj.get("serverName"))
    else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(Some(None));
    }
    let raw = val
        .as_str()
        .ok_or_else(|| "Invalid 'tls_sni': expected DNS hostname string or null".to_string())?
        .trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
        return Ok(Some(None));
    }
    TlsSniHostname::parse(raw).map(|vo| Some(Some(vo.into_inner())))
}

/// Formats a canonical or masked upstream proxy URL, preserving `?sni=<fqdn>` whenever `tls_sni`
/// differs from `host`.
pub(crate) fn format_proxy_url(
    protocol: ProxyProtocol,
    host: &str,
    port: u16,
    auth: Option<&ProxyAuth>,
    tls_sni: Option<&str>,
    mask_password: bool,
) -> String {
    let base = match auth {
        Some(a) if mask_password => format!(
            "{}://{}:***@{host}:{port}",
            protocol.scheme(),
            url_encode_userinfo(&a.username),
        ),
        Some(a) => format!(
            "{}://{}:{}@{host}:{port}",
            protocol.scheme(),
            url_encode_userinfo(&a.username),
            url_encode_userinfo(&a.password),
        ),
        None => format!("{}://{host}:{port}", protocol.scheme()),
    };
    match tls_sni
        .map(str::trim)
        .filter(|sni| !sni.is_empty() && !sni.eq_ignore_ascii_case(host))
    {
        Some(sni) => format!("{base}?sni={sni}"),
        None => base,
    }
}

fn label_matches_dns_cert_only_provider(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    DNS_CERT_ONLY_PROVIDER_TAGS.contains(&lower.as_str())
        || lower.contains("windscribe")
        || lower.contains("totallyacdn")
        || lower.contains("surfshark")
        || lower.contains("nordvpn")
        || lower.contains("protonvpn")
        || lower.contains("enzonic")
}

/// Returns `true` when `proxy` is a raw-IP `https://` proxy tagged or named for a known
/// DNS-certificate-only VPN/CDN provider whose X.509 certificates never contain IP SANs.
#[must_use]
pub fn requires_dns_tls_sni_for_raw_ip(proxy: &UpstreamProxy) -> bool {
    if proxy.protocol != ProxyProtocol::Https || !is_ip_literal_host(&proxy.host) {
        return false;
    }
    proxy
        .pool_name
        .as_deref()
        .is_some_and(label_matches_dns_cert_only_provider)
        || proxy
            .tags
            .iter()
            .any(|t| label_matches_dns_cert_only_provider(t))
}

/// Validates an [`UpstreamProxy`] entity prior to registration, update, or persistence.
pub(crate) fn validate_proxy_for_persistence(proxy: &UpstreamProxy) -> Result<(), String> {
    let has_ctrl = |s: &str| s.bytes().any(|b| b.is_ascii_control());
    if proxy.id.trim().is_empty() || has_ctrl(&proxy.id) {
        return Err("Proxy 'id' cannot be empty or contain control characters".to_string());
    }
    if proxy.host.trim().is_empty() || has_ctrl(&proxy.host) {
        return Err("Proxy 'host' cannot be empty or contain control characters".to_string());
    }
    if proxy.port == 0 {
        return Err(format!(
            "Proxy '{}' has invalid port 0 (must be 1..=65535)",
            proxy.host
        ));
    }
    if proxy.url.trim().is_empty() || has_ctrl(&proxy.url) {
        return Err("Proxy 'url' cannot be empty or contain control characters".to_string());
    }
    super::proxy_range::expand_host_range(&proxy.host)?;

    if let Some(ref sni) = proxy.tls_sni {
        if proxy.protocol != ProxyProtocol::Https {
            return Err(format!(
                "Proxy '{}' specifies 'tls_sni' ('{sni}'), which is only supported for 'https://' upstream proxies",
                proxy.host
            ));
        }
        TlsSniHostname::parse(sni)?;
    } else if requires_dns_tls_sni_for_raw_ip(proxy) {
        return Err(format!(
            "Raw-IP HTTPS proxy '{}:{}' for DNS-certificate provider requires a hostname or explicit TLS SNI (use the provider FQDN such as '*.totallyacdn.com' or set '?sni=<hostname>' / 'tls_sni')",
            proxy.host, proxy.port
        ));
    }

    if let Some(ref reg) = proxy.region {
        if normalize_region_code(reg).is_none() {
            return Err(format!(
                "Proxy '{}' has invalid region code '{}' (expected NA, EU, AS, SA, OC, AF, or ME)",
                proxy.host,
                reg.trim()
            ));
        }
    }
    if proxy.region_only && proxy.country.is_some() {
        return Err(format!(
            "Proxy '{}' is region-only and cannot specify a fixed country code",
            proxy.host
        ));
    }
    if let Some(ref cc) = proxy.country {
        let trimmed = cc.trim();
        if trimmed.len() != 2 || !trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(format!(
                "Proxy '{}' has invalid country code '{trimmed}' (expected 2-letter ISO code, e.g. US, VN)",
                proxy.host
            ));
        }
    }
    match &proxy.auth {
        Some(a) => {
            if has_malformed_auth_username(&a.username) || has_ctrl(&a.username) {
                return Err(format!(
                    "Proxy '{}' has empty or malformed username '{}'",
                    proxy.host, a.username
                ));
            }
            if a.password.is_empty() || has_ctrl(&a.password) {
                return Err(format!(
                    "Proxy '{}' is missing password (incomplete credentials would cause HTTP 407)",
                    proxy.host
                ));
            }
        }
        None if proxy.host_requires_auth() => {
            return Err(format!(
                "Proxy host '{}' requires authentication (username & password); refusing to save without auth to prevent HTTP 407",
                proxy.host
            ));
        }
        None => {}
    }
    Ok(())
}

/// Returns `true` when a TLS error message indicates a deterministic X.509 certificate / SNI
/// mismatch (rather than a transient TCP reset, timeout, or minor clock-skew `NotValidYet`),
/// warranting immediate quarantine.
#[must_use]
pub fn is_permanent_tls_cert_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    if lower.contains("notvalidyet") || lower.contains("not valid yet") {
        return false;
    }
    lower.contains("invalid peer certificate")
        || lower.contains("certificate not valid for name")
        || lower.contains("notvalidforname")
        || lower.contains("unknownissuer")
        || lower.contains("certificateexpired")
        || lower.contains("invalid tls sni hostname")
}

fn score_san_candidate(dns: &str) -> i32 {
    let lower = dns.to_ascii_lowercase();
    let mut score = 0;
    if !lower.starts_with("*.") {
        score += 50;
    }
    if !lower.contains("-ike.") {
        score += 30;
    }
    if lower.ends_with(".totallyacdn.com")
        || lower.ends_with(".surfshark.com")
        || lower.ends_with(".enzonic.com")
        || lower.ends_with(".protonvpn.net")
        || lower.ends_with(".nordvpn.com")
    {
        score += 20;
    } else if lower.ends_with(".windscribe.com") {
        score += 10;
    }
    score
}

/// Extracts the most actionable `DnsName("...")` SAN hostname from a `rustls` `NotValidForName` error.
#[must_use]
pub fn extract_suggested_san_hostname_from_tls_error(err: &str) -> Option<String> {
    let marker = "DnsName(\"";
    let mut best: Option<(i32, String)> = None;
    let mut search = err;
    while let Some(pos) = search.find(marker) {
        let after = &search[pos + marker.len()..];
        let Some(end_quote) = after.find("\")") else {
            break;
        };
        let candidate = after[..end_quote].trim();
        search = &after[end_quote + 2..];
        if !candidate.starts_with("*.") {
            if let Ok(vo) = TlsSniHostname::parse(candidate) {
                let sc = score_san_candidate(vo.as_str());
                if best.as_ref().is_none_or(|(best_sc, _)| sc > *best_sc) {
                    best = Some((sc, vo.into_inner()));
                }
            }
        }
    }
    best.map(|(_, host)| host)
}

/// Formats an upstream `rustls` handshake error, prepending a compact `?sni=<suggested>`
/// remediation hint upfront so 240-char persisted `last_error` columns never truncate long SANs.
#[must_use]
pub fn format_tls_handshake_error(dial_host: &str, sni_host: &str, err_display: &str) -> String {
    if is_ip_literal_host(sni_host)
        && err_display
            .to_ascii_lowercase()
            .contains("certificate not valid for name")
    {
        if let Some(suggested) = extract_suggested_san_hostname_from_tls_error(err_display) {
            return format!(
                "TLS handshake failed ['{dial_host}' -> '?sni={suggested}']: {err_display}"
            );
        }
        return format!(
            "TLS handshake failed [no IP SAN for '{dial_host}'; use provider FQDN or '?sni=<hostname>']: {err_display}"
        );
    }
    format!("TLS handshake failed with '{sni_host}': {err_display}")
}
