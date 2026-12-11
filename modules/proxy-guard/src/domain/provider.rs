//! Domain helpers for target provider inference and shared CAPTCHA host detection.
//!
//! Clean Architecture: Core Domain Layer.
//! Pure deterministic functions with zero transport, framework, or database dependencies.

use std::borrow::Cow;
use std::net::IpAddr;

/// Persistent per-`(proxy_id, provider)` health and LRU lease state synced via `gateway.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderHealthRecord {
    pub proxy_id: String,
    pub provider: String,
    pub success_count: u64,
    pub failure_count: u32,
    pub cooldown_until_epoch_secs: Option<u64>,
    pub last_leased_seq: u64,
    pub lease_count: u64,
    pub updated_at_epoch_secs: u64,
}

/// Extracts the normalized hostname from `host[:port]` without allocating when already lowercase.
fn extract_clean_host(raw_host: &str) -> Option<&str> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    if trimmed.starts_with('[') {
        return None;
    }
    let host = trimmed.split(':').next()?.trim_end_matches('.');
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host)
}

/// Returns `true` when `raw_host` belongs to a shared CAPTCHA / challenge provider
/// (e.g. Cloudflare Turnstile, hCaptcha, reCAPTCHA) that must inherit the caller's
/// active Exit IP lease to avoid token/IP mismatch errors.
pub fn is_shared_captcha_host(raw_host: &str) -> bool {
    let Some(host) = extract_clean_host(raw_host) else {
        return false;
    };
    let lower: Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };
    let h = lower.as_ref();
    h == "challenges.cloudflare.com"
        || h.ends_with(".challenges.cloudflare.com")
        || h == "hcaptcha.com"
        || h.ends_with(".hcaptcha.com")
        || h == "recaptcha.net"
        || h.ends_with(".recaptcha.net")
        || h == "arkoselabs.com"
        || h.ends_with(".arkoselabs.com")
        || h == "funcaptcha.com"
        || h.ends_with(".funcaptcha.com")
}

/// Infers a canonical provider key from a target `host` or `host:port` when the client
/// did not supply an explicit provider tag. Returns `None` for bare IP addresses or
/// single-label hostnames.
pub fn infer_provider_from_host(raw_host: &str) -> Option<Cow<'_, str>> {
    let host = extract_clean_host(raw_host)?;

    let lower: Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };

    if lower == "domain.example" || lower.ends_with(".domain.example") {
        return Some(Cow::Borrowed("domain"));
    }
    if lower == "app.example" || lower.ends_with(".app.example") {
        return Some(Cow::Borrowed("muse"));
    }
    if lower == "meta.com"
        || lower.ends_with(".meta.com")
        || lower == "facebook.com"
        || lower.ends_with(".facebook.com")
    {
        return Some(Cow::Borrowed("meta"));
    }

    let labels: Vec<&str> = lower.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let idx = if labels.len() >= 3
        && matches!(labels[labels.len() - 2], "co" | "com" | "net" | "org")
        && labels[labels.len() - 1].len() == 2
    {
        labels.len() - 3
    } else {
        labels.len() - 2
    };

    let target = labels[idx];
    match lower {
        Cow::Borrowed(b) => {
            let offset = target.as_ptr() as usize - b.as_ptr() as usize;
            b.get(offset..offset + target.len()).map(Cow::Borrowed)
        }
        Cow::Owned(_) => Some(Cow::Owned(target.to_string())),
    }
}

/// Validates and normalizes a single provider identifier (trimmed, ASCII lowercase).
/// Returns `Ok(None)` for empty/whitespace-only inputs, and `Err` for control characters.
pub fn parse_provider_entry(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Provider name must not contain control characters".to_string());
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

/// Normalizes and deduplicates a list of fixed providers permitted to use RESI proxies.
pub fn normalize_resi_allowed_providers(entries: Vec<String>) -> Vec<String> {
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Ok(Some(key)) = parse_provider_entry(&entry) {
            if !normalized.iter().any(|existing: &String| existing == &key) {
                normalized.push(key);
            }
        }
    }
    normalized
}

/// Returns `true` when RESI (residential) proxies are permitted for `provider`.
///
/// - When `allowed_providers` is empty, RESI proxies are unrestricted (`true`).
/// - When `allowed_providers` is non-empty, `provider` must be present and match one of the
///   configured fixed providers (case-insensitive); otherwise fails closed (`false`).
pub fn is_resi_allowed_for_provider(provider: Option<&str>, allowed_providers: &[String]) -> bool {
    if allowed_providers.is_empty() {
        return true;
    }
    let Some(trimmed) = provider.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    allowed_providers.iter().any(|allowed| {
        let a = allowed.trim();
        !a.is_empty() && a.eq_ignore_ascii_case(trimmed)
    })
}

/// Returns `true` when `proxy` is eligible under the fixed RESI provider policy.
/// Non-residential proxies are unaffected by RESI provider restrictions.
pub fn is_proxy_allowed_for_resi_policy(
    proxy: &super::UpstreamProxy,
    provider: Option<&str>,
    allowed_providers: &[String],
) -> bool {
    !proxy.is_residential_product() || is_resi_allowed_for_provider(provider, allowed_providers)
}
