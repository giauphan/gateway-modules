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

const SHARED_CAPTCHA_AND_ANTIFRAUD_DOMAINS: &[&str] = &[
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "recaptcha.net",
    "arkoselabs.com",
    "funcaptcha.com",
    "online-metrix.net", // LexisNexis ThreatMetrix (SheerID h.online-metrix.net)
    "captcha-delivery.com", // DataDome challenge iframe
    "datadome.co",       // DataDome SDK / telemetry
    "perimeterx.net",    // HUMAN / PerimeterX
    "px-cdn.net",
    "px-cloud.net",
    "px-client.net",
    "kasada.io", // Kasada
    "fpjs.io",   // FingerprintJS Pro
    "fptls.com",
];

/// Non-OAuth Meta social & messaging surfaces that must never piggyback on non-`meta`
/// RESI provider credentials (such as `~prov-muse` or `~prov-sheerid`), while preserving
/// `auth.meta.com` and `accountscenter.meta.com` OAuth handshakes.
const META_SOCIAL_NON_OAUTH_DOMAINS: &[&str] = &[
    "facebook.com",
    "fb.com",
    "fb.me",
    "instagram.com",
    "cdninstagram.com",
    "ig.me",
    "messenger.com",
    "threads.net",
    "whatsapp.com",
    "whatsapp.net",
];

/// Mobile OS, app-store, cloud-storage, and device-vendor background domains that drain RESI
/// when an Android/iOS device or emulator enables global proxy under a scoped `~prov-*` lease.
const MOBILE_OS_AND_STORE_PIGGYBACK_DOMAINS: &[&str] = &[
    "play.google.com",
    "android.clients.google.com",
    "play.googleapis.com",
    "play-fe.googleapis.com",
    "youtubei.googleapis.com",
    "storage.googleapis.com",
    "fcm.googleapis.com",
    "fcmregistrations.googleapis.com",
    "gcm.googleapis.com",
    "android.googleapis.com",
    "googleusercontent.com",
    "ggpht.com",
    "1e100.net",
    "mtalk.google.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "xiaomi.com",
    "xiaomi.net",
    "miui.com",
    "oppo.com",
    "heytapmobile.com",
    "heytapdl.com",
    "coloros.com",
    "vivo.com",
    "vivo.com.cn",
    "samsungapps.com",
    "samsungcloud.com",
    "icloud.com",
    "icloud-content.com",
    "cdn-apple.com",
    "apple-cloudkit.com",
    "mzstatic.com",
    "itunes.apple.com",
    "windowsupdate.com",
    "delivery.mp.microsoft.com",
];

fn host_matches_any_suffix(host: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| {
        host == *suffix
            || (host.ends_with(suffix)
                && host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.')))
    })
}

/// Returns `true` when `raw_host` belongs to a shared CAPTCHA / anti-fraud challenge provider
/// (e.g. Cloudflare Turnstile, hCaptcha, reCAPTCHA, ThreatMetrix, DataDome, PerimeterX, Kasada, FPJS)
/// that must inherit the caller's active Exit IP lease to avoid token/IP mismatch errors.
pub fn is_shared_captcha_host(raw_host: &str) -> bool {
    let Some(host) = extract_clean_host(raw_host) else {
        return false;
    };
    let lower: Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };
    host_matches_any_suffix(lower.as_ref(), SHARED_CAPTCHA_AND_ANTIFRAUD_DOMAINS)
}

/// Returns `true` when `sni_host` is an RFC Encrypted Client Hello (ECH) public outer SNI
/// (e.g. `cloudflare-ech.com`) inside an already rule-verified named-hostname CONNECT tunnel (`R3-3`).
/// Never returns `true` for raw-IP tunnels (`CONNECT 104.x.x.x:443`), preserving strict SNI policy.
pub fn is_ech_outer_sni_for_named_tunnel(sni_host: &str, tunnel_host: &str) -> bool {
    let Some(sni_clean) = extract_clean_host(sni_host) else {
        return false;
    };
    let Some(tunnel_clean) = extract_clean_host(tunnel_host) else {
        return false;
    };
    let sni_low = sni_clean.to_ascii_lowercase();
    let is_ech_public_name =
        sni_low == "cloudflare-ech.com" || sni_low.ends_with(".cloudflare-ech.com");
    if !is_ech_public_name {
        return false;
    }
    let tunnel_low = tunnel_clean.to_ascii_lowercase();
    tunnel_low != "cloudflare-ech.com" && !tunnel_low.ends_with(".cloudflare-ech.com")
}

/// Matches well-known platform domains (and their subdomains/CDNs) to canonical provider keys.
fn match_known_provider(lower: &str) -> Option<&'static str> {
    if lower == "domain.example" || lower.ends_with(".domain.example") {
        return Some("domain");
    }
    if lower == "app.example"
        || lower.ends_with(".app.example")
        || lower == "muse.ai"
        || lower.ends_with(".muse.ai")
    {
        return Some("muse");
    }
    if lower == "sheerid.com" || lower.ends_with(".sheerid.com") {
        return Some("sheerid");
    }
    if lower == "meta.com"
        || lower.ends_with(".meta.com")
        || lower == "facebook.com"
        || lower.ends_with(".facebook.com")
        || lower == "fb.com"
        || lower.ends_with(".fb.com")
        || lower == "fb.me"
        || lower.ends_with(".fb.me")
        || lower == "fbcdn.net"
        || lower.ends_with(".fbcdn.net")
        || lower == "instagram.com"
        || lower.ends_with(".instagram.com")
        || lower == "cdninstagram.com"
        || lower.ends_with(".cdninstagram.com")
        || lower == "ig.me"
        || lower.ends_with(".ig.me")
        || lower == "messenger.com"
        || lower.ends_with(".messenger.com")
        || lower == "threads.net"
        || lower.ends_with(".threads.net")
        || lower == "whatsapp.com"
        || lower.ends_with(".whatsapp.com")
        || lower == "whatsapp.net"
        || lower.ends_with(".whatsapp.net")
        || lower == "fbsbx.com"
        || lower.ends_with(".fbsbx.com")
    {
        return Some("meta");
    }
    if lower == "youtube.com"
        || lower.ends_with(".youtube.com")
        || lower == "googlevideo.com"
        || lower.ends_with(".googlevideo.com")
        || lower == "ytimg.com"
        || lower.ends_with(".ytimg.com")
        || lower == "youtu.be"
    {
        return Some("youtube");
    }
    if lower == "netflix.com"
        || lower.ends_with(".netflix.com")
        || lower == "nflxvideo.net"
        || lower.ends_with(".nflxvideo.net")
    {
        return Some("netflix");
    }
    if lower == "twitch.tv"
        || lower.ends_with(".twitch.tv")
        || lower == "ttvnw.net"
        || lower.ends_with(".ttvnw.net")
    {
        return Some("twitch");
    }
    if lower == "tiktok.com"
        || lower.ends_with(".tiktok.com")
        || lower == "tiktokv.com"
        || lower.ends_with(".tiktokv.com")
        || lower == "tiktokcdn.com"
        || lower.ends_with(".tiktokcdn.com")
        || lower == "tiktokcdn-us.com"
        || lower.ends_with(".tiktokcdn-us.com")
        || lower == "byteoversea.com"
        || lower.ends_with(".byteoversea.com")
        || lower == "byteimg.com"
        || lower.ends_with(".byteimg.com")
        || lower == "ibyteimg.com"
        || lower.ends_with(".ibyteimg.com")
        || lower == "ibytedtos.com"
        || lower.ends_with(".ibytedtos.com")
        || lower == "musical.ly"
        || lower.ends_with(".musical.ly")
        || lower == "capcut.com"
        || lower.ends_with(".capcut.com")
    {
        return Some("tiktok");
    }
    if lower == "x.com"
        || lower.ends_with(".x.com")
        || lower == "twitter.com"
        || lower.ends_with(".twitter.com")
        || lower == "twimg.com"
        || lower.ends_with(".twimg.com")
        || lower == "t.co"
    {
        return Some("twitter");
    }
    if lower == "telegram.org"
        || lower.ends_with(".telegram.org")
        || lower == "t.me"
        || lower.ends_with(".t.me")
        || lower == "tdesktop.com"
        || lower.ends_with(".tdesktop.com")
    {
        return Some("telegram");
    }
    if lower == "zalo.me"
        || lower.ends_with(".zalo.me")
        || lower == "zdn.vn"
        || lower.ends_with(".zdn.vn")
        || lower == "zalopay.vn"
        || lower.ends_with(".zalopay.vn")
    {
        return Some("zalo");
    }
    if lower == "spotify.com" || lower.ends_with(".spotify.com") {
        return Some("spotify");
    }
    if lower == "apple.com" || lower.ends_with(".apple.com") {
        return Some("apple");
    }
    if lower == "microsoft.com"
        || lower.ends_with(".microsoft.com")
        || lower == "live.com"
        || lower.ends_with(".live.com")
    {
        return Some("microsoft");
    }
    if lower == "linkedin.com" || lower.ends_with(".linkedin.com") {
        return Some("linkedin");
    }
    if lower == "github.com" || lower.ends_with(".github.com") {
        return Some("github");
    }
    None
}

fn registrable_start_label_index(labels: &[&str]) -> usize {
    if labels.len() >= 3
        && matches!(
            labels[labels.len() - 2],
            "co" | "com" | "net" | "org" | "gov" | "edu" | "ac" | "mil" | "or" | "ne" | "go"
        )
        && labels[labels.len() - 1].len() == 2
    {
        labels.len() - 3
    } else {
        labels.len() - 2
    }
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

    if let Some(known) = match_known_provider(lower.as_ref()) {
        return Some(Cow::Borrowed(known));
    }

    let labels: Vec<&str> = lower.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let idx = registrable_start_label_index(&labels);

    let target = labels[idx];
    match lower {
        Cow::Borrowed(b) => {
            let offset = target.as_ptr() as usize - b.as_ptr() as usize;
            b.get(offset..offset + target.len()).map(Cow::Borrowed)
        }
        Cow::Owned(_) => Some(Cow::Owned(target.to_string())),
    }
}

/// Strips optional URL scheme (`http://`, `https://`, `ws://`, `wss://`), `userinfo@`,
/// and path/query/fragment from a raw URL or `host[:port]` string, returning the host segment.
fn extract_host_from_url_or_host(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "ws" | "wss"
        ) {
            rest
        } else {
            return None;
        }
    } else {
        trimmed
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp)
        .trim();
    if host_port.is_empty() {
        return None;
    }
    extract_clean_host(host_port)
}

/// Infers a normalized provider bucket from a full URL (`https://my.sheerid.com/verify/123`)
/// or hostname (`api.custom-shop.io:443`).
///
/// - Maps known platforms to canonical short keys (`"sheerid"`, `"muse"`, `"meta"`, ...).
/// - Ignores shared CAPTCHA/anti-fraud hosts, bare IP literals, and single-label hosts.
/// - Falls back to lowercase eTLD+1 (e.g. `"acme-store.io"`, `"service.co.uk"`) for custom domains.
pub fn infer_provider_from_url_or_host(raw: &str) -> Option<Cow<'_, str>> {
    let host = extract_host_from_url_or_host(raw)?;
    if is_shared_captcha_host(host) {
        return None;
    }
    let lower: Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };
    if let Some(known) = match_known_provider(lower.as_ref()) {
        return Some(Cow::Borrowed(known));
    }
    let labels: Vec<&str> = lower.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let idx = registrable_start_label_index(&labels);
    let start_label = labels[idx];
    match lower {
        Cow::Borrowed(b) => {
            let offset = start_label.as_ptr() as usize - b.as_ptr() as usize;
            b.get(offset..).map(Cow::Borrowed)
        }
        Cow::Owned(_) => Some(Cow::Owned(labels[idx..].join("."))),
    }
}

/// Resolves `(provider, provider_inferred)` from an optional explicit provider string
/// and an optional target URL / domain / host hint.
pub fn resolve_explicit_or_inferred_provider(
    explicit: Option<&str>,
    target_hint: Option<&str>,
) -> (Option<String>, bool) {
    if let Some(exp) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return (Some(exp.to_ascii_lowercase()), false);
    }
    if let Some(inferred) = target_hint.and_then(infer_provider_from_url_or_host) {
        return (Some(inferred.into_owned()), true);
    }
    (None, false)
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

/// Returns `true` when `provider` is a high-bandwidth video/streaming or social feed platform
/// that must never piggyback on a different provider's RESI session credentials (`~muse`,
/// `~meta`, `~sheerid`, etc.) unless explicitly permitted in `resi_allowed_providers`.
pub fn is_high_bandwidth_streaming_provider(provider: &str) -> bool {
    matches!(
        provider.trim().to_ascii_lowercase().as_str(),
        "youtube"
            | "netflix"
            | "twitch"
            | "vimeo"
            | "dailymotion"
            | "tiktok"
            | "spotify"
            | "soundcloud"
            | "reddit"
            | "discord"
            | "pinterest"
            | "snapchat"
            | "twitter"
            | "telegram"
            | "zalo"
    )
}

/// Returns `true` when `target_host_port` is a redundant cross-domain social feed, messaging app,
/// or mobile OS/store background service that must not piggyback on `caller_provider`'s RESI lease.
///
/// For `caller_provider == "muse"` (or `"sheerid"`), `auth.meta.com` and `accountscenter.meta.com`
/// remain permitted OAuth companions, whereas `www.facebook.com`, `www.instagram.com`,
/// `messenger.com`, `threads.net`, `whatsapp.com`, and Xiaomi/Android store background domains
/// resolve to their real non-allowed provider so metered RESI never leaks onto them.
#[must_use]
pub fn is_disallowed_cross_provider_piggyback_host(
    caller_provider: &str,
    target_host_port: &str,
    inferred_provider: &str,
) -> bool {
    if is_high_bandwidth_streaming_provider(inferred_provider) {
        return true;
    }
    let Some(clean_host) = extract_clean_host(target_host_port) else {
        return false;
    };
    let lower: Cow<'_, str> = if clean_host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(clean_host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(clean_host)
    };
    if host_matches_any_suffix(lower.as_ref(), MOBILE_OS_AND_STORE_PIGGYBACK_DOMAINS) {
        return true;
    }
    !caller_provider.eq_ignore_ascii_case("meta")
        && host_matches_any_suffix(lower.as_ref(), META_SOCIAL_NON_OAUTH_DOMAINS)
}

/// Resolves the effective provider for data-plane RESI policy checks:
/// - Preserves explicit `caller_provider` for legitimate companion sub-CDNs, OAuth endpoints
///   (`auth.meta.com`, `accountscenter.meta.com`), IP checks, and shared CAPTCHA hosts.
/// - Overrides `caller_provider` when the actual target host resolves to a disallowed
///   cross-provider platform (video/streaming, `www.facebook.com` / `www.instagram.com` social
///   bloat on non-`meta` flows, or mobile OS/app-store background services) that is NOT permitted
///   by `allowed_providers`, preventing accidental browser/phone RESI leaks.
pub fn resolve_effective_target_provider(
    caller_provider: Option<&str>,
    target_host_port: &str,
    allowed_providers: &[String],
) -> Option<String> {
    let explicit = caller_provider
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_ascii_lowercase);
    let inferred = infer_provider_from_host(target_host_port).map(Cow::into_owned);

    if let (Some(ref exp), Some(ref inf)) = (&explicit, &inferred) {
        if exp != inf
            && !allowed_providers.is_empty()
            && !is_shared_captcha_host(target_host_port)
            && is_disallowed_cross_provider_piggyback_host(exp, target_host_port, inf)
            && !is_resi_allowed_for_provider(Some(inf), allowed_providers)
        {
            return Some(inf.clone());
        }
    }
    explicit.or(inferred)
}
