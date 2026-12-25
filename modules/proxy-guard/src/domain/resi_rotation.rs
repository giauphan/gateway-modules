//! Cross-Process Residential Sticky-Session Rotation & Dirty Exit-IP Quarantine Value Objects.
//!
//! Clean Architecture: Core Domain Submodule (`domain::resi_rotation`).
//! Pure deterministic rules for sticky-token hashing, congestion/dirty-IP/transport error
//! classification, and serializable rotation state shared between `:3128` daemon and `stdio-stream` workers.

use super::UpstreamProxy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Default consecutive failure threshold for remote upstream proxies.
pub const DEFAULT_UNHEALTHY_FAILURE_THRESHOLD: u32 = 3;
/// Lower consecutive failure threshold for local bridge listeners (`127.0.0.1`, `::1`, `localhost`).
pub const LOOPBACK_BRIDGE_FAILURE_THRESHOLD: u32 = 2;

/// Serializable record for an actively rotated client `session_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotatedSessionRecord {
    pub generation: u64,
    pub rotated_seed: String,
    pub expires_epoch_secs: u64,
    pub updated_epoch_ms: u64,
}

/// Cross-process snapshot of rotated sticky `session_id` mappings, quarantined inline session
/// tokens, and quarantined dirty/congested residential `exit_ip` addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResiRotationStateSnapshot {
    #[serde(default)]
    pub rotated_sessions: BTreeMap<String, RotatedSessionRecord>,
    #[serde(default)]
    pub quarantined_tokens: BTreeMap<String, u64>,
    #[serde(default)]
    pub quarantined_exit_ips: BTreeMap<String, u64>,
}

/// Computes the deterministic 12-hex SHA-256 sticky session token applied to upstream credentials.
#[must_use]
pub fn compute_sticky_token_hex(seed: &str) -> String {
    let digest = Sha256::digest(seed.trim().as_bytes());
    let mut token = String::with_capacity(12);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest[..6] {
        token.push(HEX[(b >> 4) as usize] as char);
        token.push(HEX[(b & 0x0f) as usize] as char);
    }
    token
}

/// Returns `true` when `raw` parses as a public unicast IPv4/IPv6 literal suitable for exit-IP quarantine.
#[must_use]
pub fn is_public_routable_ip(raw: &str) -> bool {
    let Ok(ip) = raw.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80)
        }
    }
}

/// Returns `true` when an error/reason string indicates that the upstream proxy's own
/// ingress `host:port` could not be reached over TCP or DNS (as opposed to a per-session
/// residential exit router stalling or rejecting the target handshake after TCP connect).
#[must_use]
pub fn is_proxy_ingress_unreachable_error(msg: Option<&str>) -> bool {
    let Some(raw) = msg.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let low = raw.to_ascii_lowercase();
    low.contains("failed to connect to proxy")
        || low.contains("failed to resolve proxy")
        || low.contains("failed to connect to upstream proxy ingress")
        || low.contains("upstream proxy tcp dial failed")
        || low.contains("err_proxy_connection_failed")
}

/// Returns `true` when an error/reason string represents proxy congestion, navigation/XHR timeout,
/// or upstream transport stall (such as SheerID `VERIFICATION_UNAVAILABLE: Request timeout`),
/// which MUST trigger sticky RESI rotation rather than tripping the fingerprint 403 fail-fast breaker.
#[must_use]
pub fn is_timeout_or_congestion_error(msg: Option<&str>) -> bool {
    let Some(raw) = msg.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let low = raw.to_ascii_lowercase();
    low.contains("timeout")
        || low.contains("timed out")
        || low.contains("verification_unavailable")
        || low.contains("congested")
        || low.contains("too slow")
        || low.contains("exceeded max_latency")
        || low.contains("econnreset")
        || low.contains("connection reset")
        || low.contains("broken pipe")
        || low.contains("gateway time")
        || low.contains("http 504")
        || low.contains("http 502")
}

/// Returns `true` when an error/reason string indicates exit-IP reputation or fraud-rule rejection
/// (such as SheerID `fraudRulesReject` or dirty residential IP score) where rotating to a new
/// residential exit IP is recoverable.
#[must_use]
pub fn is_dirty_ip_rotatable_error(msg: Option<&str>) -> bool {
    let Some(raw) = msg.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let low = raw.to_ascii_lowercase();
    low.contains("fraudrulesreject")
        || low.contains("fraud prevention")
        || low.contains("dirty")
        || low.contains("ip_reputation")
        || low.contains("proxy_detected")
        || low.contains("vpn_detected")
        || low.contains("high_risk")
        || low.contains("blacklist")
        || low.contains("scamalytics")
}

/// Returns `true` when a reported failure represents an actual proxy, socket, TLS, SOCKS5/CONNECT
/// tunnel, or upstream gateway (`502`/`503`/`504`/`520..=530`) connectivity error — as opposed to
/// an upstream web-application workflow rejection (e.g., `"Browser returned to unauthenticated
/// login page. Meta session was not established."`, `"Meta rejected login OTP request..."`,
/// account checkpoints, or CAPTCHAs) where the proxy tunnel itself transported HTTP traffic cleanly.
#[must_use]
pub fn is_proxy_transport_or_gateway_failure(
    status_code: Option<u64>,
    is_auth_error: bool,
    msg: Option<&str>,
) -> bool {
    if is_auth_error
        || status_code == Some(407)
        || matches!(status_code, Some(502 | 503 | 504 | 520..=530))
    {
        return true;
    }
    let Some(raw) = msg.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let low = raw.to_ascii_lowercase();
    const TRANSPORT_MARKERS: &[&str] = &[
        "timeout",
        "timed out",
        "exceeded max_latency",
        "congested",
        "too slow",
        "econnreset",
        "connection reset",
        "broken pipe",
        "connection refused",
        "econnrefused",
        "ehostunreach",
        "enetunreach",
        "network unreachable",
        "host unreachable",
        "connection aborted",
        "socks5",
        "socks4",
        "socks ",
        "proxy connect",
        "connect tunnel",
        "failed to connect to proxy",
        "upstream proxy",
        "proxy error",
        "handshake",
        "socket disconnected",
        "tls connection",
        "ssl routines",
        "unexpected eof",
        "eof while reading",
        "empty reply",
        "empty response",
        "empty or malformed http response",
        "malformed http response",
        "proxy health check failed",
        "proxy_connection_failed",
        "tunnel_connection_failed",
        "err_proxy",
        "err_socks",
        "err_tunnel",
        "err_connection",
        "err_timed_out",
        "err_ssl",
        "bad gateway",
        "gateway time",
        "http 502",
        "http 503",
        "http 504",
    ];
    TRANSPORT_MARKERS.iter().any(|kw| low.contains(kw))
}

/// Best-effort fallback provider inference from a client-supplied application error message
/// when neither explicit `provider` nor `target_url` was attached to `POST /proxies/report`.
#[must_use]
pub fn infer_provider_from_error_message(msg: Option<&str>) -> Option<&'static str> {
    let raw = msg.map(str::trim).filter(|s| !s.is_empty())?;
    let low = raw.to_ascii_lowercase();
    if low.contains("muse.ai")
        || low.contains("muse session")
        || low.contains("meta session was not established")
        || low.contains("meta rejected login otp")
    {
        return Some("muse");
    }
    if low.contains("sheerid") || low.contains("fraudrulesreject") {
        return Some("sheerid");
    }
    None
}

impl UpstreamProxy {
    /// Consecutive failure threshold at which this proxy transitions from `Recovering` to `Failing`
    /// (`2` for loopback local bridges `127.0.0.1` / `::1`, `3` for remote proxies).
    #[must_use]
    pub fn unhealthy_failure_threshold(&self) -> u32 {
        if self.is_loopback_host() {
            LOOPBACK_BRIDGE_FAILURE_THRESHOLD
        } else {
            DEFAULT_UNHEALTHY_FAILURE_THRESHOLD
        }
    }

    /// Returns `true` when this proxy previously entered a timed cooldown/circuit-breaker window
    /// (`cooldown_until_epoch_secs = Some(until)`) and that cooldown has now elapsed (`until <= now_secs`).
    #[must_use]
    pub fn has_expired_cooldown(&self, now_secs: u64) -> bool {
        self.cooldown_until_epoch_secs
            .is_some_and(|until| until <= now_secs)
    }

    /// Returns `true` when this proxy is below its failure threshold OR is a loopback bridge port
    /// whose timed `180s` circuit-breaker cooldown has expired and is eligible for a half-open
    /// trial request (preventing permanent starvation behind a single `0`-failure sibling).
    #[must_use]
    pub fn is_healthy_or_half_open(&self, now_secs: u64) -> bool {
        self.failure_count < self.unhealthy_failure_threshold()
            || (self.is_loopback_host()
                && !self.is_auth_quarantined(now_secs)
                && self.has_expired_cooldown(now_secs))
    }

    /// Returns `true` when changing the sticky session token on `self` rewrites upstream credentials
    /// to obtain an independent exit IP from a rotating residential gateway.
    #[must_use]
    pub fn supports_session_token_rotation(&self) -> bool {
        let Some(_auth) = self.auth.as_ref() else {
            return false;
        };
        if let Some(ref cfg) = self.sticky_session {
            if cfg.enabled {
                return true;
            }
        }
        self.is_residential_product()
            && !self.is_subscription_bridge_resi()
            && !self.is_region_only()
            && !self.host.to_ascii_lowercase().ends_with(".enzonic.com")
    }
}
