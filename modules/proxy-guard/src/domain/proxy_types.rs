//! Value Objects & Configuration Types for Upstream Proxies.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain::proxy`).

use serde::{Deserialize, Serialize};

fn default_sticky_ttl_secs() -> u64 {
    600
}

/// Sticky session configuration for rotating residential proxies.
/// Supports dynamic username templates for DataImpulse, Oxylabs, Evomi, IPRoyal, etc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StickySessionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_sticky_ttl_secs")]
    pub ttl_secs: u64,
    /// Optional template with placeholders: `{base_user}`, `{session_id}`, `{country}`, `{COUNTRY}`, `{ttl_mins}`, `{ttl_secs}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_template: Option<String>,
}

impl Default for StickySessionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl_secs: default_sticky_ttl_secs(),
            username_template: None,
        }
    }
}

impl StickySessionConfig {
    /// Parses an optional `"sticky_session"` field from a JSON object.
    /// Returns `Ok(None)` when absent or null, and an explicit `Err` on malformed payloads.
    pub fn parse_optional_from_json(val: &serde_json::Value) -> Result<Option<Self>, String> {
        match val.get("sticky_session") {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => serde_json::from_value::<Self>(v.clone())
                .map(Some)
                .map_err(|e| format!("Invalid 'sticky_session' configuration: {e}")),
        }
    }
}

/// Playwright / Puppeteer browser launch proxy dictionary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaywrightProxyConfig {
    pub server: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// Upstream proxy rotation strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProxyRotationStrategy {
    /// Simple round-robin across enabled healthy proxies.
    #[default]
    RoundRobin,
    /// Random selection from pool.
    Random,
    /// Sticky session: same session key routes to the same proxy until failure.
    StickySession,
    /// Selects proxy with the lowest failure count.
    LowestFailures,
    /// Dynamic cleanliness-first load balancer:
    /// prefers clean `static_ip` / `surfshark` proxies (least-loaded + round-robin),
    /// then overflows to `residential` proxies with dedicated round-robin to avoid hammering one Resi IP.
    DynamicClean,
}

impl ProxyRotationStrategy {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "round_robin" | "roundrobin" => Some(Self::RoundRobin),
            "random" => Some(Self::Random),
            "sticky_session" | "sticky" | "sticky_10m" | "timed_10m" => Some(Self::StickySession),
            "lowest_failures" | "health" | "healthy" => Some(Self::LowestFailures),
            "dynamic_clean" | "clean_balance" | "clean" | "static_then_resi" => {
                Some(Self::DynamicClean)
            }
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RoundRobin => "round_robin",
            Self::Random => "random",
            Self::StickySession => "sticky_session",
            Self::LowestFailures => "lowest_failures",
            Self::DynamicClean => "dynamic_clean",
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Query criteria when selecting an upstream proxy from the pool.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxySelectionQuery {
    pub session_id: Option<String>,
    pub country: Option<String>,
    pub tag: Option<String>,
    #[serde(default)]
    pub pool: Option<String>,
    pub preferred_id: Option<String>,
    pub strategy: Option<ProxyRotationStrategy>,
    /// When true, activates `dynamic_clean` tiered balancing (clean `static_ip` first -> `residential` round-robin).
    #[serde(default)]
    pub dynamic_clean: bool,
    /// When true, forces strict `round_robin` rotation across healthy proxies instead of keeping
    /// a sticky, leased, or `dynamic_clean`-pinned proxy.
    #[serde(default, skip_serializing_if = "is_false")]
    pub round_robin: bool,
    /// Optional client IP address for session-aware load balancing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// Optional target provider/service scope (e.g. `"muse"`, `"domain"`, `"meta"`) for per-`(client_ip, provider)` failure isolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Enables short-TTL lease affinity for data-plane connections (`:3128`) so parallel
    /// connections for the same `(client, provider)` share the same clean Exit IP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub lease_affinity: bool,
    /// Proxy IDs to exclude (e.g. proxies that just returned HTTP 407 or connection errors).
    #[serde(default)]
    pub exclude_ids: Vec<String>,
}

/// Product tier used by the `DynamicClean` load balancer:
/// `StaticIp` (Surfshark, Static ISP, VPN) -> `Residential` (round-robin overflow) -> `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProductTier {
    StaticIp,
    Residential,
    Other,
}

impl super::UpstreamProxy {
    /// Returns `true` when this proxy belongs to a Residential product/pool
    /// (e.g. tagged/pooled as `residential`/`resi`, sticky-session residential gateway, or known Resi host).
    pub fn is_residential_product(&self) -> bool {
        let pool_match = self.pool_name.as_deref().is_some_and(|p| {
            let low = p.trim().to_ascii_lowercase();
            low == "residential" || low == "resi" || low.contains("residential")
        });
        let tag_match = self.tags.iter().any(|t| {
            let low = t.trim().to_ascii_lowercase();
            low == "residential"
                || low == "resi"
                || low.contains("residential")
                || low == "bifrost"
                || low == "dataimpulse"
        });
        let host_low = self.host.to_ascii_lowercase();
        let host_match = host_low.contains("pr.oxylabs")
            || host_low.contains("bifrostnetwork")
            || host_low.contains("dataimpulse")
            || host_low.contains("evomi")
            || host_low.contains("iproyal")
            || host_low.contains("gw.rayobyte")
            || host_low.contains("residential.rayobyte")
            || (host_low.ends_with(".rayobyte.com") && !host_low.starts_with("dc."))
            || host_low.contains("resi.");
        let sticky_match = self.sticky_session.as_ref().is_some_and(|s| s.enabled);
        pool_match || tag_match || host_match || sticky_match
    }

    /// Returns `true` when this proxy belongs to a clean Static IP / ISP / VPN product
    /// (e.g. Surfshark, `static_ip`, `static_isp`, `vpn`, `isp`) and is not a residential proxy.
    pub fn is_static_ip_product(&self) -> bool {
        if self.is_residential_product() {
            return false;
        }
        let pool_match = self.pool_name.as_deref().is_some_and(|p| {
            let low = p.trim().to_ascii_lowercase();
            low == "static_ip"
                || low == "static_isp"
                || low == "static"
                || low == "surfshark"
                || low == "vpn"
                || low == "isp"
                || low.contains("static")
                || low.contains("surfshark")
        });
        let tag_match = self.tags.iter().any(|t| {
            let low = t.trim().to_ascii_lowercase();
            low == "static_ip"
                || low == "static_isp"
                || low == "static"
                || low == "surfshark"
                || low == "vpn"
                || low == "isp"
                || low.contains("static")
                || low.contains("surfshark")
        });
        let host_low = self.host.to_ascii_lowercase();
        let name_low = self.name.to_ascii_lowercase();
        let host_or_name_match = host_low.contains("surfshark") || name_low.contains("surfshark");
        pool_match || tag_match || host_or_name_match
    }

    /// Classifies this proxy into its `DynamicClean` load-balancing tier.
    pub fn product_tier(&self) -> ProxyProductTier {
        if self.is_static_ip_product() {
            ProxyProductTier::StaticIp
        } else if self.is_residential_product() {
            ProxyProductTier::Residential
        } else {
            ProxyProductTier::Other
        }
    }

    /// Deterministic success rate in basis points (`0..=10_000`, where `10_000` = 100.00%).
    ///
    /// - Proven 100% healthy proxies (`success_count > 0 && failure_count == 0`) score `10_000`.
    /// - Brand-new untested proxies (`0 / 0`) score `9_500` (95%) so proven healthy proxies are
    ///   preferred without starving untested ones, while untested proxies still beat degraded ones.
    /// - Proxies with failures score `success_count * 10_000 / (success_count + failure_count)`.
    pub fn success_rate_bps(&self) -> u32 {
        let total = self
            .success_count
            .saturating_add(u64::from(self.failure_count));
        if total == 0 {
            return 9_500;
        }
        let bps = self.success_count.saturating_mul(10_000) / total;
        u32::try_from(bps.min(10_000)).unwrap_or(10_000)
    }
}
