//! Value Objects & Configuration Types for Upstream Proxies.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain::proxy`).

use serde::{Deserialize, Serialize};

fn default_sticky_ttl_secs() -> u64 {
    900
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
    /// Dynamic cleanliness-first load balancer (`clean_prefer`):
    /// ranks by `CleanScore` (`0..=100`), prefers clean `static_ip` / `residential` (`>= 80`), overflows cleanly.
    DynamicClean,
    /// Strict verified-clean SLA (`clean_strict`):
    /// fails closed (`None` / HTTP 503) unless `CleanScore >= 85`, non-datacenter lineage, and 0 anti-bot penalties.
    CleanStrict,
    /// Cost-Aware Discounted Thompson Sampling (`gamma = 0.999`):
    /// minimizes expected cost per clean response across `StaticIp` vs `Residential` tiers.
    CostBandit,
    /// Finagle/Linkerd Power-of-Two-Choices (`P2C`) with `Peak-EWMA` (`tau = 10s`) RTT scoring.
    P2cPeakEwma,
}

impl ProxyRotationStrategy {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "round_robin" | "roundrobin" => Some(Self::RoundRobin),
            "random" => Some(Self::Random),
            "sticky_session" | "sticky" | "sticky_10m" | "timed_10m" => Some(Self::StickySession),
            "lowest_failures" | "health" | "healthy" => Some(Self::LowestFailures),
            "dynamic_clean" | "clean_balance" | "clean" | "clean_prefer" | "prefer_clean"
            | "static_then_resi" => Some(Self::DynamicClean),
            "clean_strict" | "strict_clean" | "clean-strict" | "strict-clean" | "strictclean" => {
                Some(Self::CleanStrict)
            }
            "cost_bandit" | "cost-bandit" | "bandit" | "thompson" | "thompson_sampling" => {
                Some(Self::CostBandit)
            }
            "p2c_peak_ewma" | "p2c-peak-ewma" | "p2c" | "peak_ewma" | "p2c_ewma" => {
                Some(Self::P2cPeakEwma)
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
            Self::CleanStrict => "clean_strict",
            Self::CostBandit => "cost_bandit",
            Self::P2cPeakEwma => "p2c_peak_ewma",
        }
    }
}

/// Cleanliness SLA tier requested by a client (`X-Proxy-Tier`, `~clean`, `clean_strict`, `/proxies/next`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CleanProxyTier {
    /// Normal pool rotation across healthy proxies.
    #[default]
    Standard,
    /// Soft clean preference: ranks candidates by `CleanScore` (`0..=100`), prefers `>= 80`, overflows cleanly to `>= 55`.
    CleanPrefer,
    /// Hard clean SLA: fails closed (`503` / `None`) unless `CleanScore >= 85`, non-datacenter lineage, and 0 active anti-bot penalties.
    CleanStrict,
}

impl CleanProxyTier {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" | "default" | "any" | "none" => Some(Self::Standard),
            "clean_prefer" | "clean-prefer" | "prefer_clean" | "prefer-clean" | "preferclean"
            | "clean" | "dynamic_clean" => Some(Self::CleanPrefer),
            "clean_strict" | "clean-strict" | "strict_clean" | "strict-clean" | "strictclean"
            | "strict" | "verified_clean" => Some(Self::CleanStrict),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::CleanPrefer => "clean_prefer",
            Self::CleanStrict => "clean_strict",
        }
    }

    pub fn is_default(&self) -> bool {
        matches!(self, Self::Standard)
    }
}

/// Application-layer anti-bot / reputation feedback signal reported via `POST /proxies/feedback`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyFeedbackSignal {
    CleanOk,
    Http429,
    Http403,
    Captcha,
    CloudflareChallenge,
    Checkpoint,
    ExitIpRotated,
}

impl ProxyFeedbackSignal {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "clean_ok" | "ok" | "success" | "clean" => Some(Self::CleanOk),
            "http_429" | "429" | "rate_limit" | "ratelimit" => Some(Self::Http429),
            "http_403" | "403" | "forbidden" => Some(Self::Http403),
            "captcha" | "recaptcha" | "hcaptcha" | "arkose" => Some(Self::Captcha),
            "cloudflare_challenge" | "cloudflare" | "turnstile" | "cf_challenge" => {
                Some(Self::CloudflareChallenge)
            }
            "checkpoint" | "account_checkpoint" | "waf_block" => Some(Self::Checkpoint),
            "exit_ip_rotated" | "ip_drift" | "ip_rotated" => Some(Self::ExitIpRotated),
            _ => None,
        }
    }

    /// Penalty points (`0..=75`) subtracted from `CleanScore` for the target provider,
    /// plus provider-scoped cooldown duration in seconds (`None` for positive recovery).
    pub fn penalty_and_cooldown(&self) -> (i16, Option<u64>) {
        match self {
            Self::CleanOk => (-10, None),
            Self::Http429 => (35, Some(300)),
            Self::Http403 => (45, Some(600)),
            Self::Captcha | Self::CloudflareChallenge => (60, Some(1_800)),
            Self::Checkpoint => (70, Some(3_600)),
            Self::ExitIpRotated => (25, Some(120)),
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

impl ProxySelectionQuery {
    /// Resolves the effective cleanliness SLA tier requested by this query.
    ///
    /// `round_robin` is an explicit rotation override: it must rotate across every
    /// healthy proxy instead of letting `dynamic_clean` narrow the candidate set.
    pub fn clean_tier(&self) -> CleanProxyTier {
        if self.strategy == Some(ProxyRotationStrategy::CleanStrict) {
            CleanProxyTier::CleanStrict
        } else if self.round_robin {
            CleanProxyTier::Standard
        } else if self.dynamic_clean || self.strategy == Some(ProxyRotationStrategy::DynamicClean) {
            CleanProxyTier::CleanPrefer
        } else {
            CleanProxyTier::Standard
        }
    }

    /// Applies an explicit `CleanProxyTier` onto this query.
    pub fn set_clean_tier(&mut self, tier: CleanProxyTier) {
        match tier {
            CleanProxyTier::CleanStrict => {
                self.dynamic_clean = true;
                self.strategy = Some(ProxyRotationStrategy::CleanStrict);
            }
            CleanProxyTier::CleanPrefer => {
                self.dynamic_clean = true;
                if self.strategy == Some(ProxyRotationStrategy::CleanStrict) {
                    self.strategy = Some(ProxyRotationStrategy::DynamicClean);
                }
            }
            CleanProxyTier::Standard => {}
        }
    }

    /// Returns explicit `session_id` if provided, else any inline session token embedded in
    /// `preferred_id` (`id-<host>:<port>:<username>`).
    pub fn effective_session_id(&self) -> Option<&str> {
        self.session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.preferred_id
                    .as_deref()
                    .and_then(super::extract_inline_session_token_from_id)
            })
    }
}

/// Product tier used by the `DynamicClean` load balancer:
/// `StaticIp` (Surfshark, Static ISP, VPN) -> `Residential` (round-robin overflow) -> `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProductTier {
    StaticIp,
    Residential,
    Other,
}

/// Canonical single source of truth for classifying whether a pool name or tag denotes
/// a pay-per-GB Residential / Mobile proxy tier.
pub fn is_residential_pool_or_tag(label: &str) -> bool {
    let low = label.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    low == "residential"
        || low == "resi"
        || low == "mobile"
        || low.contains("residential")
        || low.starts_with("resi_")
        || low.starts_with("resi-")
        || low.ends_with("_resi")
        || low.ends_with("-resi")
        || low.contains("_resi_")
        || low.contains("-resi-")
        || low.starts_with("mobile_")
        || low.starts_with("mobile-")
        || low.ends_with("_mobile")
        || low.ends_with("-mobile")
        || matches!(
            low.as_str(),
            "bifrost"
                | "dataimpulse"
                | "brightdata"
                | "smartproxy"
                | "decodo"
                | "soax"
                | "netnut"
                | "evomi"
                | "iproyal"
        )
}

/// Returns `true` when the client explicitly requested a non-residential pool
/// (e.g. `static_ip`, `static_isp`, `isp`, `datacenter`, `surfshark`) rather than
/// leaving the pool unspecified/`default` or requesting a residential pool.
pub fn is_explicit_non_resi_pool(pool: Option<&str>) -> bool {
    pool.map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("default"))
        .is_some_and(|p| !is_residential_pool_or_tag(p))
}

/// Resolves the effective pool name when a domain rule specifies `RuleAction::RoutePool(rule_pool)`.
///
/// LEAK-2 protection:
/// - If the client explicitly requested a non-RESI pool (`static_ip`, `isp`, `datacenter`, etc.)
///   and the rule targets a residential pool, preserve the client's explicit non-RESI pool so
///   unmetered/media workers are never silently redirected onto pay-per-GB residential bandwidth.
/// - Returns `(effective_pool, rule_forced_residential)` where `rule_forced_residential` is `true`
///   if the rule redirected an unspecified/non-RESI client query onto a residential pool.
pub fn resolve_route_pool_target(client_pool: Option<&str>, rule_pool: &str) -> (String, bool) {
    let trimmed_client = client_pool
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("default"));
    let rule_is_resi = is_residential_pool_or_tag(rule_pool);
    if let Some(cp) = trimmed_client {
        if !is_residential_pool_or_tag(cp) && rule_is_resi {
            return (cp.to_string(), false);
        }
    }
    let forced_resi = rule_is_resi && !trimmed_client.is_some_and(is_residential_pool_or_tag);
    (rule_pool.to_string(), forced_resi)
}

/// Canonical single source of truth for identifying known Residential / Mobile upstream gateways.
pub fn is_residential_provider_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() || h.starts_with("dc.") {
        return false;
    }
    h.starts_with("pr.")
        || h.contains("pr.oxylabs")
        || h.contains("bifrostnetwork")
        || h.contains("dataimpulse")
        || h.contains("evomi")
        || h.contains("iproyal")
        || h.contains("superproxy.io")
        || h.contains("luminati.io")
        || h.contains("smartproxy.com")
        || h.contains("decodo.com")
        || h.contains("soax.com")
        || h.contains("netnut.io")
        || h.contains("gw.rayobyte")
        || h.contains("residential.rayobyte")
        || h.ends_with(".rayobyte.com")
        || h.contains("resi.")
}

impl super::UpstreamProxy {
    /// Returns `true` when this proxy is explicitly classified as a Datacenter / Cloud Hosting proxy.
    pub fn is_datacenter_product(&self) -> bool {
        let host_low = self.host.to_ascii_lowercase();
        let pool_dc = self.pool_name.as_deref().is_some_and(|p| {
            let low = p.trim().to_ascii_lowercase();
            matches!(low.as_str(), "datacenter" | "dc" | "hosting" | "cloud")
        });
        let tag_dc = self.tags.iter().any(|t| {
            let low = t.trim().to_ascii_lowercase();
            matches!(
                low.as_str(),
                "datacenter" | "dc" | "hosting" | "cloud" | "dirty"
            )
        });
        let user_dc = self.auth.as_ref().is_some_and(|a| {
            let u = a.username.to_ascii_lowercase();
            u.starts_with("user-dc") || u.contains("-dc_") || u.contains("_dc_")
        });
        host_low.starts_with("dc.") || pool_dc || tag_dc || user_dc
    }

    /// Returns `true` when this proxy belongs to a Residential product/pool
    /// (e.g. tagged/pooled as `residential`/`resi`, sticky-session residential gateway, or known Resi host).
    pub fn is_residential_product(&self) -> bool {
        if self.is_datacenter_product() {
            return false;
        }
        let pool_match = self
            .pool_name
            .as_deref()
            .is_some_and(is_residential_pool_or_tag);
        let tag_match = self.tags.iter().any(|t| is_residential_pool_or_tag(t));
        let host_match = is_residential_provider_host(&self.host);
        let sticky_match = self.sticky_session.as_ref().is_some_and(|s| s.enabled);
        pool_match || tag_match || host_match || sticky_match
    }

    /// Returns `true` when this proxy belongs to a clean Static IP / ISP / VPN product
    /// (e.g. Surfshark, `static_ip`, `static_isp`, `vpn`, `isp`) and is not a residential proxy.
    pub fn is_static_ip_product(&self) -> bool {
        if self.is_datacenter_product() || self.is_residential_product() {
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

    /// Resolves the metered telemetry pool label for an actual selected proxy:
    /// 1. Explicit `requested_pool` when provided by the caller or `RoutePool` rule,
    /// 2. The proxy's own configured `pool_name` (`residential`, `static_ip`, etc.),
    /// 3. Product-tier fallback (`"residential"` or `"static_ip"`),
    /// 4. `"default"` for unclassified generic proxies.
    #[must_use]
    pub fn effective_pool_label(&self, requested_pool: Option<&str>) -> String {
        if let Some(req) = requested_pool.map(str::trim).filter(|s| !s.is_empty()) {
            return req.to_string();
        }
        if let Some(pool) = self
            .pool_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return pool.to_string();
        }
        if self.is_residential_product() {
            "residential".to_string()
        } else if self.is_static_ip_product() {
            "static_ip".to_string()
        } else {
            "default".to_string()
        }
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

    /// ASN / IP lineage cleanliness baseline (`0..=100`).
    /// Residential/Mobile ISP = `100`, Verified Clean tag = `96`, Static ISP = `90`,
    /// Unclassified = `86`, Datacenter/Hosting = `30`.
    pub fn asn_lineage_score(&self) -> u8 {
        if self.is_datacenter_product() {
            return 30;
        }
        if self.tags.iter().any(|t| {
            matches!(
                t.trim().to_ascii_lowercase().as_str(),
                "clean" | "verified_clean"
            )
        }) {
            return 100;
        }
        if self.is_residential_product() {
            return 100;
        }
        if self.is_static_ip_product() {
            return 90;
        }
        86
    }

    /// Computes baseline `CleanScore` (`0..=100`) from ASN lineage (`35%`), global health rate (`50%`),
    /// and failure streak penalty (`15%`) when no provider-specific snapshot is supplied.
    pub fn base_clean_score(&self) -> u8 {
        let asn_part = u32::from(self.asn_lineage_score()) * 35; // max 3500
        let rate_pct = self.success_rate_bps() / 100; // 0..=100
        let health_part = rate_pct * 55; // max 5500
        let freshness_part: u32 = if self.failure_count == 0 { 1000 } else { 0 };
        let streak_penalty = self.failure_count.saturating_mul(1800);
        let raw = asn_part
            .saturating_add(health_part)
            .saturating_add(freshness_part)
            .saturating_sub(streak_penalty);
        u8::try_from((raw / 100).min(100)).unwrap_or(100)
    }

    /// Deterministic success rate in basis points (`0..=10_000`, where `10_000` = 100.00%).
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
