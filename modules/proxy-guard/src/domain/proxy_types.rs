//! Value Objects & Configuration Types for Upstream Proxies.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain::proxy`).

use super::proxy_parser::{
    countries_match, extract_country_from_auth, infer_provider_host_country, normalize_iso_country,
};
use super::proxy_region::{
    normalize_optional_country_filter, normalize_optional_country_list,
    normalize_optional_region_filter,
};
use serde::{Deserialize, Serialize};

fn default_sticky_ttl_secs() -> u64 {
    900
}

/// Sticky session configuration for rotating residential proxies.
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
    #[default]
    RoundRobin,
    Random,
    StickySession,
    LowestFailures,
    DynamicClean,
    CleanStrict,
    /// Cost-Aware Discounted Thompson Sampling (`gamma = 0.999`).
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

/// Cleanliness SLA tier requested by a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CleanProxyTier {
    #[default]
    Standard,
    CleanPrefer,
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
            "http_403" | "403" | "forbidden" | "dirty" | "dirty_ip" | "fraud" | "fraud_reject" => {
                Some(Self::Http403)
            }
            "captcha" | "recaptcha" | "hcaptcha" | "arkose" => Some(Self::Captcha),
            "cloudflare_challenge" | "cloudflare" | "turnstile" | "cf_challenge" => {
                Some(Self::CloudflareChallenge)
            }
            "checkpoint" | "account_checkpoint" | "waf_block" => Some(Self::Checkpoint),
            "exit_ip_rotated" | "ip_drift" | "ip_rotated" | "timeout" | "slow" | "congested"
            | "rotate" => Some(Self::ExitIpRotated),
            _ => None,
        }
    }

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
    /// Optional macro-region filter (`NA`, `EU`, `AS`, `SA`, `OC`, `AF`, `ME`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub tag: Option<String>,
    #[serde(default)]
    pub pool: Option<String>,
    pub preferred_id: Option<String>,
    pub strategy: Option<ProxyRotationStrategy>,
    #[serde(default)]
    pub dynamic_clean: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub round_robin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub lease_affinity: bool,
    #[serde(default)]
    pub exclude_ids: Vec<String>,
    /// Optional list of ISO country codes to exclude before strategy selection (e.g. `["VN"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_countries: Vec<String>,
}

impl ProxySelectionQuery {
    pub fn normalized_country(&self) -> Option<String> {
        normalize_optional_country_filter(self.country.as_deref())
    }

    pub fn normalized_countries(&self) -> Vec<String> {
        normalize_optional_country_list(self.country.as_deref())
    }

    /// Returns deduplicated canonical uppercase ISO country codes to exclude.
    #[must_use]
    pub fn normalized_excluded_countries(&self) -> Vec<String> {
        if self.exclude_countries.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.exclude_countries.len());
        for item in &self.exclude_countries {
            for norm in normalize_optional_country_list(Some(item.as_str())) {
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
        out
    }

    /// Returns `true` when `code` matches any country in `exclude_countries`.
    #[must_use]
    pub fn is_country_excluded(&self, code: &str) -> bool {
        let trimmed = code.trim();
        if trimmed.is_empty() || self.exclude_countries.is_empty() {
            return false;
        }
        self.normalized_excluded_countries()
            .iter()
            .any(|ex| countries_match(trimmed, ex))
    }

    /// Resolves explicit `country` targets after subtracting `exclude_countries`:
    /// - `None` when no explicit `country` filter was requested (`country` omitted or wildcard).
    /// - `Some(Vec::new())` when an explicit `country` filter was requested and every requested
    ///   country is also in `exclude_countries` (callers must fail closed with `None` / `404`).
    /// - `Some(remaining)` when one or more explicitly requested countries remain allowed.
    #[must_use]
    pub fn effective_target_countries(&self) -> Option<Vec<String>> {
        let raw = self.normalized_countries();
        if raw.is_empty() {
            return None;
        }
        let filtered: Vec<String> = raw
            .into_iter()
            .filter(|cc| !self.is_country_excluded(cc))
            .collect();
        Some(filtered)
    }

    /// Primary explicit target country after subtracting `exclude_countries`.
    #[must_use]
    pub fn effective_target_country(&self) -> Option<String> {
        self.effective_target_countries()
            .and_then(|v| v.into_iter().next())
    }

    /// Returns `true` when `proxy` belongs to an excluded country (or is an unpinned multi-country
    /// rotating port that cannot guarantee avoiding excluded countries) and is not being adapted
    /// to an explicit non-excluded target country.
    #[must_use]
    pub fn is_proxy_country_excluded(&self, proxy: &super::UpstreamProxy) -> bool {
        let excluded = self.normalized_excluded_countries();
        if excluded.is_empty() {
            return false;
        }
        if proxy.is_multi_country_rotating() {
            return true;
        }
        let Some(proxy_cc) = proxy.effective_country_code() else {
            return false;
        };
        if !excluded.iter().any(|ex| countries_match(&proxy_cc, ex)) {
            return false;
        }
        if let Some(targets) = self.effective_target_countries() {
            if !targets.is_empty() && targets.iter().any(|tc| proxy.adapt_country(tc).is_some()) {
                return false;
            }
        }
        true
    }

    pub fn matches_country_code(&self, code: &str) -> bool {
        if self.is_country_excluded(code) {
            return false;
        }
        match self.effective_target_countries() {
            None => true,
            Some(list) => list.iter().any(|cc| countries_match(code, cc)),
        }
    }

    pub fn normalized_region(&self) -> Option<String> {
        normalize_optional_region_filter(self.region.as_deref())
    }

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

/// Product tier used by the `DynamicClean` load balancer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProductTier {
    StaticIp,
    Residential,
    Other,
}

pub fn is_bridge_resi_pool(label: &str) -> bool {
    let low = label.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "bridge_resi" | "sub_resi" | "flat_resi" | "mihomo_resi" | "gost_resi"
    )
}

pub fn is_metered_residential_pool_or_tag(label: &str) -> bool {
    is_residential_pool_or_tag(label) && !is_bridge_resi_pool(label)
}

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
        || low.contains("oxylabs")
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

/// Returns `true` when `label` explicitly names a fixed-bandwidth / static / VPN / datacenter
/// pool or tag where per-GB residential optimization and GB-savings logging do not apply.
pub fn is_static_or_unmetered_pool(label: &str) -> bool {
    let low = label.trim().to_ascii_lowercase();
    if low.is_empty() || is_residential_pool_or_tag(&low) {
        return false;
    }
    matches!(
        low.as_str(),
        "static_ip"
            | "static_isp"
            | "static"
            | "surfshark"
            | "vpn"
            | "isp"
            | "datacenter"
            | "dc"
            | "hosting"
            | "cloud"
            | "unmetered"
    ) || low.contains("static")
        || low.contains("surfshark")
}

pub fn is_explicit_non_resi_pool(pool: Option<&str>) -> bool {
    pool.map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("default"))
        .is_some_and(|p| !is_residential_pool_or_tag(p))
}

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
    /// Resolves the known ISO 3166-1 alpha-2 country code for this proxy from explicit
    /// `country`, trusted provider hostname (`*.surfshark.com` / `*.totallyacdn.com`), or auth markers.
    #[must_use]
    pub fn effective_country_code(&self) -> Option<String> {
        if self.is_region_only() {
            return None;
        }
        self.country
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_iso_country)
            .or_else(|| infer_provider_host_country(&self.host))
            .or_else(|| {
                self.auth
                    .as_ref()
                    .and_then(extract_country_from_auth)
                    .map(|cc| normalize_iso_country(&cc))
            })
    }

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

    /// Returns `true` when this proxy belongs to a fixed-bandwidth static IP, VPN, or datacenter tier.
    pub fn is_static_or_unmetered_product(&self) -> bool {
        !self.is_residential_product()
            && (self.is_static_ip_product() || self.is_datacenter_product())
    }

    /// Returns `true` when this proxy is a residential exit backed by a flat-rate / subscription
    /// local bridge (e.g. Mihomo `家宽` Hysteria2), rather than a per-GB metered residential gateway.
    #[must_use]
    pub fn is_subscription_bridge_resi(&self) -> bool {
        self.is_residential_product()
            && self.tags.iter().any(|t| {
                let low = t.trim().to_ascii_lowercase();
                low.starts_with("bridge:")
                    || is_bridge_resi_pool(&low)
                    || matches!(
                        low.as_str(),
                        "mihomo" | "gost" | "flat_rate" | "unmetered_resi"
                    )
            })
    }

    /// Returns `true` when this proxy is a per-GB metered residential/mobile gateway
    /// (such as Bifrost, Oxylabs, BrightData, or DataImpulse) rather than a flat-rate
    /// subscription bridge (`bridge_resi`) or static/datacenter IP.
    #[must_use]
    pub fn is_paid_metered_resi(&self) -> bool {
        self.is_residential_product() && !self.is_subscription_bridge_resi()
    }

    #[must_use]
    pub fn effective_pool_label(&self, requested_pool: Option<&str>) -> String {
        let is_meaningful_pool = |s: &&str| {
            !s.is_empty() && !s.eq_ignore_ascii_case("default") && !s.eq_ignore_ascii_case("auto")
        };
        if self.is_subscription_bridge_resi() {
            if let Some(req) = requested_pool.map(str::trim).filter(is_meaningful_pool) {
                if !is_residential_pool_or_tag(req) {
                    return req.to_string();
                }
            }
            return "bridge_resi".to_string();
        }
        if let Some(req) = requested_pool.map(str::trim).filter(is_meaningful_pool) {
            return req.to_string();
        }
        if let Some(pool) = self
            .pool_name
            .as_deref()
            .map(str::trim)
            .filter(is_meaningful_pool)
        {
            return pool.to_string();
        }
        if self.is_residential_product() {
            return "residential".to_string();
        }
        if self.is_static_ip_product() {
            "static_ip".to_string()
        } else if self.is_datacenter_product() {
            "datacenter".to_string()
        } else {
            "default".to_string()
        }
    }

    pub fn product_tier(&self) -> ProxyProductTier {
        if self.is_static_ip_product() {
            ProxyProductTier::StaticIp
        } else if self.is_residential_product() {
            ProxyProductTier::Residential
        } else {
            ProxyProductTier::Other
        }
    }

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

    pub fn base_clean_score(&self) -> u8 {
        let asn_part = u32::from(self.asn_lineage_score()) * 35;
        let rate_pct = self.success_rate_bps() / 100;
        let health_part = rate_pct * 55;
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

    /// Returns `true` when retrying this gateway with a fresh session token rotates to a new exit IP.
    pub fn can_rotate_exit_session(&self) -> bool {
        self.supports_session_token_rotation()
    }
}

/// Serializable node latency & Netflix `Gradient2` concurrency record for cross-process SQLite WAL sync.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BanditNodeSnapshotRecord {
    pub proxy_id: String,
    pub peak_ewma_us: f64,
    pub short_ewma_us: f64,
    pub long_ewma_us: f64,
    pub adaptive_limit: f64,
    pub updated_epoch_ms: u64,
}

/// Serializable Discounted Thompson Sampling arm posterior for cross-process SQLite WAL sync.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BanditArmSnapshotRecord {
    pub provider: String,
    pub proxy_id: String,
    pub alpha: f64,
    pub beta: f64,
    pub decayed_failures: f64,
    pub pulls: u64,
    pub updated_epoch_ms: u64,
}

/// Cross-process snapshot of `BanditEwmaEngine` shared between `:3128` daemon and `stdio-stream` workers.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct BanditEwmaSnapshot {
    pub nodes: Vec<BanditNodeSnapshotRecord>,
    pub arms: Vec<BanditArmSnapshotRecord>,
}
