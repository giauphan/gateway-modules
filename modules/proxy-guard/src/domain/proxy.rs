//! Domain entities and value objects for upstream proxies, routing strategies, and authentication.
//!
//! Clean Architecture: Core Domain Layer.
//! Pure business rules with zero transport, framework, or database dependencies.

pub use super::proxy_parser::parse_country_input;
use super::proxy_parser::{
    compute_proxy_id, extract_cli_proxy_auth, extract_country_from_auth,
    extract_country_from_username, has_malformed_auth_username, infer_provider_host_country,
    infer_proxy_tier_tag, is_rayobyte_password_routed_host, parse_proxy_components,
    replace_country_in_username, replace_existing_country_marker, split_inline_geo_and_tag,
    strip_cli_proxy_prefix,
};
use super::proxy_region::{
    extract_region_from_auth_text, infer_provider_host_region, is_auto_region_token,
    is_unambiguous_region_token, normalize_region_code, strip_trailing_region_annotation,
};
use super::proxy_tls_sni::{
    deserialize_opt_tls_sni, format_proxy_url, is_ip_literal_host, normalize_and_validate_tls_sni,
    validate_proxy_for_persistence,
};
pub use super::proxy_types::{
    CleanProxyTier, PlaywrightProxyConfig, ProxyFeedbackSignal, ProxyRotationStrategy,
    ProxySelectionQuery, StickySessionConfig,
};
use serde::{Deserialize, Serialize};
use std::ops::Not;

/// Upstream proxy protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Http,
    Https,
    Socks5,
}

impl ProxyProtocol {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" => Self::Socks5,
            "https" => Self::Https,
            _ => Self::Http,
        }
    }

    pub fn scheme(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
        }
    }
}

/// Upstream proxy authentication credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

/// Upstream proxy configuration and health metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamProxy {
    pub id: String,
    pub name: String,
    pub url: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    /// Optional DNS hostname used for TLS SNI and X.509 certificate verification on raw-IP `https://` proxies.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_tls_sni",
        skip_serializing_if = "Option::is_none"
    )]
    pub tls_sni: Option<String>,
    pub auth: Option<ProxyAuth>,
    pub country: Option<String>,
    /// Optional macro-region code (`NA`, `EU`, `AS`, `SA`, `OC`, `AF`, `ME`) for regional proxies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// True when this proxy only routes by geographic region (cannot fix a specific country)
    /// and therefore MUST ONLY serve requests that do not select a fixed `country`.
    #[serde(default, skip_serializing_if = "Not::not")]
    pub region_only: bool,
    pub weight: u32,
    pub enabled: bool,
    pub failure_count: u32,
    pub success_count: u64,
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky_session: Option<StickySessionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_until_epoch_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_until_epoch_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_at: Option<String>,
}

impl UpstreamProxy {
    /// Parses an upstream proxy definition string into a structured [`UpstreamProxy`] entity.
    pub fn parse(
        raw_url: &str,
        name: Option<&str>,
        country: Option<&str>,
        tags: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let (without_trailing_reg, trailing_region) = strip_trailing_region_annotation(raw_url);
        let trimmed = strip_cli_proxy_prefix(without_trailing_reg);
        if trimmed.is_empty() {
            return Err("Proxy URL cannot be empty".to_string());
        }

        let (stripped_url, inline_tag_country, inline_region, inline_tag) =
            split_inline_geo_and_tag(trimmed);
        let (protocol, host, port, parsed_auth, vendor_country, parsed_tls_sni) =
            parse_proxy_components(stripped_url)?;
        if let Some(ref sni) = parsed_tls_sni {
            if protocol != ProxyProtocol::Https {
                return Err(format!(
                    "Proxy '{host}' specifies 'tls_sni' ('{sni}'), which is only supported for 'https://' upstream proxies"
                ));
            }
        }
        let tls_sni = parsed_tls_sni.filter(|sni| !sni.eq_ignore_ascii_case(&host));
        let auth = parsed_auth.or_else(|| extract_cli_proxy_auth(without_trailing_reg));

        let (arg_country, arg_region, arg_auto_region) = match country.map(str::trim) {
            Some(c) if is_auto_region_token(c) => (None, None, true),
            Some(c) if is_unambiguous_region_token(c) => {
                (None, normalize_region_code(c).map(str::to_string), true)
            }
            other => (other, None, false),
        };

        let parsed_country_arg = arg_country.and_then(parse_country_input);
        let (explicit_country, force_cc_username) = match parsed_country_arg {
            Some((cc, append_cc)) => (Some(cc), append_cc),
            None => (None, false),
        };

        let region_hint = trailing_region
            .map(str::to_string)
            .or(arg_region)
            .or(inline_region);

        let detected_country = if region_hint.is_some() || arg_auto_region {
            None
        } else {
            explicit_country
                .or(inline_tag_country)
                .or(vendor_country)
                .or_else(|| auth.as_ref().and_then(extract_country_from_auth))
                .or_else(|| infer_provider_host_country(&host))
                .or_else(|| tls_sni.as_deref().and_then(infer_provider_host_country))
        };

        let detected_region = region_hint
            .or_else(|| {
                auth.as_ref()
                    .and_then(|a| {
                        extract_region_from_auth_text(&a.username)
                            .or_else(|| extract_region_from_auth_text(&a.password))
                    })
                    .map(str::to_string)
            })
            .or_else(|| {
                detected_country
                    .is_none()
                    .then(|| {
                        infer_provider_host_region(&host)
                            .or_else(|| tls_sni.as_deref().and_then(infer_provider_host_region))
                            .map(str::to_string)
                    })
                    .flatten()
            });
        let region_only =
            arg_auto_region || (detected_region.is_some() && detected_country.is_none());

        let id = compute_proxy_id(&host, port, auth.as_ref(), detected_country.as_deref());
        let proxy_name = name.unwrap_or(&id).to_string();
        let canonical_url = format_proxy_url(
            protocol,
            &host,
            port,
            auth.as_ref(),
            tls_sni.as_deref(),
            false,
        );

        let mut merged_tags = tags.unwrap_or_default();
        if let Some(t) = inline_tag {
            if !merged_tags
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&t))
            {
                merged_tags.push(t);
            }
        }
        let uname_opt = auth.as_ref().map(|a| a.username.as_str());
        if let Some(tier_tag) = infer_proxy_tier_tag(&host, uname_opt).or_else(|| {
            tls_sni
                .as_deref()
                .and_then(|sni| infer_proxy_tier_tag(sni, uname_opt))
        }) {
            if !merged_tags
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(tier_tag))
            {
                merged_tags.push(tier_tag.to_string());
            }
        }

        let inferred_pool = merged_tags
            .iter()
            .find(|t| {
                matches!(
                    t.trim().to_ascii_lowercase().as_str(),
                    "residential"
                        | "resi"
                        | "static_ip"
                        | "static_isp"
                        | "surfshark"
                        | "datacenter"
                        | "dc"
                        | "mobile"
                        | "isp"
                        | "vpn"
                )
            })
            .or_else(|| merged_tags.first())
            .cloned();
        let proxy = Self {
            id,
            name: proxy_name,
            url: canonical_url,
            protocol,
            host,
            port,
            tls_sni,
            auth,
            country: detected_country.clone(),
            region: detected_region,
            region_only,
            weight: 1,
            enabled: true,
            failure_count: 0,
            success_count: 0,
            tags: merged_tags,
            pool_name: inferred_pool,
            sticky_session: None,
            quarantined_until_epoch_secs: None,
            cooldown_until_epoch_secs: None,
            last_error: None,
            last_error_at: None,
        };

        if force_cc_username && proxy.supports_cc_username_suffix() {
            if let Some(ref cc) = detected_country {
                return Ok(proxy.with_cc_username(cc));
            }
        }

        Ok(proxy)
    }

    /// Returns the TLS Server Name Indication (SNI) target used when dialing an `https://` upstream proxy.
    #[must_use]
    pub fn tls_server_name(&self) -> &str {
        self.tls_sni
            .as_deref()
            .map(|s| s.trim().trim_end_matches('.'))
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.host)
    }

    /// Returns `true` when this proxy configures a distinct DNS `tls_sni` hostname separate from `host`.
    #[must_use]
    pub fn has_custom_tls_sni(&self) -> bool {
        self.tls_sni
            .as_deref()
            .map(|s| s.trim().trim_end_matches('.'))
            .is_some_and(|sni| !sni.is_empty() && !sni.eq_ignore_ascii_case(&self.host))
    }

    /// Returns `true` when `host` is an IPv4 or IPv6 literal rather than a DNS hostname.
    #[must_use]
    pub fn is_raw_ip_host(&self) -> bool {
        is_ip_literal_host(&self.host)
    }

    /// Returns `true` when `host` points to a local loopback interface (`127.0.0.0/8`, `::1`, `localhost`).
    #[must_use]
    pub fn is_loopback_host(&self) -> bool {
        let clean = self.host.trim().trim_matches(['[', ']']);
        clean.eq_ignore_ascii_case("localhost")
            || clean
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    /// Returns `true` when this proxy is managed by a local bridge (`bridge:mihomo` or `bridge:gost`).
    #[must_use]
    pub fn is_bridge_managed(&self) -> bool {
        self.tags.iter().any(|t| {
            let low = t.trim().to_ascii_lowercase();
            low.starts_with("bridge:") || matches!(low.as_str(), "mihomo" | "gost")
        })
    }

    pub fn with_tls_sni(
        mut self,
        tls_sni: Option<String>,
        allow_recompute_geo: bool,
    ) -> Result<Self, String> {
        let prev_sni = self.tls_sni.clone();
        let normalized = match tls_sni {
            Some(raw) => {
                if self.protocol != ProxyProtocol::Https {
                    return Err(format!(
                        "Proxy '{}' specifies 'tls_sni' ('{raw}'), which is only supported for 'https://' upstream proxies",
                        self.host
                    ));
                }
                let norm = normalize_and_validate_tls_sni(&raw)?;
                (!norm.eq_ignore_ascii_case(&self.host)).then_some(norm)
            }
            None => None,
        };
        self.tls_sni = normalized;
        if allow_recompute_geo && self.tls_sni.is_none() && prev_sni.is_some() {
            let auth_has_reg = self.auth.as_ref().is_some_and(|a| {
                extract_region_from_auth_text(&a.username).is_some()
                    || extract_region_from_auth_text(&a.password).is_some()
            });
            if !auth_has_reg && infer_provider_host_region(&self.host).is_none() {
                self.region = None;
                self.region_only = false;
            }
            let auth_has_cc = self
                .auth
                .as_ref()
                .and_then(extract_country_from_auth)
                .is_some();
            if !auth_has_cc && infer_provider_host_country(&self.host).is_none() {
                self.country = None;
            }
        }
        if allow_recompute_geo && !self.is_region_only() && self.country.is_none() {
            self.country = self
                .tls_sni
                .as_deref()
                .and_then(infer_provider_host_country);
        }
        if allow_recompute_geo && self.country.is_none() && self.region.is_none() {
            if let Some(reg) = self.tls_sni.as_deref().and_then(infer_provider_host_region) {
                self.region = Some(reg.to_string());
                self.region_only = true;
            }
        }
        self.url = format_proxy_url(
            self.protocol,
            &self.host,
            self.port,
            self.auth.as_ref(),
            self.tls_sni.as_deref(),
            false,
        );
        Ok(self)
    }

    pub fn host_requires_auth(&self) -> bool {
        if self.tags.iter().any(|t| {
            t.eq_ignore_ascii_case("ip_auth")
                || t.eq_ignore_ascii_case("ip-auth")
                || t.eq_ignore_ascii_case("no_auth")
        }) {
            return false;
        }
        const AUTH_REQUIRED_SUFFIXES: &[&str] = &[
            "surfshark.com",
            "enzonic.com",
            "oxylabs.io",
            "brightdata.com",
            "luminati.io",
            "smartproxy.com",
            "decodo.com",
            "iproyal.com",
            "soax.com",
            "netnut.io",
            "rayobyte.com",
            "nordvpn.com",
            "protonvpn.net",
        ];
        let h = self.tls_server_name().trim().to_ascii_lowercase();
        AUTH_REQUIRED_SUFFIXES
            .iter()
            .any(|suffix| h == *suffix || h.ends_with(&format!(".{suffix}")))
    }

    pub fn concrete_hosts(&self) -> Vec<String> {
        super::proxy_range::expand_host_range(&self.host)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![self.host.clone()])
    }

    pub fn group_size(&self) -> usize {
        self.concrete_hosts().len()
    }

    pub fn is_group_proxy_member(&self) -> bool {
        if self.group_size() > 1 {
            return true;
        }
        self.id.split(':').next().is_some_and(|id_host| {
            super::proxy_range::expand_host_range(id_host).is_ok_and(|v| v.len() > 1)
        })
    }

    pub fn materialize_host(&self, concrete_host: &str) -> Self {
        if self.host == concrete_host {
            return self.clone();
        }
        let mut out = self.clone();
        out.host = concrete_host.to_string();
        out.name = if self.name == self.id {
            match &self.auth {
                Some(a) => format!("{concrete_host}:{}:{}", self.port, a.username),
                None => format!("{concrete_host}:{}", self.port),
            }
        } else {
            format!("{} ({concrete_host})", self.name)
        };
        out.url = format_proxy_url(
            self.protocol,
            concrete_host,
            self.port,
            self.auth.as_ref(),
            self.tls_sni.as_deref(),
            false,
        );
        out
    }

    pub fn concrete_id(&self) -> String {
        match &self.auth {
            Some(a) => format!("{}:{}:{}", self.host, self.port, a.username),
            None => format!("{}:{}", self.host, self.port),
        }
    }

    pub fn with_concrete_lease_id(&self) -> Self {
        let cid = self.concrete_id();
        if self.id == cid {
            return self.clone();
        }
        let mut out = self.clone();
        out.id = cid;
        out
    }

    pub fn validate_for_persistence(&self) -> Result<(), String> {
        validate_proxy_for_persistence(self)
    }

    pub fn has_malformed_auth_username(&self) -> bool {
        self.auth
            .as_ref()
            .is_some_and(|a| has_malformed_auth_username(&a.username))
    }

    pub fn supports_cc_username_suffix(&self) -> bool {
        if self.is_region_only() {
            return false;
        }
        let host_lower = self.tls_server_name().to_ascii_lowercase();
        if host_lower.ends_with(".enzonic.com") || host_lower == "enzonic.com" {
            return false;
        }
        let user_lower = self
            .auth
            .as_ref()
            .map(|a| a.username.to_ascii_lowercase())
            .unwrap_or_default();
        let pass_lower = self
            .auth
            .as_ref()
            .map(|a| a.password.to_ascii_lowercase())
            .unwrap_or_default();
        host_lower.starts_with("pr.")
            || host_lower.starts_with("dc.")
            || is_rayobyte_password_routed_host(&host_lower)
            || user_lower.starts_with("customer-")
            || user_lower.starts_with("user-dc")
            || user_lower.contains("resi")
            || user_lower.contains("-dc_")
            || user_lower.contains("_dc_")
            || user_lower.contains("-cc-")
            || user_lower.contains("_cc_")
            || user_lower.contains("-country-")
            || user_lower.contains("_country-")
            || user_lower.contains("-zone-")
            || pass_lower.contains("-country-")
            || pass_lower.contains("_country-")
    }

    pub fn has_likely_unintended_cc_suffix(&self) -> bool {
        let Some(ref auth) = self.auth else {
            return false;
        };
        let host_lower = self.tls_server_name().to_ascii_lowercase();
        let user_lower = auth.username.to_ascii_lowercase();
        let is_known_cc_provider = !self.is_region_only()
            && !host_lower.ends_with(".enzonic.com")
            && (host_lower.starts_with("pr.")
                || host_lower.starts_with("dc.")
                || is_rayobyte_password_routed_host(&host_lower)
                || user_lower.starts_with("customer-")
                || user_lower.starts_with("user-dc")
                || user_lower.contains("resi")
                || user_lower.contains("-dc_")
                || user_lower.contains("_dc_"));
        if is_known_cc_provider {
            return false;
        }
        let bytes = user_lower.as_bytes();
        bytes.len() >= 6
            && (&bytes[bytes.len() - 6..bytes.len() - 2] == b"-cc-"
                || &bytes[bytes.len() - 6..bytes.len() - 2] == b"_cc_")
            && bytes[bytes.len() - 2].is_ascii_alphabetic()
            && bytes[bytes.len() - 1].is_ascii_alphabetic()
    }

    pub fn masked_url(&self) -> String {
        format_proxy_url(
            self.protocol,
            &self.host,
            self.port,
            self.auth.as_ref(),
            self.tls_sni.as_deref(),
            true,
        )
    }

    pub fn to_masked(&self) -> Self {
        let mut cloned = self.clone();
        cloned.url = self.masked_url();
        if let Some(ref mut a) = cloned.auth {
            a.password = "***".to_string();
        }
        cloned
    }

    pub fn pool_line(&self) -> String {
        if let Some(ref cc) = self.country {
            let in_auth = self
                .auth
                .as_ref()
                .and_then(extract_country_from_auth)
                .map(|u| u.eq_ignore_ascii_case(cc))
                .unwrap_or(false);
            if !in_auth {
                return format!("{}#{}", self.url, cc);
            }
        } else if let Some(ref reg) = self.region {
            let in_host = infer_provider_host_region(self.tls_server_name())
                .is_some_and(|inferred| inferred.eq_ignore_ascii_case(reg));
            if !in_host {
                return format!("{}#region:{}", self.url, reg);
            }
        }
        self.url.clone()
    }

    pub fn to_playwright_config(&self) -> PlaywrightProxyConfig {
        PlaywrightProxyConfig {
            server: format!("{}://{}:{}", self.protocol.scheme(), self.host, self.port),
            username: self.auth.as_ref().map(|a| a.username.clone()),
            password: self.auth.as_ref().map(|a| a.password.clone()),
        }
    }

    pub fn with_cc_username(&self, target_country: &str) -> Self {
        if self.is_region_only() {
            return self.clone();
        }
        let target_upper = target_country.trim().to_ascii_uppercase();
        let target_lower = target_upper.to_ascii_lowercase();
        let mut updated = self.clone();
        updated.country = Some(target_upper);
        if let Some(ref a) = self.auth {
            if has_malformed_auth_username(&a.username) {
                return updated;
            }
            let password_country_mode = (is_rayobyte_password_routed_host(&updated.host)
                && extract_country_from_username(&a.username).is_none())
                || (extract_country_from_username(&a.password).is_some()
                    && extract_country_from_username(&a.username).is_none());
            let (new_username, new_password) = if password_country_mode {
                let adapted_pw = replace_existing_country_marker(&a.password, &target_lower)
                    .unwrap_or_else(|| {
                        format!(
                            "{}-country-{}",
                            a.password,
                            updated.country.as_deref().unwrap_or(&target_lower)
                        )
                    });
                (a.username.clone(), adapted_pw)
            } else {
                let adapted_user = replace_country_in_username(&a.username, &target_lower)
                    .unwrap_or_else(|| format!("{}-cc-{}", a.username, target_lower));
                (adapted_user, a.password.clone())
            };
            let new_auth = ProxyAuth {
                username: new_username,
                password: new_password,
            };
            let new_id = compute_proxy_id(
                &updated.host,
                updated.port,
                Some(&new_auth),
                updated.country.as_deref(),
            );
            updated.id = new_id.clone();
            if updated.name == self.id {
                updated.name = new_id;
            }
            updated.url = format_proxy_url(
                updated.protocol,
                &updated.host,
                updated.port,
                Some(&new_auth),
                updated.tls_sni.as_deref(),
                false,
            );
            updated.auth = Some(new_auth);
        }
        updated
    }

    pub fn is_auth_quarantined(&self, now_epoch_secs: u64) -> bool {
        self.quarantined_until_epoch_secs
            .is_some_and(|until| now_epoch_secs < until)
    }

    pub fn is_in_cooldown(&self, now_epoch_secs: u64) -> bool {
        self.cooldown_until_epoch_secs
            .is_some_and(|until| now_epoch_secs < until)
    }

    pub fn matches_pool(&self, pool: &str) -> bool {
        let target = pool.trim();
        if target.is_empty() {
            return true;
        }
        if super::proxy_types::is_bridge_resi_pool(target) {
            return self.is_subscription_bridge_resi();
        }
        if target.eq_ignore_ascii_case("metered_resi") || target.eq_ignore_ascii_case("paid_resi") {
            return self.is_residential_product() && !self.is_subscription_bridge_resi();
        }
        if let Some(ref pn) = self.pool_name {
            if pn.eq_ignore_ascii_case(target) {
                return true;
            }
        }
        self.tags.iter().any(|t| t.eq_ignore_ascii_case(target))
    }

    pub fn with_auth(self, auth: Option<ProxyAuth>) -> Self {
        self.with_auth_internal(auth, true)
    }

    pub(crate) fn with_auth_internal(
        mut self,
        auth: Option<ProxyAuth>,
        allow_recompute_country: bool,
    ) -> Self {
        let Some(a) = auth else {
            return self;
        };
        if a.username.is_empty() {
            return self;
        }
        let old_id = self.id.clone();
        if !self.is_region_only() && (allow_recompute_country || self.country.is_none()) {
            if let Some(inferred) = extract_country_from_auth(&a) {
                self.country = Some(inferred);
            } else if allow_recompute_country {
                self.country = infer_provider_host_country(&self.host).or_else(|| {
                    self.tls_sni
                        .as_deref()
                        .and_then(infer_provider_host_country)
                });
            }
        }
        if self.country.is_none() && self.region.is_none() {
            if let Some(reg) = extract_region_from_auth_text(&a.username)
                .or_else(|| extract_region_from_auth_text(&a.password))
                .or_else(|| infer_provider_host_region(&self.host))
                .or_else(|| self.tls_sni.as_deref().and_then(infer_provider_host_region))
            {
                self.region = Some(reg.to_string());
                self.region_only = true;
            }
        }
        let new_id = compute_proxy_id(&self.host, self.port, Some(&a), self.country.as_deref());
        self.id = new_id.clone();
        if self.name == old_id {
            self.name = new_id;
        }
        self.url = format_proxy_url(
            self.protocol,
            &self.host,
            self.port,
            Some(&a),
            self.tls_sni.as_deref(),
            false,
        );
        self.auth = Some(a);
        self
    }

    pub fn with_pool_and_sticky(
        mut self,
        pool_name: Option<String>,
        sticky_session: Option<StickySessionConfig>,
    ) -> Self {
        if let Some(pool) = pool_name {
            let trimmed = pool.trim().to_string();
            if !trimmed.is_empty() {
                if !self.tags.iter().any(|t| t.eq_ignore_ascii_case(&trimmed)) {
                    self.tags.push(trimmed.clone());
                }
                self.pool_name = Some(trimmed);
            }
        }
        if sticky_session.is_some() {
            self.sticky_session = sticky_session;
        }
        self
    }
}
