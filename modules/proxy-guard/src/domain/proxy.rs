//! Domain entities and value objects for upstream proxies, routing strategies, and authentication.
//!
//! Clean Architecture: Core Domain Layer.
//! Pure business rules with zero transport, framework, or database dependencies.

pub use super::proxy_parser::parse_country_input;
use super::proxy_parser::{
    build_url_from_structured_fields, compute_proxy_id, extract_cli_proxy_auth,
    extract_country_from_auth, extract_country_from_username, has_malformed_auth_username,
    infer_provider_host_country, infer_proxy_tier_tag, is_rayobyte_password_routed_host,
    parse_proxy_components, replace_country_in_username, replace_existing_country_marker,
    split_inline_country_and_tag, strip_cli_proxy_prefix, url_encode_userinfo,
};
pub use super::proxy_types::{
    CleanProxyTier, PlaywrightProxyConfig, ProxyFeedbackSignal, ProxyRotationStrategy,
    ProxySelectionQuery, StickySessionConfig,
};
use serde::{Deserialize, Serialize};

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
    pub auth: Option<ProxyAuth>,
    pub country: Option<String>,
    pub weight: u32,
    pub enabled: bool,
    pub failure_count: u32,
    pub success_count: u64,
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky_session: Option<StickySessionConfig>,
    /// Unix epoch timestamp (seconds) until which this proxy is quarantined after HTTP 407.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_until_epoch_secs: Option<u64>,
    /// Unix epoch timestamp (seconds) until which this proxy is in rate-limit/anti-bot cooldown (429/403).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_until_epoch_secs: Option<u64>,
    /// Most recent failure reason recorded for this proxy (cleared on recovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// UTC timestamp string (HH:MM:SS UTC) of the most recent failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_at: Option<String>,
}

impl UpstreamProxy {
    /// Parses an upstream proxy definition string into a structured UpstreamProxy entity.
    ///
    /// Supported formats:
    /// - `http://user:pass@host:port` (optional `#US` or `|US` country acronym suffix, or `US|` prefix)
    /// - `socks5://host:port`
    /// - `host:port:user:pass` or `host:port:user:pass:US` (standard proxy vendor format)
    /// - `host:port`
    pub fn parse(
        raw_url: &str,
        name: Option<&str>,
        country: Option<&str>,
        tags: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let trimmed = strip_cli_proxy_prefix(raw_url);
        if trimmed.is_empty() {
            return Err("Proxy URL cannot be empty".to_string());
        }

        let (stripped_url, inline_tag_country, inline_tag) = split_inline_country_and_tag(trimmed);
        let (protocol, host, port, parsed_auth, vendor_country) =
            parse_proxy_components(stripped_url)?;
        let auth = parsed_auth.or_else(|| super::proxy_parser::extract_cli_proxy_auth(raw_url));

        let parsed_country_arg = country.and_then(parse_country_input);
        let (explicit_country, force_cc_username) = match parsed_country_arg {
            Some((cc, append_cc)) => (Some(cc), append_cc),
            None => (None, false),
        };

        let detected_country = explicit_country
            .or(inline_tag_country)
            .or(vendor_country)
            .or_else(|| auth.as_ref().and_then(extract_country_from_auth))
            .or_else(|| infer_provider_host_country(&host));

        let id = super::proxy_parser::compute_proxy_id(
            &host,
            port,
            auth.as_ref(),
            detected_country.as_deref(),
        );
        let proxy_name = name.unwrap_or(&id).to_string();

        let canonical_url = match &auth {
            Some(a) => format!(
                "{}://{}:{}@{}:{}",
                protocol.scheme(),
                url_encode_userinfo(&a.username),
                url_encode_userinfo(&a.password),
                host,
                port
            ),
            None => format!("{}://{}:{}", protocol.scheme(), host, port),
        };

        let mut merged_tags = tags.unwrap_or_default();
        if let Some(t) = inline_tag {
            if !merged_tags
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&t))
            {
                merged_tags.push(t);
            }
        }
        if let Some(tier_tag) =
            infer_proxy_tier_tag(&host, auth.as_ref().map(|a| a.username.as_str()))
        {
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
            auth,
            country: detected_country.clone(),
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

    /// Returns true if the host belongs to a known commercial/VPN proxy provider that
    /// strictly requires username + password authentication (so saving `auth: None` would
    /// always produce HTTP 407), unless the proxy is explicitly tagged for IP-whitelist auth
    /// (`ip_auth` / `ip-auth` / `no_auth`).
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
        let h = self.host.trim().to_ascii_lowercase();
        AUTH_REQUIRED_SUFFIXES
            .iter()
            .any(|suffix| h == *suffix || h.ends_with(&format!(".{suffix}")))
    }

    /// Returns all concrete hostnames represented by this proxy record
    /// (`vec![self.host]` for single proxies, or expanded hosts for range Group Proxies).
    pub fn concrete_hosts(&self) -> Vec<String> {
        super::proxy_range::expand_host_range(&self.host)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![self.host.clone()])
    }

    /// Number of concrete nodes in this proxy (`> 1` indicates a Group/Range Proxy).
    pub fn group_size(&self) -> usize {
        self.concrete_hosts().len()
    }

    /// Returns `true` when this proxy is either an unmaterialized Group/Range Proxy or a concrete
    /// host materialized from one (`self.id` still carries the range template host).
    pub fn is_group_proxy_member(&self) -> bool {
        if self.group_size() > 1 {
            return true;
        }
        self.id.split(':').next().is_some_and(|id_host| {
            super::proxy_range::expand_host_range(id_host).is_ok_and(|v| v.len() > 1)
        })
    }

    /// Materializes a concrete node [`UpstreamProxy`] from a Group/Range template while
    /// preserving `self.id` so health reporting and counters aggregate on the Group record.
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
        out.url = match &self.auth {
            Some(a) => format!(
                "{}://{}:{}@{concrete_host}:{}",
                self.protocol.scheme(),
                url_encode_userinfo(&a.username),
                url_encode_userinfo(&a.password),
                self.port
            ),
            None => format!("{}://{concrete_host}:{}", self.protocol.scheme(), self.port),
        };
        out
    }

    /// Returns the concrete `host:port[:username]` identifier for the materialized host.
    pub fn concrete_id(&self) -> String {
        match &self.auth {
            Some(a) => format!("{}:{}:{}", self.host, self.port, a.username),
            None => format!("{}:{}", self.host, self.port),
        }
    }

    /// Returns a copy whose `id` is set to the concrete materialized `host:port[:username]`
    /// so client failure reports isolate only the failing node rather than the whole group.
    pub fn with_concrete_lease_id(&self) -> Self {
        let cid = self.concrete_id();
        if self.id == cid {
            return self.clone();
        }
        let mut out = self.clone();
        out.id = cid;
        out
    }

    /// Validates all domain invariants before persisting this proxy into storage/database.
    /// Fails closed on missing required fields, control characters, incomplete credentials,
    /// invalid country codes, or missing auth on known auth-required commercial/VPN hosts.
    pub fn validate_for_persistence(&self) -> Result<(), String> {
        let has_ctrl = |s: &str| s.bytes().any(|b| b.is_ascii_control());
        if self.id.trim().is_empty() || has_ctrl(&self.id) {
            return Err("Proxy 'id' cannot be empty or contain control characters".to_string());
        }
        if self.host.trim().is_empty() || has_ctrl(&self.host) {
            return Err("Proxy 'host' cannot be empty or contain control characters".to_string());
        }
        if self.port == 0 {
            return Err(format!(
                "Proxy '{}' has invalid port 0 (must be 1..=65535)",
                self.host
            ));
        }
        if self.url.trim().is_empty() || has_ctrl(&self.url) {
            return Err("Proxy 'url' cannot be empty or contain control characters".to_string());
        }
        super::proxy_range::expand_host_range(&self.host)?;
        if let Some(ref cc) = self.country {
            let trimmed = cc.trim();
            if trimmed.len() != 2 || !trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
                return Err(format!(
                    "Proxy '{}' has invalid country code '{trimmed}' (expected 2-letter ISO code, e.g. US, VN)",
                    self.host
                ));
            }
        }
        match &self.auth {
            Some(a) => {
                if has_malformed_auth_username(&a.username) || has_ctrl(&a.username) {
                    return Err(format!(
                        "Proxy '{}' has empty or malformed username '{}'",
                        self.host, a.username
                    ));
                }
                if a.password.is_empty() || has_ctrl(&a.password) {
                    return Err(format!(
                        "Proxy '{}' is missing password (incomplete credentials would cause HTTP 407)",
                        self.host
                    ));
                }
            }
            None if self.host_requires_auth() => {
                return Err(format!(
                    "Proxy host '{}' requires authentication (username & password); refusing to save without auth to prevent HTTP 407",
                    self.host
                ));
            }
            None => {}
        }
        Ok(())
    }

    /// Returns true if this proxy has auth credentials with an empty or prefix-only malformed username
    /// (e.g. `"-country-vn"` missing its base account name).
    pub fn has_malformed_auth_username(&self) -> bool {
        self.auth
            .as_ref()
            .is_some_and(|a| has_malformed_auth_username(&a.username))
    }

    /// Returns true if this proxy belongs to a geo-targeted provider whose username
    /// accepts `-cc-<country>` / `-country-<COUNTRY>` suffixes (e.g. Oxylabs residential/DC).
    /// Returns false for fixed-credential VPN or static proxies (e.g. Surfshark) so their
    /// authentication credentials are never corrupted with `-cc-<country>`.
    pub fn supports_cc_username_suffix(&self) -> bool {
        let host_lower = self.host.to_ascii_lowercase();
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

    /// Returns true if the username ends with `-cc-<xx>` / `_cc_<xx>` on a proxy host/username
    /// that does not look like a residential/datacenter geo-targeting provider (e.g. Surfshark).
    pub fn has_likely_unintended_cc_suffix(&self) -> bool {
        let Some(ref auth) = self.auth else {
            return false;
        };
        let host_lower = self.host.to_ascii_lowercase();
        let user_lower = auth.username.to_ascii_lowercase();
        let is_known_cc_provider = host_lower.starts_with("pr.")
            || host_lower.starts_with("dc.")
            || is_rayobyte_password_routed_host(&host_lower)
            || user_lower.starts_with("customer-")
            || user_lower.starts_with("user-dc")
            || user_lower.contains("resi")
            || user_lower.contains("-dc_")
            || user_lower.contains("_dc_");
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

    /// Returns the canonical proxy URL with passwords masked (safe for logging & MCP outputs).
    pub fn masked_url(&self) -> String {
        match &self.auth {
            Some(a) => format!(
                "{}://{}:***@{}:{}",
                self.protocol.scheme(),
                url_encode_userinfo(&a.username),
                self.host,
                self.port
            ),
            None => format!("{}://{}:{}", self.protocol.scheme(), self.host, self.port),
        }
    }

    /// Returns a copy of the proxy entity with credentials masked for safe serialization.
    pub fn to_masked(&self) -> Self {
        let mut cloned = self.clone();
        cloned.url = self.masked_url();
        if let Some(ref mut a) = cloned.auth {
            a.password = "***".to_string();
        }
        cloned
    }

    /// Returns a 1-line pool representation, preserving an explicit `#CC` country suffix
    /// when the country acronym is not already encoded in the username.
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
        }
        self.url.clone()
    }

    /// Formats this proxy into a standard format for client tools (Playwright, Puppeteer).
    pub fn to_playwright_config(&self) -> PlaywrightProxyConfig {
        PlaywrightProxyConfig {
            server: format!("{}://{}:{}", self.protocol.scheme(), self.host, self.port),
            username: self.auth.as_ref().map(|a| a.username.clone()),
            password: self.auth.as_ref().map(|a| a.password.clone()),
        }
    }

    /// Returns a copy of this proxy with `-cc-<country>` appended/replaced in its username
    /// (and updates `id`, `url`, and `country` accordingly).
    pub fn with_cc_username(&self, target_country: &str) -> Self {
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
                username: new_username.clone(),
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
            updated.url = format!(
                "{}://{}:{}@{}:{}",
                updated.protocol.scheme(),
                url_encode_userinfo(&new_username),
                url_encode_userinfo(&new_auth.password),
                updated.host,
                updated.port
            );
            updated.auth = Some(new_auth);
        }
        updated
    }

    /// Returns true if this proxy is currently quarantined due to HTTP 407 authentication failure.
    pub fn is_auth_quarantined(&self, now_epoch_secs: u64) -> bool {
        self.quarantined_until_epoch_secs
            .is_some_and(|until| now_epoch_secs < until)
    }

    /// Returns true if this proxy is currently in temporary rate-limit/anti-bot cooldown (HTTP 429/403).
    pub fn is_in_cooldown(&self, now_epoch_secs: u64) -> bool {
        self.cooldown_until_epoch_secs
            .is_some_and(|until| now_epoch_secs < until)
    }

    /// Returns true if this proxy belongs to the named pool (matches `pool_name` or any tag).
    pub fn matches_pool(&self, pool: &str) -> bool {
        let target = pool.trim();
        if target.is_empty() {
            return true;
        }
        if let Some(ref pn) = self.pool_name {
            if pn.eq_ignore_ascii_case(target) {
                return true;
            }
        }
        self.tags.iter().any(|t| t.eq_ignore_ascii_case(target))
    }

    /// Extracts optional explicit proxy credentials from a JSON object supporting
    /// `account`/`username`/`user` + `password`/`pass` or nested `auth: { account, username, password }`.
    pub fn extract_auth_from_json(obj: &serde_json::Value) -> Option<ProxyAuth> {
        if let Some(auth_obj) = obj.get("auth").and_then(|v| v.as_object()) {
            let user = auth_obj
                .get("account")
                .or_else(|| auth_obj.get("username"))
                .or_else(|| auth_obj.get("user"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let pass = auth_obj
                .get("password")
                .or_else(|| auth_obj.get("pass"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !user.is_empty() {
                return Some(ProxyAuth {
                    username: user.to_string(),
                    password: pass.to_string(),
                });
            }
        }
        let user = obj
            .get("account")
            .or_else(|| obj.get("username"))
            .or_else(|| obj.get("user"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let pass = obj
            .get("password")
            .or_else(|| obj.get("pass"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !user.is_empty() {
            return Some(ProxyAuth {
                username: user.to_string(),
                password: pass.to_string(),
            });
        }
        None
    }

    /// Parses a proxy from either a JSON string URL or a JSON object (`url` or separate
    /// `server_address`/`host`/`server`, `port`, `protocol`, `account`/`username`, `password`,
    /// `country`, `pool_name`, `tags`, `sticky_session`), validating credentials and bounds.
    pub fn parse_from_json(val: &serde_json::Value) -> Result<Self, String> {
        match val {
            serde_json::Value::String(s) => {
                let p = Self::parse(s, None, None, None)?;
                p.validate_for_persistence()?;
                Ok(p)
            }
            serde_json::Value::Object(obj) => {
                let name = obj.get("name").and_then(|v| v.as_str());
                let country = obj.get("country").and_then(|v| v.as_str());
                let tags = obj.get("tags").and_then(|v| v.as_array()).map(|t| {
                    t.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                });
                let pool_name = obj
                    .get("pool_name")
                    .or_else(|| obj.get("pool"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let sticky = StickySessionConfig::parse_optional_from_json(val)?;

                // Fail closed if caller entered a password without specifying an account/username
                let has_nonempty_password = obj
                    .get("password")
                    .or_else(|| obj.get("pass"))
                    .or_else(|| {
                        obj.get("auth")
                            .and_then(|a| a.get("password").or_else(|| a.get("pass")))
                    })
                    .and_then(|v| v.as_str())
                    .is_some_and(|p| !p.is_empty());
                let url_candidate_owned = obj
                    .get("url")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let cli_auth_from_server_addr = if url_candidate_owned.is_none() {
                    obj.get("server_address")
                        .or_else(|| obj.get("address"))
                        .or_else(|| obj.get("host"))
                        .or_else(|| obj.get("server"))
                        .and_then(|v| v.as_str())
                        .and_then(extract_cli_proxy_auth)
                } else {
                    None
                };
                let explicit_auth = Self::extract_auth_from_json(val).or(cli_auth_from_server_addr);

                let url_candidate = if let Some(url) = url_candidate_owned {
                    url
                } else {
                    build_url_from_structured_fields(obj)?
                };

                if has_nonempty_password && explicit_auth.is_none() && !url_candidate.contains('@')
                {
                    return Err("Please enter your account".to_string());
                }

                let country_explicit = country.and_then(parse_country_input).is_some();
                let proxy = Self::parse(&url_candidate, name, country, tags)?
                    .with_auth_internal(explicit_auth, !country_explicit)
                    .with_pool_and_sticky(pool_name, sticky);
                proxy.validate_for_persistence()?;
                Ok(proxy)
            }
            _ => Err("Invalid proxy item format: expected URL string or object".to_string()),
        }
    }

    /// Attaches or overrides upstream proxy authentication credentials (e.g. from separate
    /// `username`/`password` or `auth` JSON fields) and rebuilds `id`, `name`, and `url`.
    pub fn with_auth(self, auth: Option<ProxyAuth>) -> Self {
        self.with_auth_internal(auth, true)
    }

    fn with_auth_internal(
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
        if allow_recompute_country || self.country.is_none() {
            if let Some(inferred) = extract_country_from_auth(&a) {
                self.country = Some(inferred);
            } else if allow_recompute_country {
                self.country = infer_provider_host_country(&self.host);
            }
        }
        let new_id = compute_proxy_id(&self.host, self.port, Some(&a), self.country.as_deref());
        self.id = new_id.clone();
        if self.name == old_id {
            self.name = new_id;
        }
        self.url = format!(
            "{}://{}:{}@{}:{}",
            self.protocol.scheme(),
            url_encode_userinfo(&a.username),
            url_encode_userinfo(&a.password),
            self.host,
            self.port
        );
        self.auth = Some(a);
        self
    }

    /// Returns a copy of this proxy with an explicit pool name and optional sticky session config.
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
