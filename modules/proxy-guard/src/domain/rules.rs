//! Domain entities and value objects for traffic filtering rules and flow metrics.
//!
//! Clean Architecture: Core Domain Layer.
//! Pure business rules with zero transport, framework, or database dependencies.

use serde::{Deserialize, Serialize};

/// High-level category of filtering rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Analytics,
    Advertising,
    Telemetry,
    HeavyMedia,
    Font,
    Custom,
}

/// Action to execute when a request matches a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Return HTTP 204 No Content immediately. Zero bytes sent to upstream proxy.
    Block204,
    /// Return harmless stub JavaScript so client apps/scripts don't crash.
    MockScript,
    /// Return 1x1 transparent GIF (43 bytes).
    MockPixel,
    /// Return empty JSON `{}` with HTTP 200.
    BlockEmptyJson,
    /// Return HTTP 403 Forbidden.
    Block403,
    /// Bypass the paid upstream proxy (fetch direct via local network if safe).
    BypassDirect,
    /// Route to a specific named upstream proxy pool (e.g. `residential`, `static_isp_us`).
    RoutePool(String),
    /// Forward to paid upstream residential/datacenter proxy.
    ForwardUpstream,
}

impl RuleAction {
    pub fn is_blocked(&self) -> bool {
        !matches!(
            self,
            Self::ForwardUpstream | Self::BypassDirect | Self::RoutePool(_)
        )
    }
}

/// Fallback route applied when no explicit rule or built-in catalog rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DefaultRoute {
    /// Forward to the default upstream proxy pool (backward-compatible default).
    #[default]
    ForwardUpstream,
    /// Dial target directly (with mandatory SSRF filtering).
    Direct,
    /// Route to a specific named upstream proxy pool.
    Pool(String),
}

impl DefaultRoute {
    /// Parses a string representation (`"direct"`, `"forward_upstream"`, `"pool:<name>"`,
    /// or a valid named pool identifier). Rejects ambiguous/invalid keywords like `"reject"` or `"block"`.
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("default_route cannot be empty".to_string());
        }
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "direct" | "bypass_direct" => return Ok(Self::Direct),
            "forward_upstream" | "upstream" => return Ok(Self::ForwardUpstream),
            "reject" | "block" | "deny" | "drop" | "allow" | "none" | "null" => {
                return Err(format!(
                    "Invalid default_route '{trimmed}': expected 'direct', 'forward_upstream', or 'pool:<name>'"
                ));
            }
            _ => {}
        }

        let pool_name = trimmed
            .strip_prefix("pool:")
            .or_else(|| trimmed.strip_prefix("POOL:"))
            .unwrap_or(trimmed)
            .trim();

        let is_valid_pool = !pool_name.is_empty()
            && pool_name.len() <= 64
            && pool_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && pool_name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric());

        if !is_valid_pool {
            return Err(format!(
                "Invalid default_route pool name '{trimmed}': must match [A-Za-z0-9][A-Za-z0-9_-]{{0,63}}"
            ));
        }

        Ok(Self::Pool(pool_name.to_string()))
    }

    /// Parses either a JSON string or a structured `DefaultRoute` JSON value.
    pub fn from_json_value(val: &serde_json::Value) -> Result<Self, String> {
        if let Some(s) = val.as_str() {
            Self::parse_str(s)
        } else {
            let parsed = serde_json::from_value::<Self>(val.clone())
                .map_err(|e| format!("Invalid default_route value: {e}"))?;
            if let Self::Pool(ref name) = parsed {
                Self::parse_str(&format!("pool:{name}"))?;
            }
            Ok(parsed)
        }
    }
}

/// Pattern matching strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatternType {
    /// Matches domain and subdomains (e.g. `google-analytics.com` matches `ssl.google-analytics.com`).
    DomainSuffix,
    /// Matches exact domain only.
    ExactDomain,
    /// Matches substring within full URL.
    UrlContains,
    /// Matches file extension (e.g. `.mp4`, `.woff2`).
    Extension,
}

/// Resource type of the HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceType {
    Script,
    Image,
    MediaVideo,
    Font,
    Stylesheet,
    XhrFetch,
    Document,
    Beacon,
    Other,
}

impl ResourceType {
    /// Infer resource type from URL path extension or hint.
    pub fn infer(url: &str, hint: Option<&str>) -> Self {
        if let Some(h) = hint {
            match h.to_ascii_lowercase().as_str() {
                "script" | "js" => return Self::Script,
                "image" | "img" => return Self::Image,
                "media" | "video" | "audio" => return Self::MediaVideo,
                "font" => return Self::Font,
                "stylesheet" | "css" => return Self::Stylesheet,
                "xhr" | "fetch" => return Self::XhrFetch,
                "document" | "html" => return Self::Document,
                "beacon" | "ping" => return Self::Beacon,
                _ => {}
            }
        }

        let clean_path = url.split(['?', '#']).next().unwrap_or(url);
        let lower = clean_path.to_ascii_lowercase();

        if lower.ends_with(".js") || lower.ends_with(".mjs") {
            Self::Script
        } else if lower.ends_with(".png")
            || lower.ends_with(".jpg")
            || lower.ends_with(".jpeg")
            || lower.ends_with(".webp")
            || lower.ends_with(".gif")
            || lower.ends_with(".svg")
            || lower.ends_with(".ico")
        {
            Self::Image
        } else if lower.ends_with(".mp4")
            || lower.ends_with(".webm")
            || lower.ends_with(".ogg")
            || lower.ends_with(".mp3")
            || lower.ends_with(".wav")
            || lower.ends_with(".mov")
        {
            Self::MediaVideo
        } else if lower.ends_with(".woff2")
            || lower.ends_with(".woff")
            || lower.ends_with(".ttf")
            || lower.ends_with(".eot")
            || lower.ends_with(".otf")
        {
            Self::Font
        } else if lower.ends_with(".css") {
            Self::Stylesheet
        } else {
            Self::Other
        }
    }

    /// Estimated average size in bytes for savings estimation.
    pub fn typical_byte_size(&self) -> u64 {
        match self {
            Self::MediaVideo => 8_000_000, // 8MB
            Self::Image => 250_000,        // 250KB
            Self::Font => 120_000,         // 120KB
            Self::Script => 85_000,        // 85KB
            Self::Stylesheet => 45_000,    // 45KB
            Self::Beacon => 500,           // 500B
            Self::XhrFetch => 2_500,       // 2.5KB
            Self::Document => 30_000,      // 30KB
            Self::Other => 10_000,         // 10KB
        }
    }
}

/// Synthetic mock response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockPayload {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

/// A filter rule definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub category: RuleCategory,
    pub pattern_type: PatternType,
    pub pattern: String,
    pub action: RuleAction,
    pub enabled: bool,
    pub priority: u32,
    pub description: String,
}

impl Rule {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        category: RuleCategory,
        pattern_type: PatternType,
        pattern: impl Into<String>,
        action: RuleAction,
        priority: u32,
        description: impl Into<String>,
    ) -> Self {
        let mut pat = pattern.into().to_ascii_lowercase();
        if matches!(
            pattern_type,
            PatternType::ExactDomain | PatternType::DomainSuffix
        ) {
            pat = pat.trim_end_matches('.').to_string();
        }
        Self {
            id: id.into(),
            name: name.into(),
            category,
            pattern_type,
            pattern: pat,
            action,
            enabled: true,
            priority,
            description: description.into(),
        }
    }

    /// Zero-allocation matcher against pre-normalized lowercase host, full URL, and URL path.
    pub fn matches_normalized(&self, lower_host: &str, lower_url: &str, lower_path: &str) -> bool {
        if !self.enabled {
            return false;
        }

        let pat = match self.pattern_type {
            PatternType::ExactDomain | PatternType::DomainSuffix => {
                self.pattern.trim_end_matches('.')
            }
            _ => self.pattern.as_str(),
        };

        match self.pattern_type {
            PatternType::ExactDomain => lower_host == pat,
            PatternType::DomainSuffix => {
                lower_host == pat
                    || (lower_host.ends_with(pat)
                        && lower_host
                            .strip_suffix(pat)
                            .is_some_and(|prefix| prefix.ends_with('.')))
            }
            PatternType::UrlContains => lower_url.contains(pat),
            PatternType::Extension => lower_path.ends_with(pat),
        }
    }

    /// Tests if this rule matches a given host and URL path.
    pub fn matches(&self, host: &str, full_url: &str) -> bool {
        if !self.enabled {
            return false;
        }

        let host_trimmed = host.trim();
        let without_userinfo = host_trimmed
            .rsplit_once('@')
            .map_or(host_trimmed, |(_, h)| h);
        let host_no_port = if let Some(rest) = without_userinfo.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else if without_userinfo.matches(':').count() > 1 {
            without_userinfo
        } else {
            without_userinfo
                .split(':')
                .next()
                .unwrap_or(without_userinfo)
        };
        let clean_host = host_no_port.trim_end_matches('.').to_ascii_lowercase();
        let lower_url = full_url.to_ascii_lowercase();
        let lower_path = lower_url.split(['?', '#']).next().unwrap_or(&lower_url);
        self.matches_normalized(&clean_host, &lower_url, lower_path)
    }
}

/// Outcome of evaluating a single request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterDecision {
    pub url: String,
    pub method: String,
    pub resource_type: ResourceType,
    pub action: RuleAction,
    pub matched_rule_id: Option<String>,
    pub category: Option<RuleCategory>,
    pub estimated_bytes_saved: u64,
    pub mock: Option<MockPayload>,
    pub reason: String,
}

impl FilterDecision {
    pub fn is_blocked(&self) -> bool {
        !matches!(
            self.action,
            RuleAction::ForwardUpstream | RuleAction::BypassDirect | RuleAction::RoutePool(_)
        )
    }

    pub fn target_pool(&self) -> Option<&str> {
        match self.action {
            RuleAction::RoutePool(ref pool) => Some(pool.as_str()),
            _ => None,
        }
    }
}

/// Request DTO for batch flow analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRequestDto {
    pub url: String,
    pub method: Option<String>,
    pub resource_type: Option<String>,
    pub size_bytes: Option<u64>,
}
