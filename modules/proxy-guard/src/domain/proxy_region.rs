//! Geographic Region Value Objects, Auto-Detection, and Region-Only Routing Rules.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).
//! Pure deterministic functions with zero transport, framework, or database dependencies.
//!
//! Regional proxies (e.g. `na1.px.enzonic.com`, `eu1.px.enzonic.com`) and multi-country
//! local rotating bridge gateways (`mihomo:rotating-mixed` on `:7890`, `gost:rotating-local` on `:1080`)
//! cannot pin a specific ISO 3166-1 alpha-2 country. Therefore, they MUST ONLY serve requests
//! that do NOT select a fixed `country`.

use super::proxy::UpstreamProxy;
use super::proxy_parser::{infer_provider_host_country, normalize_iso_country};
use serde_json::{Map, Value};

/// Canonical macro-region codes supported by Proxy Guard.
pub const CANONICAL_REGIONS: [&str; 7] = ["NA", "EU", "AS", "SA", "OC", "AF", "ME"];

fn strip_region_marker_prefix(raw: &str) -> &str {
    let mut s = raw.trim();
    for sym in ["<=", "#", "|"] {
        if let Some(rest) = s.strip_prefix(sym) {
            s = rest.trim();
        }
    }
    let lower = s.to_ascii_lowercase();
    for prefix in ["region:", "region-", "region_", "reg:", "reg-", "reg_"] {
        if lower.starts_with(prefix) && s.is_char_boundary(prefix.len()) {
            return s[prefix.len()..].trim();
        }
    }
    s
}

/// Returns `true` when `raw` requests automatic region mode (`"auto"`, `"auto_region"`, `"region:auto"`).
pub fn is_auto_region_token(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "auto"
            | "auto_region"
            | "auto-region"
            | "autoregion"
            | "region:auto"
            | "region-auto"
            | "region_auto"
            | "reg:auto"
            | "reg-auto"
    )
}

/// Normalizes a region code, regional node alias (`na1`, `eu1`, `ap1`, `as1`, `latam1`),
/// or region name (`north_america`, `europe`, `asia`, `apac`, `latam`, `oceania`, `africa`, `mena`)
/// into one of the canonical macro-region codes (`NA`, `EU`, `AS`, `SA`, `OC`, `AF`, `ME`).
pub fn normalize_region_code(raw: &str) -> Option<&'static str> {
    let core = strip_region_marker_prefix(raw);
    if core.is_empty() {
        return None;
    }
    let lower = core.to_ascii_lowercase();
    let alpha_part = lower.trim_end_matches(|c: char| c.is_ascii_digit());
    let base = alpha_part.trim_end_matches(['-', '_']);
    match base {
        "na" | "nam" | "north_america" | "north-america" | "northamerica" | "americas_north"
        | "americas-north" => Some("NA"),
        "eu" | "eur" | "europe" | "eu_west" | "eu-west" | "eu_central" | "eu-central"
        | "eu_east" | "eu-east" | "eu_north" | "eu-north" | "eu_south" | "eu-south" => Some("EU"),
        "as" | "ap" | "apac" | "asia" | "sea" | "fe" | "asia_pacific" | "asia-pacific"
        | "ap_southeast" | "ap-southeast" | "ap_northeast" | "ap-northeast" | "ap_east"
        | "ap-east" | "ap_south" | "ap-south" => Some("AS"),
        "sa" | "latam" | "south_america" | "south-america" | "southamerica" | "latin_america"
        | "latin-america" | "sa_east" | "sa-east" => Some("SA"),
        "oc" | "oceania" | "anz" => Some("OC"),
        "af" | "africa" | "af_south" | "af-south" => Some("AF"),
        "me" | "mena" | "middle_east" | "middle-east" | "middleeast" | "me_central"
        | "me-central" | "me_south" | "me-south" => Some("ME"),
        _ => None,
    }
}

/// Returns `true` when two region identifiers refer to the same canonical macro-region.
pub fn regions_match(a: &str, b: &str) -> bool {
    match (normalize_region_code(a), normalize_region_code(b)) {
        (Some(ra), Some(rb)) => ra == rb,
        _ => false,
    }
}

/// Returns `true` when `raw` is unambiguously a region token (`region:NA`, `reg-eu`, `na1`, `eu1`,
/// `EU`, `AP`, `APAC`, `LATAM`, `OC`, `MENA`) rather than a 2-letter sovereign ISO country code.
pub fn is_unambiguous_region_token(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["region:", "region-", "region_", "reg:", "reg-", "reg_"] {
        if lower.starts_with(prefix) {
            let rest = &trimmed[prefix.len()..];
            return normalize_region_code(rest).is_some() || is_auto_region_token(trimmed);
        }
    }
    let has_digit = lower.bytes().any(|b| b.is_ascii_digit());
    if has_digit && normalize_region_code(&lower).is_some() {
        return true;
    }
    matches!(
        lower.as_str(),
        "eu" | "eur"
            | "europe"
            | "ap"
            | "apac"
            | "asia"
            | "sea"
            | "latam"
            | "oc"
            | "oceania"
            | "mena"
            | "north_america"
            | "north-america"
            | "south_america"
            | "south-america"
            | "middle_east"
            | "middle-east"
            | "africa"
    )
}

/// Strips an optional trailing `<= <region>` annotation from a pasted proxy/curl line.
pub fn strip_trailing_region_annotation(raw: &str) -> (&str, Option<&'static str>) {
    let trimmed = raw.trim();
    if let Some((left, right)) = trimmed.rsplit_once("<=") {
        let candidate = right.trim();
        if !left.trim().is_empty()
            && !candidate.is_empty()
            && !candidate.contains(['/', '@', '"', '\''])
        {
            if let Some(reg) = normalize_region_code(candidate) {
                return (left.trim(), Some(reg));
            }
        }
    }
    (trimmed, None)
}

/// Extracts an explicit `-region-<reg>` / `_region_<reg>` / `-reg-<reg>` marker from auth credentials.
pub fn extract_region_from_auth_text(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for marker in ["-region-", "_region_", "-reg-", "_reg_"] {
        if let Some(pos) = lower.find(marker) {
            let after = &lower[pos + marker.len()..];
            let token: String = after
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            if let Some(reg) = normalize_region_code(&token) {
                return Some(reg);
            }
        }
    }
    None
}

/// Auto-detects a canonical macro-region from a regional upstream proxy hostname.
pub fn infer_provider_host_region(host: &str) -> Option<&'static str> {
    let raw_clean = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let clean = if raw_clean.contains(['[', '{']) || raw_clean.contains("..") {
        super::proxy_range::expand_host_range(host.trim())
            .ok()
            .and_then(|mut v| (!v.is_empty()).then(|| v.swap_remove(0).to_ascii_lowercase()))
            .unwrap_or(raw_clean)
    } else {
        raw_clean
    };
    if clean.is_empty() || clean.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if infer_provider_host_country(&clean).is_some() {
        return None;
    }
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 3 {
        return None;
    }
    let first = labels[0];
    let is_enzonic = clean.ends_with(".enzonic.com");

    if let Some(idx) = first.find(|c: char| c.is_ascii_digit()) {
        let prefix = &first[..idx];
        let digits = &first[idx..];
        if !prefix.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            if let Some(reg) = normalize_region_code(prefix) {
                return Some(reg);
            }
        }
    }

    if is_enzonic {
        if let Some(reg) = normalize_region_code(first) {
            return Some(reg);
        }
    }

    for (prefix, reg) in [
        ("eu-west", "EU"),
        ("eu-central", "EU"),
        ("eu-east", "EU"),
        ("eu-north", "EU"),
        ("eu-south", "EU"),
        ("na-east", "NA"),
        ("na-west", "NA"),
        ("na-central", "NA"),
        ("northamerica-", "NA"),
        ("ap-southeast", "AS"),
        ("ap-northeast", "AS"),
        ("ap-south", "AS"),
        ("ap-east", "AS"),
        ("apac-", "AS"),
        ("latam-", "SA"),
        ("southamerica-", "SA"),
        ("me-central", "ME"),
        ("me-south", "ME"),
        ("mena-", "ME"),
        ("oceania-", "OC"),
    ] {
        if first == prefix.trim_end_matches('-') || first.starts_with(prefix) {
            return Some(reg);
        }
    }

    None
}

/// Maps an ISO 3166-1 alpha-2 country code to its canonical macro-region (`NA`, `EU`, `AS`, `SA`, `OC`, `AF`, `ME`).
pub fn country_to_region(country_iso: &str) -> Option<&'static str> {
    let norm = normalize_iso_country(country_iso);
    match norm.as_str() {
        "US" | "CA" | "MX" | "PR" | "CR" | "PA" | "DO" | "GT" | "JM" | "BS" => Some("NA"),
        "GB" | "DE" | "FR" | "NL" | "PL" | "IT" | "ES" | "CH" | "SE" | "NO" | "FI" | "DK"
        | "AT" | "BE" | "IE" | "PT" | "CZ" | "RO" | "HU" | "UA" | "BG" | "GR" | "SK" | "HR"
        | "RS" | "SI" | "LT" | "LV" | "EE" | "LU" | "IS" | "MT" | "CY" | "AL" | "MD" | "MK"
        | "BA" | "ME" => Some("EU"),
        "VN" | "JP" | "SG" | "HK" | "TW" | "KR" | "IN" | "TH" | "MY" | "ID" | "PH" | "CN"
        | "KH" | "LA" | "MM" | "BD" | "PK" | "LK" | "NP" | "KZ" | "UZ" | "MN" | "MO" | "BN" => {
            Some("AS")
        }
        "BR" | "AR" | "CL" | "CO" | "PE" | "UY" | "PY" | "BO" | "EC" | "VE" => Some("SA"),
        "AU" | "NZ" | "FJ" | "PG" => Some("OC"),
        "ZA" | "NG" | "EG" | "KE" | "MA" | "TN" | "DZ" | "GH" | "ET" | "TZ" | "UG" | "SN"
        | "CI" | "NA" => Some("AF"),
        "AE" | "IL" | "TR" | "SA" | "QA" | "KW" | "BH" | "OM" | "JO" | "LB" | "IQ" => Some("ME"),
        _ => None,
    }
}

/// Extracts an optional `country` filter string from HTTP query / JSON / MCP payloads,
/// accepting `"country"`, `"countries"` (string or string array), `"country_code"`, `"cc"`, or `"iso"`.
#[must_use]
pub fn extract_country_query_from_json(val: &Value) -> Option<String> {
    for key in [
        "country",
        "countries",
        "country_code",
        "countryCode",
        "cc",
        "iso",
    ] {
        let Some(field) = val.get(key) else {
            continue;
        };
        if let Some(s) = field.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        } else if let Some(arr) = field.as_array() {
            let items: Vec<&str> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !items.is_empty() {
                return Some(items.join(","));
            }
        }
    }
    None
}

/// Extracts an optional list of excluded ISO country codes from HTTP query / JSON / MCP payloads,
/// accepting `"exclude_countries"`, `"excluded_countries"`, or `"exclude_country"` as either a JSON
/// string array (`["VN", "CN"]`) or a comma/pipe-separated string (`"VN,CN"`).
#[must_use]
pub fn extract_exclude_countries_from_json(val: &Value) -> Vec<String> {
    for key in [
        "exclude_countries",
        "excluded_countries",
        "exclude_country",
        "excludeCountries",
    ] {
        let Some(field) = val.get(key) else {
            continue;
        };
        if let Some(s) = field.as_str() {
            let list = normalize_optional_country_list(Some(s));
            if !list.is_empty() {
                return list;
            }
        } else if let Some(arr) = field.as_array() {
            let joined: Vec<&str> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !joined.is_empty() {
                let list = normalize_optional_country_list(Some(&joined.join(",")));
                if !list.is_empty() {
                    return list;
                }
            }
        }
    }
    Vec::new()
}

/// Parses an optional single or multi-country filter (`"US"`, `"US,CA"`, `"CA|US"`, `"Japan"`) into
/// deduplicated canonical ISO uppercase codes while preserving caller priority order.
pub fn normalize_optional_country_list(raw: Option<&str>) -> Vec<String> {
    let Some(trimmed) = raw.map(str::trim) else {
        return Vec::new();
    };
    if trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "*" | "any" | "all" | "auto" | "none" | "-"
        )
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for token in trimmed.split([',', '|']) {
        let tok = token.trim();
        if tok.is_empty()
            || matches!(
                tok.to_ascii_lowercase().as_str(),
                "*" | "any" | "all" | "auto" | "none" | "-"
            )
        {
            continue;
        }
        let norm = normalize_iso_country(tok);
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Normalizes an optional request `country` filter: returns `None` when empty or wildcard
/// (`""`, `"*"`, `"any"`, `"all"`, `"auto"`, `"none"`, `"-"`), else primary canonical ISO uppercase.
pub fn normalize_optional_country_filter(raw: Option<&str>) -> Option<String> {
    normalize_optional_country_list(raw).into_iter().next()
}

/// Normalizes an optional request `region` filter: returns `None` when empty or wildcard,
/// else canonical macro-region code (`NA`, `EU`, `AS`, `SA`, `OC`, `AF`, `ME`).
pub fn normalize_optional_region_filter(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "*" | "any" | "all" | "auto" | "none" | "-"
        )
    {
        return None;
    }
    normalize_region_code(trimmed).map(str::to_string)
}

/// Extracts `(exit_country, exit_region)` from a GeoIP JSON response body.
pub fn extract_exit_country_and_region_from_body(body: &str) -> (Option<String>, Option<String>) {
    let trimmed = body.trim();
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return (None, None);
    };
    for key in ["country", "countryCode", "country_code", "country_iso"] {
        if let Some(raw_cc) = val.get(key).and_then(|v| v.as_str()).map(str::trim) {
            if raw_cc.len() == 2 && raw_cc.chars().all(|c| c.is_ascii_alphabetic()) {
                let cc = normalize_iso_country(raw_cc);
                let reg = country_to_region(&cc).map(str::to_string);
                return (Some(cc), reg);
            }
        }
    }
    if let Some(raw_reg) = val
        .get("region_code")
        .or_else(|| val.get("continent"))
        .or_else(|| val.get("continent_code"))
        .and_then(|v| v.as_str())
        .and_then(normalize_region_code)
    {
        return (None, Some(raw_reg.to_string()));
    }
    (None, None)
}

/// Returns `true` when a JSON add-proxy payload explicitly requested automatic region resolution.
pub fn json_requests_auto_region(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.get("auto_region")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || obj
            .get("region")
            .and_then(|v| v.as_str())
            .is_some_and(is_auto_region_token)
}

impl UpstreamProxy {
    /// Returns `true` when this proxy is a multi-country rotating bridge port
    /// (e.g. `mihomo:rotating-mixed` `:7890` or `gost:rotating-local` `:1080`) that rotates across
    /// multiple exit countries and therefore cannot pin a single country.
    #[must_use]
    pub fn is_multi_country_rotating(&self) -> bool {
        self.country.is_none()
            && self.tags.iter().any(|t| {
                matches!(
                    t.trim().to_ascii_lowercase().as_str(),
                    "rotating_gateway" | "multi_country" | "multi-country"
                )
            })
    }

    /// Returns `true` when this proxy is region-scoped or multi-country rotating and cannot
    /// guarantee a fixed ISO country.
    pub fn is_region_only(&self) -> bool {
        self.region_only
            || (self.region.is_some() && self.country.is_none())
            || self.is_multi_country_rotating()
            || self.tags.iter().any(|t| {
                matches!(
                    t.trim().to_ascii_lowercase().as_str(),
                    "region_only" | "region-only"
                )
            })
    }

    /// Resolves the canonical macro-region (`NA`, `EU`, `AS`, `SA`, `OC`, `AF`, `ME`) for this proxy.
    pub fn effective_region(&self) -> Option<&'static str> {
        self.region
            .as_deref()
            .and_then(normalize_region_code)
            .or_else(|| infer_provider_host_region(&self.host))
            .or_else(|| self.country.as_deref().and_then(country_to_region))
    }

    /// Returns `true` if this proxy belongs to `requested_region` (accepting aliases like `na1`/`NA`, `eu1`/`EU`).
    pub fn matches_region(&self, requested_region: &str) -> bool {
        let Some(target) = normalize_region_code(requested_region) else {
            return false;
        };
        self.effective_region() == Some(target)
    }

    /// Applies optional JSON `"region"`, `"region_only"`, and `"auto_region"` properties onto a parsed proxy.
    pub(crate) fn apply_json_region_fields(
        mut self,
        obj: &Map<String, Value>,
    ) -> Result<Self, String> {
        let raw_region = obj
            .get("region")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let auto_region_flag = obj
            .get("auto_region")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let explicit_region_only = obj.get("region_only").and_then(|v| v.as_bool());

        if let Some(reg_str) = raw_region {
            if is_auto_region_token(reg_str) {
                self.region_only = explicit_region_only.unwrap_or(true);
                if self.region_only {
                    self.country = None;
                }
                if self.region.is_none() {
                    self.region = infer_provider_host_region(&self.host).map(str::to_string);
                }
            } else if let Some(norm) = normalize_region_code(reg_str) {
                self.region = Some(norm.to_string());
                self.region_only = explicit_region_only.unwrap_or(true);
                if self.region_only {
                    self.country = None;
                }
            } else {
                return Err(format!(
                    "Invalid 'region' code '{reg_str}' (expected NA, EU, AS, SA, OC, AF, ME, na1, eu1, or 'auto')"
                ));
            }
        } else if auto_region_flag {
            self.region_only = explicit_region_only.unwrap_or(true);
            if self.region_only {
                self.country = None;
            }
            if self.region.is_none() {
                self.region = infer_provider_host_region(&self.host).map(str::to_string);
            }
        } else if let Some(ro) = explicit_region_only {
            self.region_only = ro;
            if ro {
                self.country = None;
            }
        }

        Ok(self)
    }
}
