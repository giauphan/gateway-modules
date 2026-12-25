//! Wildcard-Country Client IP & Provider Preferred Country Priority Rules (`v1.72.1`).
//!
//! Clean Architecture: Core Domain Layer.
//! Allows operators to configure preferred ISO country priority lists (e.g. `"CA"` or `"CA,US"`)
//! per `client_ip` (exact IP or CIDR, such as registration worker `171.243.48.66`) and/or per
//! `provider` (such as `"muse"`) when a lease request omits `country` (`country = None` / `"*"`).
//! Explicit caller `country` or `region` parameters always take precedence and are never overridden.

use super::provider::parse_provider_entry;
use super::proxy::ProxySelectionQuery;
use super::proxy_parser::normalize_iso_country;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;

fn is_wildcard_or_clear_token(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "*" | "any" | "all" | "auto" | "none" | "-"
        )
}

/// Normalizes a comma/semicolon/whitespace-separated preferred country priority string
/// (e.g. `"ca"` -> `Some("CA")`, `"ca, us"` -> `Some("CA,US")`, `""` / `"*"` -> `Ok(None)`).
pub fn normalize_preferred_country_value(raw: &str) -> Result<Option<String>, String> {
    if is_wildcard_or_clear_token(raw) {
        return Ok(None);
    }
    let mut normalized: Vec<String> = Vec::new();
    for tok in raw.split([',', ';', ' ']) {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cc = normalize_iso_country(trimmed);
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(format!(
                "Invalid 2-letter ISO country code '{trimmed}' in preferred countries"
            ));
        }
        if !normalized.iter().any(|existing| existing == &cc) {
            normalized.push(cc);
        }
    }
    if normalized.is_empty() {
        Ok(None)
    } else {
        Ok(Some(normalized.join(",")))
    }
}

/// Validates and normalizes a client IP or CIDR key (e.g. `"171.243.48.66"` or `"171.243.48.0/24"`).
pub fn validate_client_preference_key(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid IP address in CIDR '{trimmed}'"))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid CIDR prefix length in '{trimmed}'"))?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(format!(
                "CIDR prefix /{prefix} exceeds /{max_prefix} in '{trimmed}'"
            ));
        }
        return Ok(Some(format!("{ip}/{prefix}")));
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| format!("Invalid client IP or CIDR '{trimmed}'"))?;
    Ok(Some(ip.to_string()))
}

/// Returns `true` when `client_ip` matches an exact IP or CIDR entry `rule_key`.
#[must_use]
pub fn client_ip_matches_preference_key(client_ip: &str, rule_key: &str) -> bool {
    let trimmed_client = client_ip.trim();
    let trimmed_key = rule_key.trim();
    if trimmed_client.is_empty() || trimmed_key.is_empty() {
        return false;
    }
    if trimmed_client.eq_ignore_ascii_case(trimmed_key) {
        return true;
    }
    let Ok(ip) = trimmed_client.parse::<IpAddr>() else {
        return false;
    };
    if let Some((net_str, prefix_str)) = trimmed_key.split_once('/') {
        let (Ok(net_ip), Ok(prefix)) = (
            net_str.trim().parse::<IpAddr>(),
            prefix_str.trim().parse::<u8>(),
        ) else {
            return false;
        };
        return match (ip, net_ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                if prefix == 0 {
                    true
                } else {
                    let mask = u32::MAX << (32 - prefix);
                    (u32::from(a) & mask) == (u32::from(b) & mask)
                }
            }
            (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                if prefix == 0 {
                    true
                } else {
                    let mask = u128::MAX << (128 - prefix);
                    (u128::from(a) & mask) == (u128::from(b) & mask)
                }
            }
            _ => false,
        };
    }
    trimmed_key
        .parse::<IpAddr>()
        .is_ok_and(|key_ip| ip == key_ip)
}

pub fn normalize_client_preferred_countries(
    entries: BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let Some(norm_key) = validate_client_preference_key(&k)? else {
            continue;
        };
        if let Some(norm_val) = normalize_preferred_country_value(&v)? {
            out.insert(norm_key, norm_val);
        }
    }
    Ok(out)
}

pub fn normalize_provider_preferred_countries(
    entries: BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let Some(norm_key) = parse_provider_entry(&k)? else {
            continue;
        };
        if let Some(norm_val) = normalize_preferred_country_value(&v)? {
            out.insert(norm_key, norm_val);
        }
    }
    Ok(out)
}

fn parse_country_value_json(v: &Value) -> Result<Option<String>, String> {
    if v.is_null() {
        return Ok(None);
    }
    if let Some(s) = v.as_str() {
        return normalize_preferred_country_value(s);
    }
    if let Some(arr) = v.as_array() {
        let mut joined = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(
                    "Preferred countries array entries must be 2-letter ISO country strings"
                        .to_string(),
                );
            };
            joined.push(s);
        }
        return normalize_preferred_country_value(&joined.join(","));
    }
    Err(
        "Preferred countries value must be a string (e.g. 'CA' or 'CA,US'), array of strings, or null"
            .to_string(),
    )
}

/// Merges a JSON patch (`object` or `null`) into the active preferred-countries map:
/// - `null` or `{}` clears all entries.
/// - Non-empty `{ "<key>": "CA", "<old>": null }` upserts non-empty keys and removes `null`/`""`/`"*"` keys
///   (unless `"__replace": true` is included, which replaces the entire map).
pub fn merge_preferred_countries_json(
    val: &Value,
    current: &BTreeMap<String, String>,
    is_client_ip: bool,
) -> Result<BTreeMap<String, String>, String> {
    if val.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(obj) = val.as_object() else {
        return Err(
            "Expected JSON object mapping keys to ISO country strings (e.g. {\"171.243.48.66\": \"CA\"}) or null"
                .to_string(),
        );
    };
    if obj.is_empty() {
        return Ok(BTreeMap::new());
    }
    let replace_all = obj
        .get("__replace")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut next = if replace_all {
        BTreeMap::new()
    } else {
        current.clone()
    };
    for (raw_k, raw_v) in obj {
        if raw_k == "__replace" {
            continue;
        }
        let norm_key = if is_client_ip {
            validate_client_preference_key(raw_k)?
        } else {
            parse_provider_entry(raw_k)?
        };
        let Some(key) = norm_key else {
            continue;
        };
        match parse_country_value_json(raw_v)? {
            Some(ccs) => {
                next.insert(key, ccs);
            }
            None => {
                next.remove(&key);
            }
        }
    }
    Ok(next)
}

/// Resolves ordered preferred ISO countries for a wildcard-country query (`country` and `region` unset),
/// automatically stripping any countries listed in `query.exclude_countries`.
/// Precedence:
/// 1. Explicit caller `country` or `region` -> returns empty `Vec` (never overrides caller geo).
/// 2. `client_preferred_countries` exact IP match, then CIDR match for `query.client_ip`.
/// 3. `provider_preferred_countries` match for `query.provider`.
#[must_use]
pub fn resolve_wildcard_preferred_countries(
    query: &ProxySelectionQuery,
    client_map: &BTreeMap<String, String>,
    provider_map: &BTreeMap<String, String>,
) -> Vec<String> {
    if client_map.is_empty() && provider_map.is_empty() {
        return Vec::new();
    }
    if !query.normalized_countries().is_empty() || query.normalized_region().is_some() {
        return Vec::new();
    }
    if query
        .region
        .as_deref()
        .is_some_and(|r| !is_wildcard_or_clear_token(r))
    {
        return Vec::new();
    }

    let filter_excluded = |raw_csv: &str| -> Vec<String> {
        split_csv_countries(raw_csv)
            .into_iter()
            .filter(|cc| !query.is_country_excluded(cc))
            .collect()
    };

    if !client_map.is_empty() {
        if let Some(cip) = query
            .client_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(exact) = client_map.get(cip) {
                return filter_excluded(exact);
            }
            if let Some((_, matched)) = client_map
                .iter()
                .find(|(k, _)| client_ip_matches_preference_key(cip, k))
            {
                return filter_excluded(matched);
            }
        }
    }

    if !provider_map.is_empty() {
        if let Some(prov) = query
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let low = prov.to_ascii_lowercase();
            if let Some(matched) = provider_map.get(&low) {
                return filter_excluded(matched);
            }
        }
    }

    Vec::new()
}

fn split_csv_countries(csv: &str) -> Vec<String> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_preferred_countries_precedence_and_explicit_override() {
        let mut client_map = BTreeMap::new();
        client_map.insert("171.243.48.66".to_string(), "CA".to_string());
        client_map.insert("10.20.0.0/16".to_string(), "CA,US".to_string());

        let mut provider_map = BTreeMap::new();
        provider_map.insert("muse".to_string(), "CA".to_string());

        let q_worker = ProxySelectionQuery {
            client_ip: Some("171.243.48.66".to_string()),
            provider: Some("muse".to_string()),
            country: None,
            ..Default::default()
        };
        assert_eq!(
            resolve_wildcard_preferred_countries(&q_worker, &client_map, &provider_map),
            vec!["CA".to_string()]
        );

        let q_cidr = ProxySelectionQuery {
            client_ip: Some("10.20.5.9".to_string()),
            provider: Some("other".to_string()),
            ..Default::default()
        };
        assert_eq!(
            resolve_wildcard_preferred_countries(&q_cidr, &client_map, &provider_map),
            vec!["CA".to_string(), "US".to_string()]
        );

        let q_cidr_excl_ca = ProxySelectionQuery {
            client_ip: Some("10.20.5.9".to_string()),
            exclude_countries: vec!["ca".to_string()],
            ..Default::default()
        };
        assert_eq!(
            resolve_wildcard_preferred_countries(&q_cidr_excl_ca, &client_map, &provider_map),
            vec!["US".to_string()]
        );

        let q_explicit_us = ProxySelectionQuery {
            client_ip: Some("171.243.48.66".to_string()),
            provider: Some("muse".to_string()),
            country: Some("US".to_string()),
            ..Default::default()
        };
        assert!(
            resolve_wildcard_preferred_countries(&q_explicit_us, &client_map, &provider_map)
                .is_empty()
        );
    }
}
