//! Domain Update Specification & Validation for Editing Registered Upstream Proxies.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).

use super::proxy::{parse_country_input, ProxyAuth, ProxyProtocol, UpstreamProxy};
use super::proxy_parser::{
    infer_provider_host_country, parse_structured_port, strip_cli_proxy_prefix, url_decode,
};
use super::proxy_region::{
    infer_provider_host_region, is_auto_region_token, normalize_region_code,
};
use super::proxy_structured::split_authority_host_and_port;
use super::proxy_tls_sni::{
    extract_tls_sni_from_json_obj, extract_tls_sni_from_url_query, format_proxy_url,
};
use super::proxy_types::StickySessionConfig;
use serde_json::Value;

#[derive(Debug, Clone, Default)]
pub struct UpstreamProxyUpdate {
    pub id: String,
    pub url: Option<String>,
    pub name: Option<String>,
    pub protocol: Option<ProxyProtocol>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub tls_sni: Option<Option<String>>,
    pub account: Option<String>,
    pub password: Option<String>,
    pub clear_auth: bool,
    pub country: Option<Option<String>>,
    pub region: Option<Option<String>>,
    pub region_only: Option<bool>,
    pub pool_name: Option<Option<String>>,
    pub tags: Option<Vec<String>>,
    pub sticky_session: Option<Option<StickySessionConfig>>,
    pub enabled: Option<bool>,
    pub weight: Option<u32>,
    pub reset_health: bool,
}

struct ParsedHostField {
    host: String,
    scheme: Option<ProxyProtocol>,
    embedded_port: Option<u16>,
    embedded_auth: Option<ProxyAuth>,
    query_sni: Option<String>,
}

fn parse_host_patch_input(raw_host: &str) -> Result<ParsedHostField, String> {
    let stripped = strip_cli_proxy_prefix(raw_host).trim();
    let (scheme, without_scheme) = match stripped.split_once("://") {
        Some((sch, r)) => (Some(parse_protocol_str(sch)?), r.trim()),
        None => (None, stripped),
    };
    let query_sni = match without_scheme.split_once('?') {
        Some((_, q)) => extract_tls_sni_from_url_query(q)?,
        None => None,
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme)
        .trim();
    let (embedded_auth, host_port_part) = match authority.rsplit_once('@') {
        Some((uinfo, h)) if !uinfo.is_empty() => {
            let auth = match uinfo.split_once(':') {
                Some((u, p)) if !u.trim().is_empty() => Some(ProxyAuth {
                    username: url_decode(u.trim()),
                    password: url_decode(p),
                }),
                _ => None,
            };
            (auth, h.trim())
        }
        _ => (None, authority),
    };
    if host_port_part.is_empty() {
        return Err("Proxy host cannot be empty".to_string());
    }
    let (host, embedded_port) = split_authority_host_and_port(host_port_part)?;
    if host.trim().is_empty() {
        return Err("Proxy host cannot be empty".to_string());
    }
    Ok(ParsedHostField {
        host,
        scheme,
        embedded_port,
        embedded_auth,
        query_sni,
    })
}

fn opt_trimmed_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| obj.get(*k))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
}

fn parse_country_patch(
    obj: &serde_json::Map<String, Value>,
) -> Result<Option<Option<String>>, String> {
    let Some(val) = obj.get("country") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(Some(None));
    }
    let raw = val
        .as_str()
        .ok_or_else(|| "Invalid 'country': expected string or null".to_string())?
        .trim();
    if raw.is_empty() {
        return Ok(Some(None));
    }
    let (cc, _) =
        parse_country_input(raw).ok_or_else(|| format!("Invalid country code '{raw}'"))?;
    if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(format!(
            "Invalid country code '{raw}' (expected 2-letter ISO code, e.g. US, VN)"
        ));
    }
    Ok(Some(Some(cc)))
}

fn parse_region_patch(
    obj: &serde_json::Map<String, Value>,
) -> Result<(Option<Option<String>>, Option<bool>), String> {
    let explicit_ro = obj.get("region_only").and_then(|v| v.as_bool());
    let Some(val) = obj.get("region") else {
        return Ok((None, explicit_ro));
    };
    if val.is_null() {
        return Ok((Some(None), explicit_ro.or(Some(false))));
    }
    let raw = val
        .as_str()
        .ok_or_else(|| "Invalid 'region': expected string or null".to_string())?
        .trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
        return Ok((Some(None), explicit_ro.or(Some(false))));
    }
    if is_auto_region_token(raw) {
        return Ok((Some(Some("AUTO".to_string())), explicit_ro.or(Some(true))));
    }
    let norm = normalize_region_code(raw).ok_or_else(|| {
        format!(
            "Invalid region code '{raw}' (expected NA, EU, AS, SA, OC, AF, ME, na1, eu1, or 'auto')"
        )
    })?;
    Ok((Some(Some(norm.to_string())), explicit_ro.or(Some(true))))
}

fn parse_pool_patch(
    obj: &serde_json::Map<String, Value>,
) -> Result<Option<Option<String>>, String> {
    let Some(val) = obj.get("pool_name").or_else(|| obj.get("pool")) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(Some(None));
    }
    let raw = val
        .as_str()
        .ok_or_else(|| "Invalid 'pool_name': expected string or null".to_string())?
        .trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("default") {
        Ok(Some(None))
    } else {
        Ok(Some(Some(raw.to_string())))
    }
}

fn parse_tags_patch(obj: &serde_json::Map<String, Value>) -> Result<Option<Vec<String>>, String> {
    let Some(val) = obj.get("tags") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(Some(Vec::new()));
    }
    if let Some(arr) = val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| "Invalid 'tags' entry: expected string".to_string())?
                .trim();
            if !s.is_empty() && !out.iter().any(|t: &String| t.eq_ignore_ascii_case(s)) {
                out.push(s.to_string());
            }
        }
        return Ok(Some(out));
    }
    if let Some(raw) = val.as_str() {
        let mut out = Vec::new();
        for part in raw.split(',') {
            let s = part.trim();
            if !s.is_empty() && !out.iter().any(|t: &String| t.eq_ignore_ascii_case(s)) {
                out.push(s.to_string());
            }
        }
        return Ok(Some(out));
    }
    Err("Invalid 'tags': expected array of strings or comma-separated string".to_string())
}

fn parse_protocol_str(raw: &str) -> Result<ProxyProtocol, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "http" => Ok(ProxyProtocol::Http),
        "https" => Ok(ProxyProtocol::Https),
        "socks5" | "socks5h" => Ok(ProxyProtocol::Socks5),
        other => Err(format!("Unsupported proxy protocol '{other}'")),
    }
}

impl UpstreamProxyUpdate {
    pub fn from_json(body: &Value) -> Result<Self, String> {
        let obj = body
            .as_object()
            .ok_or_else(|| "Expected JSON object payload".to_string())?;
        let id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Missing required 'id' field".to_string())?
            .to_string();
        Self::from_json_with_id(body, obj, id)
    }

    pub fn from_batch_json(body: &Value) -> Result<(Vec<String>, Self), String> {
        let obj = body
            .as_object()
            .ok_or_else(|| "Expected JSON object payload".to_string())?;
        let arr = obj
            .get("ids")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "Missing required 'ids' array".to_string())?;
        let mut ids = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Invalid 'ids' entry: expected non-empty string".to_string())?;
            if !ids.iter().any(|existing: &String| existing == s) {
                ids.push(s.to_string());
            }
        }
        if ids.is_empty() {
            return Err("Missing proxy IDs in 'ids' array".to_string());
        }
        let patch = Self::from_json_with_id(body, obj, String::new())?;
        if !patch.has_any_change() {
            return Err("At least one field to update (e.g. 'password', 'account', 'tls_sni', 'country', 'region', 'pool_name', 'enabled', 'reset_health') is required".to_string());
        }
        Ok((ids, patch))
    }

    pub fn has_any_change(&self) -> bool {
        self.url.is_some()
            || self.name.is_some()
            || self.protocol.is_some()
            || self.host.is_some()
            || self.port.is_some()
            || self.tls_sni.is_some()
            || self.account.is_some()
            || self.password.is_some()
            || self.clear_auth
            || self.country.is_some()
            || self.region.is_some()
            || self.region_only.is_some()
            || self.pool_name.is_some()
            || self.tags.is_some()
            || self.sticky_session.is_some()
            || self.enabled.is_some()
            || self.weight.is_some()
            || self.reset_health
    }

    fn from_json_with_id(
        body: &Value,
        obj: &serde_json::Map<String, Value>,
        id: String,
    ) -> Result<Self, String> {
        let protocol = match obj.get("protocol").or_else(|| obj.get("scheme")) {
            Some(v) if !v.is_null() => {
                let s = v
                    .as_str()
                    .ok_or_else(|| "Invalid 'protocol': expected string".to_string())?;
                if s.trim().is_empty() {
                    None
                } else {
                    Some(parse_protocol_str(s)?)
                }
            }
            _ => None,
        };

        let port = match obj.get("port") {
            Some(v) => parse_structured_port(v)?,
            None => None,
        };

        let host = opt_trimmed_str(obj, &["server_address", "serverAddress", "host", "server"])
            .filter(|s| !s.is_empty());
        let tls_sni = extract_tls_sni_from_json_obj(obj)?;
        let account = if obj.contains_key("account") || obj.contains_key("username") {
            opt_trimmed_str(obj, &["account", "username"])
        } else {
            None
        };
        let password = obj
            .get("password")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());

        let enabled = match obj.get("enabled") {
            Some(v) if !v.is_null() => Some(
                v.as_bool()
                    .ok_or_else(|| "Invalid 'enabled': expected boolean".to_string())?,
            ),
            _ => None,
        };
        let weight = match obj.get("weight") {
            Some(v) if !v.is_null() => {
                let w = v
                    .as_u64()
                    .filter(|&n| n >= 1 && n <= u64::from(u32::MAX))
                    .ok_or_else(|| "Invalid 'weight': expected positive integer".to_string())?;
                Some(w as u32)
            }
            _ => None,
        };
        let sticky_session = if obj.contains_key("sticky_session") {
            Some(StickySessionConfig::parse_optional_from_json(body)?)
        } else {
            None
        };
        let (region, region_only) = parse_region_patch(obj)?;

        Ok(Self {
            id,
            url: opt_trimmed_str(obj, &["url"]).filter(|s| !s.is_empty()),
            name: opt_trimmed_str(obj, &["name"]).filter(|s| !s.is_empty()),
            protocol,
            host,
            port,
            tls_sni,
            account,
            password,
            clear_auth: obj
                .get("clear_auth")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            country: parse_country_patch(obj)?,
            region,
            region_only,
            pool_name: parse_pool_patch(obj)?,
            tags: parse_tags_patch(obj)?,
            sticky_session,
            enabled,
            weight,
            reset_health: obj
                .get("reset_health")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        })
    }

    pub fn apply_to(&self, existing: &UpstreamProxy) -> Result<UpstreamProxy, String> {
        let mut updated = if let Some(ref raw_url) = self.url {
            let mut parsed = UpstreamProxy::parse(raw_url, None, None, None)?;
            parsed.enabled = existing.enabled;
            parsed.weight = existing.weight;
            parsed.success_count = existing.success_count;
            parsed.failure_count = existing.failure_count;
            parsed.quarantined_until_epoch_secs = existing.quarantined_until_epoch_secs;
            parsed.cooldown_until_epoch_secs = existing.cooldown_until_epoch_secs;
            parsed.last_error.clone_from(&existing.last_error);
            parsed.last_error_at.clone_from(&existing.last_error_at);
            parsed.sticky_session.clone_from(&existing.sticky_session);
            if self.pool_name.is_none() {
                parsed.pool_name.clone_from(&existing.pool_name);
            }
            if self.tags.is_none() {
                parsed.tags.clone_from(&existing.tags);
            }
            if self.country.is_none() && parsed.country.is_none() && !parsed.is_region_only() {
                parsed.country.clone_from(&existing.country);
            }
            if self.region.is_none() && parsed.region.is_none() && parsed.country.is_none() {
                parsed.region.clone_from(&existing.region);
                parsed.region_only = existing.region_only;
            }
            if existing.name != existing.id {
                parsed.name.clone_from(&existing.name);
            }
            parsed
        } else {
            existing.clone()
        };

        let host_changed = self.host.is_some();
        let mut host_query_sni = None;
        let mut embedded_host_auth = None;
        if let Some(ref raw_host) = self.host {
            let parsed_host = parse_host_patch_input(raw_host)?;
            updated.host = parsed_host.host;
            if self.protocol.is_none() {
                if let Some(sch) = parsed_host.scheme {
                    updated.protocol = sch;
                }
            }
            if self.port.is_none() {
                if let Some(p) = parsed_host.embedded_port {
                    updated.port = p;
                }
            }
            host_query_sni = parsed_host.query_sni;
            embedded_host_auth = parsed_host.embedded_auth;
        }
        if let Some(proto) = self.protocol {
            updated.protocol = proto;
        }
        if let Some(port) = self.port {
            updated.port = port;
        }

        if let Some(ref sni_patch) = self.tls_sni {
            updated.tls_sni = sni_patch
                .as_ref()
                .filter(|s| !s.eq_ignore_ascii_case(&updated.host))
                .cloned();
        } else if let Some(q_sni) = host_query_sni {
            updated.tls_sni = (!q_sni.eq_ignore_ascii_case(&updated.host)).then_some(q_sni);
        } else if updated.protocol != ProxyProtocol::Https
            || (host_changed && !updated.is_raw_ip_host())
        {
            updated.tls_sni = None;
        }

        if self.url.is_none() {
            if self.clear_auth {
                updated.auth = None;
            } else if self.account.is_none()
                && self.password.is_none()
                && embedded_host_auth.is_some()
            {
                updated.auth = embedded_host_auth;
            } else {
                let next_user = match &self.account {
                    Some(acc) if acc.is_empty() => None,
                    Some(acc) => Some(acc.as_str()),
                    None => existing.auth.as_ref().map(|a| a.username.as_str()),
                };
                if let Some(username) = next_user {
                    let next_pw = self
                        .password
                        .as_deref()
                        .or_else(|| existing.auth.as_ref().map(|a| a.password.as_str()))
                        .ok_or_else(|| {
                            "Password is required when setting proxy account credentials"
                                .to_string()
                        })?;
                    updated.auth = Some(ProxyAuth {
                        username: username.to_string(),
                        password: next_pw.to_string(),
                    });
                } else {
                    updated.auth = None;
                }
            }
        }

        if let Some(ref cc) = self.country {
            updated.country.clone_from(cc);
            if cc.is_some() && self.region.is_none() && self.region_only != Some(true) {
                updated.region = None;
                updated.region_only = false;
            }
        } else if updated.country.is_none() && !updated.region_only {
            updated.country = infer_provider_host_country(&updated.host).or_else(|| {
                updated
                    .tls_sni
                    .as_deref()
                    .and_then(infer_provider_host_country)
            });
        }

        match &self.region {
            Some(Some(reg)) if reg == "AUTO" => {
                updated.region =
                    infer_provider_host_region(updated.tls_server_name()).map(str::to_string);
                updated.region_only = self.region_only.unwrap_or(true);
            }
            Some(Some(reg)) => {
                updated.region = Some(reg.clone());
                updated.region_only = self.region_only.unwrap_or(true);
            }
            Some(None) => {
                updated.region = None;
                if let Some(ro) = self.region_only {
                    updated.region_only = ro;
                }
            }
            None => {
                if let Some(ro) = self.region_only {
                    updated.region_only = ro;
                } else if (host_changed || self.tls_sni.is_some()) && updated.country.is_none() {
                    if let Some(inferred) = infer_provider_host_region(updated.tls_server_name()) {
                        updated.region = Some(inferred.to_string());
                        updated.region_only = true;
                    }
                }
            }
        }
        if updated.region_only {
            updated.country = None;
        }

        updated.id = super::proxy_parser::compute_proxy_id(
            &updated.host,
            updated.port,
            updated.auth.as_ref(),
            updated.country.as_deref(),
        );
        updated.url = format_proxy_url(
            updated.protocol,
            &updated.host,
            updated.port,
            updated.auth.as_ref(),
            updated.tls_sni.as_deref(),
            false,
        );

        if let Some(ref name) = self.name {
            updated.name.clone_from(name);
        } else if existing.name == existing.id {
            updated.name.clone_from(&updated.id);
        }
        if let Some(ref pool) = self.pool_name {
            updated.pool_name.clone_from(pool);
        }
        if let Some(ref tags) = self.tags {
            updated.tags.clone_from(tags);
        }
        if let Some(ref sticky) = self.sticky_session {
            updated.sticky_session.clone_from(sticky);
        }
        if let Some(enabled) = self.enabled {
            updated.enabled = enabled;
        }
        if let Some(weight) = self.weight {
            updated.weight = weight;
        }
        let creds_or_tls_changed = self.url.is_some()
            || self.host.is_some()
            || updated.port != existing.port
            || updated.protocol != existing.protocol
            || self.tls_sni.is_some()
            || self.account.is_some()
            || self.password.is_some()
            || self.clear_auth;
        if self.reset_health
            || (creds_or_tls_changed && existing.quarantined_until_epoch_secs.is_some())
        {
            updated.failure_count = 0;
            updated.quarantined_until_epoch_secs = None;
            updated.cooldown_until_epoch_secs = None;
            updated.last_error = None;
            updated.last_error_at = None;
        }

        updated.validate_for_persistence()?;
        Ok(updated)
    }
}
