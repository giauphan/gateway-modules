//! Domain Update Specification & Validation for Editing Registered Upstream Proxies.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).

use super::proxy::{parse_country_input, ProxyAuth, ProxyProtocol, UpstreamProxy};
use super::proxy_parser::{parse_structured_port, url_encode_userinfo};
use super::proxy_types::StickySessionConfig;
use serde_json::Value;

/// Partial update patch for an existing registered [`UpstreamProxy`] record.
#[derive(Debug, Clone, Default)]
pub struct UpstreamProxyUpdate {
    pub id: String,
    pub url: Option<String>,
    pub name: Option<String>,
    pub protocol: Option<ProxyProtocol>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub account: Option<String>,
    pub password: Option<String>,
    pub clear_auth: bool,
    pub country: Option<Option<String>>,
    pub pool_name: Option<Option<String>>,
    pub tags: Option<Vec<String>>,
    pub sticky_session: Option<Option<StickySessionConfig>>,
    pub enabled: Option<bool>,
    pub weight: Option<u32>,
    pub reset_health: bool,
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
    /// Parses a JSON request payload into a validated [`UpstreamProxyUpdate`].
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

    /// Parses a batch-update JSON payload (`{"ids": [...], "password": "...", ...}`) into
    /// `(ids, template_patch)`.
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
            return Err("At least one field to update (e.g. 'password', 'account', 'country', 'pool_name', 'enabled', 'reset_health') is required".to_string());
        }
        Ok((ids, patch))
    }

    /// Returns `true` if any updatable field is set on this patch.
    pub fn has_any_change(&self) -> bool {
        self.url.is_some()
            || self.name.is_some()
            || self.protocol.is_some()
            || self.host.is_some()
            || self.port.is_some()
            || self.account.is_some()
            || self.password.is_some()
            || self.clear_auth
            || self.country.is_some()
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

        Ok(Self {
            id,
            url: opt_trimmed_str(obj, &["url"]).filter(|s| !s.is_empty()),
            name: opt_trimmed_str(obj, &["name"]).filter(|s| !s.is_empty()),
            protocol,
            host,
            port,
            account,
            password,
            clear_auth: obj
                .get("clear_auth")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            country: parse_country_patch(obj)?,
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

    /// Applies this patch onto `existing`, returning a validated updated [`UpstreamProxy`].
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
            if self.country.is_none() && parsed.country.is_none() {
                parsed.country.clone_from(&existing.country);
            }
            if existing.name != existing.id {
                parsed.name.clone_from(&existing.name);
            }
            parsed
        } else {
            existing.clone()
        };

        if let Some(proto) = self.protocol {
            updated.protocol = proto;
        }
        if let Some(ref raw_host) = self.host {
            let trimmed = raw_host
                .split_once("://")
                .map(|(_, r)| r)
                .unwrap_or(raw_host)
                .split(['/', '?', '#'])
                .next()
                .unwrap_or(raw_host)
                .trim();
            if trimmed.is_empty() {
                return Err("Proxy host cannot be empty".to_string());
            }
            updated.host = trimmed.to_string();
        }
        if let Some(port) = self.port {
            updated.port = port;
        }

        if self.url.is_none() {
            if self.clear_auth {
                updated.auth = None;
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

        updated.id = match &updated.auth {
            Some(a) => format!("{}:{}:{}", updated.host, updated.port, a.username),
            None => format!("{}:{}", updated.host, updated.port),
        };
        updated.url = match &updated.auth {
            Some(a) => format!(
                "{}://{}:{}@{}:{}",
                updated.protocol.scheme(),
                url_encode_userinfo(&a.username),
                url_encode_userinfo(&a.password),
                updated.host,
                updated.port
            ),
            None => format!(
                "{}://{}:{}",
                updated.protocol.scheme(),
                updated.host,
                updated.port
            ),
        };

        if let Some(ref name) = self.name {
            updated.name.clone_from(name);
        } else if existing.name == existing.id {
            updated.name.clone_from(&updated.id);
        }

        if let Some(ref cc) = self.country {
            updated.country.clone_from(cc);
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
        let creds_changed = self.url.is_some()
            || self.account.is_some()
            || self.password.is_some()
            || self.clear_auth;
        if self.reset_health || (creds_changed && existing.quarantined_until_epoch_secs.is_some()) {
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
