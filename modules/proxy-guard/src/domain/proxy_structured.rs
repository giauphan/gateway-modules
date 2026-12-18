//! Structured JSON Field Builder & Parser for Upstream Proxy Definitions.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).

use super::proxy::{ProxyAuth, StickySessionConfig, UpstreamProxy};
use super::proxy_parser::{
    extract_cli_proxy_auth, is_bracketed_ipv6_prefix, parse_country_input, strip_cli_proxy_prefix,
};
use super::proxy_region::strip_trailing_region_annotation;
use super::proxy_tls_sni::{extract_tls_sni_from_json_obj, extract_tls_sni_from_url_query};

pub(crate) fn parse_structured_port(val: &serde_json::Value) -> Result<Option<u16>, String> {
    if val.is_null() {
        return Ok(None);
    }
    let parsed_num = if let Some(n) = val.as_u64() {
        Some(n)
    } else if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        trimmed.parse::<u64>().ok()
    } else {
        None
    };
    match parsed_num {
        Some(p) if (1..=65535).contains(&p) => Ok(Some(p as u16)),
        _ => Err("Please enter a valid port value (1-65535)".to_string()),
    }
}

fn parse_explicit_protocol(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<&'static str>, String> {
    let Some(raw) = obj
        .get("protocol")
        .or_else(|| obj.get("scheme"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        "http" => Ok(Some("http")),
        "https" => Ok(Some("https")),
        "socks5" | "socks5h" => Ok(Some("socks5")),
        _ => Err(format!("Unsupported proxy protocol '{raw}'")),
    }
}

fn has_explicit_user_field(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    obj.get("account")
        .or_else(|| obj.get("username"))
        .or_else(|| obj.get("user"))
        .or_else(|| {
            obj.get("auth").and_then(|a| {
                a.get("account")
                    .or_else(|| a.get("username"))
                    .or_else(|| a.get("user"))
            })
        })
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty())
}

/// Splits a bare `host[:port]` or `[ipv6][:port]` authority target into `(host_only, optional_port)`.
pub(crate) fn split_authority_host_and_port(
    authority_host_port: &str,
) -> Result<(String, Option<u16>), String> {
    let trimmed = authority_host_port.trim();
    if trimmed.is_empty() {
        return Err("Please enter the Server address".to_string());
    }
    if is_bracketed_ipv6_prefix(trimmed) {
        let Some((h, after)) = trimmed.split_once(']') else {
            return Err("Please enter the Server address".to_string());
        };
        let bracketed = format!("{h}]");
        let port_opt = match after.strip_prefix(':') {
            Some(p_str) => {
                let p = p_str
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| "Please enter a valid port value (1-65535)".to_string())?;
                Some(p)
            }
            None => None,
        };
        return Ok((bracketed, port_opt));
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            let port = p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| "Please enter a valid port value (1-65535)".to_string())?;
            let clean_host = h.trim();
            if clean_host.is_empty() {
                return Err("Please enter the Server address".to_string());
            }
            return Ok((clean_host.to_string(), Some(port)));
        }
        return Ok((format!("[{trimmed}]"), None));
    }
    Ok((trimmed.to_string(), None))
}

pub(crate) fn build_url_from_structured_fields(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, String> {
    let raw_addr_input = obj
        .get("server_address")
        .or_else(|| obj.get("serverAddress"))
        .or_else(|| obj.get("host"))
        .or_else(|| obj.get("server"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Please enter the Server address".to_string())?;

    let explicit_proto = parse_explicit_protocol(obj)?;
    let (without_annotation, trailing_region) = strip_trailing_region_annotation(raw_addr_input);
    let raw_addr = strip_cli_proxy_prefix(without_annotation);
    let (addr_scheme, rest) = match raw_addr.split_once("://") {
        Some((sch, r)) => (Some(sch.trim()), r.trim()),
        None => (None, raw_addr),
    };
    let embedded_sni = match rest.split_once('?') {
        Some((_, q)) => extract_tls_sni_from_url_query(q)?,
        None => None,
    };
    let frag_suffix = rest
        .split_once('#')
        .map(|(_, f)| f.split_whitespace().next().unwrap_or(f).trim())
        .filter(|s| !s.is_empty());
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest).trim();
    let (embedded_userinfo, authority_host_port) = match authority.rsplit_once('@') {
        Some((uinfo, h)) if !uinfo.is_empty() => (Some(uinfo), h),
        _ => (None, authority),
    };
    let (host_only, embedded_port) = split_authority_host_and_port(authority_host_port)?;

    let explicit_port = match obj.get("port") {
        Some(v) => parse_structured_port(v)?,
        None => None,
    };
    let port = explicit_port
        .or(embedded_port)
        .ok_or_else(|| "Please enter a valid port value (1-65535)".to_string())?;

    let scheme = explicit_proto.or(addr_scheme).unwrap_or("http");
    let mut built = match embedded_userinfo.filter(|_| !has_explicit_user_field(obj)) {
        Some(uinfo) => format!("{scheme}://{uinfo}@{host_only}:{port}"),
        None => format!("{scheme}://{host_only}:{port}"),
    };
    if let Some(sni) = embedded_sni {
        built = format!("{built}?sni={sni}");
    }
    if let Some(frag) = frag_suffix {
        return Ok(format!("{built}#{frag}"));
    }
    if let Some(reg) = trailing_region {
        return Ok(format!("{built}#region:{reg}"));
    }
    Ok(built)
}

impl UpstreamProxy {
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
                let explicit_tls_sni = extract_tls_sni_from_json_obj(obj)?;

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
                let mut proxy = Self::parse(&url_candidate, name, country, tags)?
                    .with_auth_internal(explicit_auth, !country_explicit);
                if let Some(sni_patch) = explicit_tls_sni {
                    proxy = proxy.with_tls_sni(sni_patch, !country_explicit)?;
                }
                let proxy = proxy
                    .apply_json_region_fields(obj)?
                    .with_pool_and_sticky(pool_name, sticky);
                proxy.validate_for_persistence()?;
                Ok(proxy)
            }
            _ => Err("Invalid proxy item format: expected URL string or object".to_string()),
        }
    }
}
