//! Structured JSON Field Builder for Upstream Proxy Definitions.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).

use super::proxy::{ProxyProtocol, UpstreamProxy};
use super::proxy_parser::{is_bracketed_ipv6_prefix, strip_cli_proxy_prefix};
use super::proxy_region::strip_trailing_region_annotation;
use std::net::IpAddr;

impl UpstreamProxy {
    /// Returns `true` when this upstream proxy uses `https://` with a raw IPv4/IPv6 literal host.
    /// Browsers (Chromium/Playwright/Firefox/Camoufox) and strict `curl -x https://IP:443` reject
    /// raw-IP HTTPS proxies whose TLS certificate SANs only list provider DNS hostnames
    /// (e.g. Windscribe static-IP nodes), whereas Proxy Guard's local `:3128` HTTP bridge dials
    /// them with full WebPKI Root-CA + DNS-SAN verification.
    #[must_use]
    pub fn is_raw_ip_https_proxy(&self) -> bool {
        if self.protocol != ProxyProtocol::Https {
            return false;
        }
        let clean = self.host.trim().trim_matches(['[', ']']);
        clean.parse::<IpAddr>().is_ok()
    }
}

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
        .unwrap_or("");
    if raw_addr_input.is_empty() {
        return Err("Please enter the Server address".to_string());
    }

    let explicit_proto = match obj
        .get("protocol")
        .or_else(|| obj.get("scheme"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) => match p.to_ascii_lowercase().as_str() {
            "http" => Some("http"),
            "https" => Some("https"),
            "socks5" | "socks5h" => Some("socks5"),
            _ => return Err(format!("Unsupported proxy protocol '{p}'")),
        },
        None => None,
    };

    let (without_annotation, trailing_region) = strip_trailing_region_annotation(raw_addr_input);
    let raw_addr = strip_cli_proxy_prefix(without_annotation);
    let (addr_scheme, rest) = if let Some((sch, r)) = raw_addr.split_once("://") {
        (Some(sch.trim()), r.trim())
    } else {
        (None, raw_addr)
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
    if authority_host_port.is_empty() {
        return Err("Please enter the Server address".to_string());
    }

    let (host_only, embedded_port) = if is_bracketed_ipv6_prefix(authority_host_port) {
        match authority_host_port.split_once(']') {
            Some((h, after)) => {
                let bracketed = format!("{h}]");
                let port_opt = after
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .filter(|&p| p > 0);
                (bracketed, port_opt)
            }
            None => return Err("Please enter the Server address".to_string()),
        }
    } else if let Some((h, p_str)) = authority_host_port.rsplit_once(':') {
        if !h.contains(':') {
            let port_opt = p_str.parse::<u16>().ok().filter(|&p| p > 0);
            if port_opt.is_some() {
                (h.trim().to_string(), port_opt)
            } else {
                return Err("Please enter a valid port value (1-65535)".to_string());
            }
        } else {
            (format!("[{authority_host_port}]"), None)
        }
    } else {
        (authority_host_port.to_string(), None)
    };

    if host_only.is_empty() {
        return Err("Please enter the Server address".to_string());
    }

    let explicit_port = match obj.get("port") {
        Some(v) => parse_structured_port(v)?,
        None => None,
    };
    let port = match explicit_port.or(embedded_port) {
        Some(p) => p,
        None => return Err("Please enter a valid port value (1-65535)".to_string()),
    };

    let scheme = explicit_proto.or(addr_scheme).unwrap_or("http");
    let has_explicit_user = obj
        .get("account")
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
        .is_some_and(|s| !s.trim().is_empty());
    let built = if !has_explicit_user {
        if let Some(uinfo) = embedded_userinfo {
            format!("{scheme}://{uinfo}@{host_only}:{port}")
        } else {
            format!("{scheme}://{host_only}:{port}")
        }
    } else {
        format!("{scheme}://{host_only}:{port}")
    };
    if let Some(frag) = frag_suffix {
        return Ok(format!("{built}#{frag}"));
    }
    if let Some(reg) = trailing_region {
        return Ok(format!("{built}#region:{reg}"));
    }
    Ok(built)
}
