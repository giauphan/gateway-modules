//! Host & IP Range Expansion Helpers for Upstream Proxies.
//!
//! Clean Architecture: Core Domain Layer (Submodule of `domain`).
//! Expands compact range expressions such as `jp-tok-v150-159.prod.surfshark.com`
//! or `192.0.2.150-159` into discrete [`UpstreamProxy`] entities capped at
//! [`MAX_PROXY_RANGE_EXPANSION`] entries per definition.

use super::proxy::UpstreamProxy;
use super::proxy_parser::{build_url_from_structured_fields, url_encode_userinfo};
use super::proxy_types::StickySessionConfig;
use serde_json::Value;

/// Upper bound per range expression to fail closed against accidental huge allocations.
pub const MAX_PROXY_RANGE_EXPANSION: usize = 256;

fn format_range_value(val: u32, width: usize, preserve_padding: bool) -> String {
    if preserve_padding && width > 1 {
        format!("{val:0width$}")
    } else {
        val.to_string()
    }
}

fn expand_numeric_span(
    prefix: &str,
    start_str: &str,
    end_str: &str,
    suffix: &str,
) -> Result<Vec<String>, String> {
    let start: u32 = start_str
        .parse()
        .map_err(|_| format!("Invalid range start '{start_str}'"))?;
    let end: u32 = end_str
        .parse()
        .map_err(|_| format!("Invalid range end '{end_str}'"))?;
    if end < start {
        return Err(format!(
            "Invalid proxy range '{start_str}-{end_str}': end must be >= start"
        ));
    }
    let count = (end - start) as usize + 1;
    if count > MAX_PROXY_RANGE_EXPANSION {
        return Err(format!(
            "Proxy range '{start_str}-{end_str}' expands to {count} hosts (max {MAX_PROXY_RANGE_EXPANSION})"
        ));
    }
    let preserve_padding = (start_str.starts_with('0') && start_str.len() > 1)
        || (end_str.starts_with('0') && end_str.len() > 1);
    let width = start_str.len().max(end_str.len());
    let mut out = Vec::with_capacity(count);
    for n in start..=end {
        let num = format_range_value(n, width, preserve_padding);
        let mut s = String::with_capacity(prefix.len() + num.len() + suffix.len());
        s.push_str(prefix);
        s.push_str(&num);
        s.push_str(suffix);
        out.push(s);
    }
    Ok(out)
}

fn parse_bracketed_range(host: &str, open: char, close: char) -> Option<(&str, &str, &str, &str)> {
    let start_idx = host.find(open)?;
    let rel_end = host[start_idx + 1..].find(close)?;
    let close_idx = start_idx + 1 + rel_end;
    let inner = host[start_idx + 1..close_idx].trim();
    if inner.contains(':') {
        return None;
    }
    let (a, b) = inner.split_once("..").or_else(|| inner.split_once('-'))?;
    let a = a.trim();
    let b = b.trim();
    if a.is_empty()
        || b.is_empty()
        || !a.bytes().all(|c| c.is_ascii_digit())
        || !b.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some((&host[..start_idx], a, b, &host[close_idx + 1..]))
}

fn parse_ipv4_last_octet_range(host: &str) -> Result<Option<(&str, &str, &str)>, String> {
    let Some((prefix_dot, last)) = host.rsplit_once('.') else {
        return Ok(None);
    };
    let mut octets = prefix_dot.split('.');
    let mut count = 0usize;
    for part in &mut octets {
        if part.parse::<u8>().is_err() {
            return Ok(None);
        }
        count += 1;
    }
    if count != 3 {
        return Ok(None);
    }
    let Some((a, b)) = last.split_once('-').or_else(|| last.split_once("..")) else {
        return Ok(None);
    };
    if !a.bytes().all(|c| c.is_ascii_digit())
        || !b.bytes().all(|c| c.is_ascii_digit())
        || a.is_empty()
        || b.is_empty()
    {
        return Ok(None);
    }
    let a_num: u32 = a
        .parse()
        .map_err(|_| format!("Invalid IPv4 octet range start '{a}'"))?;
    let b_num: u32 = b
        .parse()
        .map_err(|_| format!("Invalid IPv4 octet range end '{b}'"))?;
    if a_num > 255 || b_num > 255 {
        return Err(format!(
            "Invalid IPv4 octet range '{a}-{b}': octets must be between 0 and 255"
        ));
    }
    Ok(Some((prefix_dot, a, b)))
}

fn parse_label_suffix_range(host: &str) -> Option<(usize, usize, &str, &str)> {
    let mut offset = 0usize;
    for label in host.split('.') {
        let label_end = offset + label.len();
        if let Some(dotdot_pos) = label.find("..") {
            let left = &label[..dotdot_pos];
            let right = &label[dotdot_pos + 2..];
            let left_digit_start = left
                .char_indices()
                .rev()
                .find(|&(_, c)| !c.is_ascii_digit())
                .map_or(0, |(i, c)| i + c.len_utf8());
            let right_digit_end = right
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(right.len());
            let a = &left[left_digit_start..];
            let b = &right[..right_digit_end];
            if !a.is_empty() && !b.is_empty() {
                let prefix_end = offset + left_digit_start;
                let suffix_start = offset + dotdot_pos + 2 + right_digit_end;
                return Some((prefix_end, suffix_start, a, b));
            }
        }
        if let Some(dash_pos) = label.rfind('-') {
            let before_dash = &label[..dash_pos];
            let after_dash = &label[dash_pos + 1..];
            if !after_dash.is_empty() && after_dash.bytes().all(|b| b.is_ascii_digit()) {
                let digit_start = before_dash
                    .char_indices()
                    .rev()
                    .find(|&(_, c)| !c.is_ascii_digit())
                    .map_or(0, |(i, c)| i + c.len_utf8());
                let start_digits = &before_dash[digit_start..];
                let preceding_is_letter = before_dash[..digit_start]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphabetic);
                if preceding_is_letter && !start_digits.is_empty() {
                    let prefix_end = offset + digit_start;
                    let suffix_start = label_end;
                    return Some((prefix_end, suffix_start, start_digits, after_dash));
                }
            }
        }
        offset = label_end + 1;
    }
    None
}

/// Expands a host expression containing a numeric range into discrete hostnames/IPs.
///
/// Examples:
/// - `jp-tok-v150-159.prod.surfshark.com` -> `jp-tok-v150.prod.surfshark.com` .. `v159`
/// - `us-nyc-v{050-059}.prod.surfshark.com` -> `us-nyc-v050` .. `us-nyc-v059`
/// - `192.0.2.150-159` -> `192.0.2.150` .. `192.0.2.159`
pub fn expand_host_range(host: &str) -> Result<Vec<String>, String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("Proxy host cannot be empty".to_string());
    }

    if let Some((prefix, a, b, suffix)) = parse_bracketed_range(trimmed, '{', '}')
        .or_else(|| parse_bracketed_range(trimmed, '[', ']'))
    {
        return expand_numeric_span(prefix, a, b, suffix);
    }

    if let Some((prefix_dot, a, b)) = parse_ipv4_last_octet_range(trimmed)? {
        let prefix = format!("{prefix_dot}.");
        return expand_numeric_span(&prefix, a, b, "");
    }

    if let Some((prefix_end, suffix_start, a, b)) = parse_label_suffix_range(trimmed) {
        return expand_numeric_span(&trimmed[..prefix_end], a, b, &trimmed[suffix_start..]);
    }

    Ok(vec![trimmed.to_string()])
}

fn clone_with_host(
    base: &UpstreamProxy,
    host: &str,
    validate_persistence: bool,
) -> Result<UpstreamProxy, String> {
    let mut item = base.clone();
    item.host = host.to_string();
    item.id = match &item.auth {
        Some(a) => format!("{host}:{}:{}", item.port, a.username),
        None => format!("{host}:{}", item.port),
    };
    item.name = if base.name == base.id {
        item.id.clone()
    } else {
        let mut suffix_name = String::with_capacity(base.name.len() + host.len() + 2);
        suffix_name.push_str(&base.name);
        suffix_name.push(':');
        suffix_name.push_str(host);
        suffix_name
    };
    item.url = match &item.auth {
        Some(a) => format!(
            "{}://{}:{}@{host}:{}",
            item.protocol.scheme(),
            url_encode_userinfo(&a.username),
            url_encode_userinfo(&a.password),
            item.port
        ),
        None => format!("{}://{host}:{}", item.protocol.scheme(), item.port),
    };
    if validate_persistence {
        item.validate_for_persistence()?;
    }
    Ok(item)
}

fn expand_raw_bracket_candidates(raw: &str) -> Result<Vec<String>, String> {
    if let Some((prefix, a, b, suffix)) =
        parse_bracketed_range(raw, '{', '}').or_else(|| parse_bracketed_range(raw, '[', ']'))
    {
        if !prefix.contains(' ') && !suffix.contains(' ') {
            return expand_numeric_span(prefix, a, b, suffix);
        }
    }
    Ok(vec![raw.to_string()])
}

/// Parses and expands a single line (URL or curl snippet) into 1 or more validated proxies.
pub fn expand_proxy_line(
    raw_line: &str,
    name: Option<&str>,
    country: Option<&str>,
    tags: Option<Vec<String>>,
) -> Result<Vec<UpstreamProxy>, String> {
    let candidates = expand_raw_bracket_candidates(raw_line.trim())?;
    let mut out = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let base = UpstreamProxy::parse(&candidate, name, country, tags.clone())?;
        let hosts = expand_host_range(&base.host)?;
        if hosts.len() == 1 {
            base.validate_for_persistence()?;
            out.push(base);
        } else {
            for host in hosts {
                out.push(clone_with_host(&base, &host, true)?);
            }
        }
    }
    Ok(out)
}

fn expand_proxy_input_internal(
    val: &Value,
    validate_persistence: bool,
) -> Result<Vec<UpstreamProxy>, String> {
    match val {
        Value::String(s) => {
            if validate_persistence {
                expand_proxy_line(s, None, None, None)
            } else {
                let candidates = expand_raw_bracket_candidates(s.trim())?;
                let mut out = Vec::with_capacity(candidates.len());
                for candidate in candidates {
                    let base = UpstreamProxy::parse(&candidate, None, None, None)?;
                    let hosts = expand_host_range(&base.host)?;
                    if hosts.len() == 1 {
                        out.push(base);
                    } else {
                        for host in hosts {
                            out.push(clone_with_host(&base, &host, false)?);
                        }
                    }
                }
                Ok(out)
            }
        }
        Value::Object(obj) => {
            let expand_range = obj
                .get("expand_range")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if !expand_range {
                let p = UpstreamProxy::parse_from_json(val)?;
                return Ok(vec![p]);
            }

            let name = obj.get("name").and_then(|v| v.as_str());
            let country = obj.get("country").and_then(|v| v.as_str());
            let tags = obj.get("tags").and_then(|v| v.as_array()).map(|t| {
                t.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            });
            let pool_name = obj
                .get("pool_name")
                .or_else(|| obj.get("pool"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let sticky = StickySessionConfig::parse_optional_from_json(val)?;
            let explicit_auth = UpstreamProxy::extract_auth_from_json(val);

            let has_nonempty_password = obj
                .get("password")
                .or_else(|| obj.get("pass"))
                .or_else(|| {
                    obj.get("auth")
                        .and_then(|a| a.get("password").or_else(|| a.get("pass")))
                })
                .and_then(|v| v.as_str())
                .is_some_and(|p| !p.is_empty());

            let raw_url = if let Some(u) = obj
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                u.to_string()
            } else {
                build_url_from_structured_fields(obj)?
            };

            if has_nonempty_password && explicit_auth.is_none() && !raw_url.contains('@') {
                return Err("Please enter your account".to_string());
            }

            let url_candidates = expand_raw_bracket_candidates(&raw_url)?;
            let mut out = Vec::with_capacity(url_candidates.len());
            for cand in url_candidates {
                let base = UpstreamProxy::parse(&cand, name, country, tags.clone())?
                    .with_auth(explicit_auth.clone())
                    .with_pool_and_sticky(pool_name.clone(), sticky.clone());
                let hosts = expand_host_range(&base.host)?;
                if hosts.len() == 1 {
                    if validate_persistence {
                        base.validate_for_persistence()?;
                    }
                    out.push(base);
                } else {
                    for host in hosts {
                        out.push(clone_with_host(&base, &host, validate_persistence)?);
                    }
                }
            }
            Ok(out)
        }
        _ => Err("Invalid proxy item format: expected URL string or object".to_string()),
    }
}

/// Returns whether the payload prefers storing a compact single Group Proxy record (`true`, default)
/// versus expanding into multiple separate list records (`false`, via `expand_mode: "list"`,
/// `expand_list: true`, or `group_proxy: false`).
pub fn prefers_group_proxy(val: &Value) -> bool {
    if let Some(obj) = val.as_object() {
        if let Some(mode) = obj.get("expand_mode").and_then(|v| v.as_str()) {
            let m = mode.trim().to_ascii_lowercase();
            if m == "list" || m == "expand" {
                return false;
            }
            if m == "group" {
                return true;
            }
        }
        if obj.get("expand_list").and_then(|v| v.as_bool()) == Some(true) {
            return false;
        }
        if let Some(gp) = obj.get("group_proxy").and_then(|v| v.as_bool()) {
            return gp;
        }
    }
    true
}

/// Parses a single proxy line either as 1 Group Proxy record (`group_proxy = true`) or
/// expanded into discrete list items (`group_proxy = false`).
pub fn parse_proxy_line_with_mode(
    raw_line: &str,
    name: Option<&str>,
    country: Option<&str>,
    tags: Option<Vec<String>>,
    group_proxy: bool,
) -> Result<Vec<UpstreamProxy>, String> {
    if !group_proxy {
        return expand_proxy_line(raw_line, name, country, tags);
    }
    let parsed = UpstreamProxy::parse(raw_line.trim(), name, country, tags)?;
    expand_host_range(&parsed.host)?;
    parsed.validate_for_persistence()?;
    Ok(vec![parsed])
}

/// Parses a JSON proxy item (`string` or `object`) either as 1 compact Group Proxy record
/// (`group_proxy = true`, keeping range templates like `jp-tok-v150-159.prod.surfshark.com`)
/// or expanded into multiple individual proxy records (`group_proxy = false`).
pub fn parse_proxy_input_with_mode(
    val: &Value,
    group_proxy: bool,
) -> Result<Vec<UpstreamProxy>, String> {
    if !group_proxy {
        return expand_proxy_input_internal(val, true);
    }
    match val {
        Value::String(s) => parse_proxy_line_with_mode(s, None, None, None, true),
        Value::Object(_) => {
            let proxy = UpstreamProxy::parse_from_json(val)?;
            expand_host_range(&proxy.host)?;
            proxy.validate_for_persistence()?;
            Ok(vec![proxy])
        }
        _ => Err("Invalid proxy item format: expected URL string or object".to_string()),
    }
}

/// Expands a JSON proxy payload (`string` or `object` supporting `url` or structured 4-field input)
/// into 1 or more validated [`UpstreamProxy`] items. Range expansion defaults to enabled and can
/// be disabled via `"expand_range": false`.
pub fn expand_proxy_input_items(val: &Value) -> Result<Vec<UpstreamProxy>, String> {
    expand_proxy_input_internal(val, true)
}

/// Expands a JSON proxy payload for live range checking without requiring commercial credentials
/// when doing DNS/TCP reachability checks.
pub fn expand_proxy_input_for_check(val: &Value) -> Result<Vec<UpstreamProxy>, String> {
    expand_proxy_input_internal(val, false)
}
