//! Proxy Lease, Health Reporting, Strategy, and Module Proxy Connection Handlers.
//!
//! Clean Architecture: Interface Adapters.

use super::proxy_pool::extract_or_infer_provider_from_json;
use crate::domain::{
    extract_country_query_from_json, extract_exclude_countries_from_json,
    normalize_optional_country_list, normalize_optional_region_filter, ProxyRotationStrategy,
    ProxySelectionQuery, UpstreamProxy,
};
use crate::ports::ProxyPoolManagementPort;
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::ProxyGuardService;
use serde_json::{json, Value};

pub use super::proxy_report::handle_report_proxy;

/// POST /proxies/strategy
pub fn handle_set_strategy(body: &Value, service: &ProxyGuardService) -> Value {
    let strat_str =
        match body.get("strategy").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return make_error_resp(
                400,
                "Missing 'strategy' field (round_robin, random, sticky_session, lowest_failures, dynamic_clean)",
            ),
        };

    let strat = match ProxyRotationStrategy::parse(strat_str) {
        Some(s) => s,
        None => return make_error_resp(400, "Unknown rotation strategy"),
    };

    match service.set_strategy(strat) {
        Ok(_) => make_json_resp(
            200,
            json!({
                "status": "ok",
                "message": format!("Strategy updated to {:?}", strat)
            }),
        ),
        Err(e) => make_error_resp(500, &e),
    }
}

/// POST /proxies/restore-all
/// Clears 407 quarantine and resets failure counts across all registered proxies.
pub fn handle_restore_all_proxies(service: &ProxyGuardService) -> Value {
    match service.restore_unhealthy_proxies() {
        Ok(restored) => make_json_resp(
            200,
            json!({
                "status": "ok",
                "restored_count": restored,
                "message": if restored > 0 {
                    format!("Restored {restored} unhealthy/quarantined proxy record(s)")
                } else {
                    "All proxies are already healthy".to_string()
                }
            }),
        ),
        Err(e) => make_error_resp(500, &e),
    }
}

pub(crate) fn extract_hostname(raw_host: &str) -> Option<&str> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        &trimmed[..=end]
    } else {
        trimmed.split_once(':').map(|(h, _)| h).unwrap_or(trimmed)
    };
    if host.is_empty() || host.contains(['/', ' ', '\t', '@']) {
        return None;
    }
    Some(host)
}

pub(crate) fn resolve_module_proxy_endpoint(
    request_host: Option<&str>,
    listener_port: u16,
    detected_public_ip: Option<&str>,
    behind_cloudflare: bool,
) -> (String, u16, String) {
    let fallback_port = if listener_port > 0 {
        listener_port
    } else {
        3128
    };
    if let Ok(explicit_url) = std::env::var("PROXY_GUARD_INTERCEPTOR_URL") {
        let trimmed = explicit_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return normalize_interceptor_url(trimmed, fallback_port);
        }
    }
    let env_host = std::env::var("PROXY_GUARD_PUBLIC_HOST")
        .ok()
        .and_then(|s| extract_hostname(&s).map(str::to_string));
    let direct_req_host = if behind_cloudflare {
        None
    } else {
        request_host.and_then(extract_hostname).map(str::to_string)
    };
    let detected = detected_public_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let host = env_host
        .or(direct_req_host)
        .or(detected)
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let server = format!("http://{host}:{fallback_port}");
    (host, fallback_port, server)
}

pub(crate) fn apply_server_protocol(query_val: &Value, raw_server: String) -> String {
    let is_socks5 = query_val
        .get("protocol")
        .and_then(|v| v.as_str())
        .is_some_and(|p| {
            let t = p.trim();
            t.eq_ignore_ascii_case("socks5") || t.eq_ignore_ascii_case("socks5h")
        });
    if is_socks5 {
        let rest = raw_server
            .split_once("://")
            .map_or(raw_server.as_str(), |(_, r)| r);
        format!("socks5://{rest}")
    } else {
        raw_server
    }
}

pub(super) fn resolve_interceptor_server(
    query_val: &Value,
    listener_port: u16,
    detected_public_ip: Option<&str>,
) -> String {
    let req_host = query_val.get("request_host").and_then(|v| v.as_str());
    let behind_cf = query_val
        .get("behind_cloudflare")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let raw =
        resolve_module_proxy_endpoint(req_host, listener_port, detected_public_ip, behind_cf).2;
    apply_server_protocol(query_val, raw)
}

fn parse_server_host_port_parts(server: &str, fallback_port: u16) -> (String, u16, bool) {
    let rest = server
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(server)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(server);
    let authority = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
    if authority.starts_with('[') {
        if let Some((h, after)) = authority.split_once(']') {
            if let Some(port) = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
            {
                return (format!("{h}]"), port, true);
            }
            return (format!("{h}]"), fallback_port, false);
        }
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                if port > 0 {
                    return (h.to_string(), port, true);
                }
            }
        }
    }
    (authority.to_string(), fallback_port, false)
}

fn parse_server_host_port(server: &str, fallback_port: u16) -> (String, u16) {
    let (h, p, _) = parse_server_host_port_parts(server, fallback_port);
    (h, p)
}

fn normalize_interceptor_url(trimmed: &str, fallback_port: u16) -> (String, u16, String) {
    let (h, p, has_explicit_port) = parse_server_host_port_parts(trimmed, fallback_port);
    if has_explicit_port {
        return (h, p, trimmed.to_string());
    }
    let (scheme, after_scheme) = match trimmed.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("http", trimmed),
    };
    let split_idx = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (auth, suffix) = after_scheme.split_at(split_idx);
    let normalized = format!("{scheme}://{auth}:{p}{suffix}");
    (h, p, normalized)
}

/// Forces `http://` scheme on an interceptor URL for Playwright / Camoufox HTTP→SOCKS5 bridging
/// (Playwright & Firefox/Camoufox reject authenticated `socks5://` proxy URLs).
pub(crate) fn force_http_bridge_scheme(server: &str) -> String {
    if let Some((_, rest)) = server.split_once("://") {
        format!("http://{rest}")
    } else {
        format!("http://{server}")
    }
}

pub(crate) fn parse_bool_flag(val: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .find_map(|k| val.get(*k))
        .and_then(|v| {
            v.as_bool().or_else(|| {
                v.as_str().map(|s| {
                    matches!(
                        s.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                })
            })
        })
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn format_module_proxy_account_with_region(
    pool: Option<&str>,
    country: Option<&str>,
    region: Option<&str>,
    session: Option<&str>,
    provider: Option<&str>,
    round_robin: bool,
    dynamic_clean: bool,
    preferred_id: Option<&str>,
) -> String {
    let pool_str = pool.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("");
    let norm_ccs = normalize_optional_country_list(country);
    let norm_cc = (!norm_ccs.is_empty()).then(|| norm_ccs.join(","));
    let norm_reg = if norm_cc.is_none() {
        normalize_optional_region_filter(region)
    } else {
        None
    };
    let loc_owned = norm_cc
        .or_else(|| norm_reg.map(|r| format!("region-{r}")))
        .unwrap_or_default();
    let loc_str = loc_owned.as_str();
    let sess_str = session
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let prov_opt = provider.map(str::trim).filter(|s| !s.is_empty());
    let has_scope = !pool_str.is_empty() || !loc_str.is_empty() || !sess_str.is_empty();

    if round_robin {
        return match (prov_opt, has_scope) {
            (Some(prov), _) => format!("{pool_str}~{loc_str}~{sess_str}~{prov}~rr"),
            (None, true) => format!("{pool_str}~{loc_str}~{sess_str}~rr"),
            (None, false) => "rr".to_string(),
        };
    }
    if dynamic_clean {
        return match (prov_opt, has_scope) {
            (Some(prov), _) => format!("{pool_str}~{loc_str}~{sess_str}~{prov}~clean"),
            (None, true) => format!("{pool_str}~{loc_str}~{sess_str}~clean"),
            (None, false) => "clean".to_string(),
        };
    }
    if !has_scope {
        if let Some(pid) = preferred_id.map(str::trim).filter(|s| !s.is_empty()) {
            return match prov_opt {
                Some(prov) => format!("id-{pid}~prov-{}", prov.to_ascii_lowercase()),
                None => format!("id-{pid}"),
            };
        }
    }
    if let Some(prov) = prov_opt {
        return format!("{pool_str}~{loc_str}~{sess_str}~{prov}");
    }
    if has_scope {
        return format!("{pool_str}~{loc_str}~{sess_str}");
    }
    "auto".to_string()
}

pub(crate) fn build_module_proxy_credentials(
    proxy: &UpstreamProxy,
    query: &ProxySelectionQuery,
) -> (String, &'static str) {
    let req_cc = query.effective_target_country();
    let req_reg = query.normalized_region();
    let excl = query.normalized_excluded_countries();
    let excl_suffix = if excl.is_empty() {
        String::new()
    } else {
        format!("~excl-{}", excl.join(","))
    };
    let cc_for_session = if proxy.is_region_only() {
        None
    } else {
        proxy.country.as_deref().or(req_cc.as_deref())
    };
    let reg_for_session = if cc_for_session.is_none() {
        req_reg.as_deref().or_else(|| {
            proxy
                .is_region_only()
                .then(|| proxy.effective_region())
                .flatten()
        })
    } else {
        None
    };

    let effective_proxy_pool: Option<&str> = if proxy.is_subscription_bridge_resi() {
        Some("bridge_resi")
    } else {
        proxy.pool_name.as_deref().or(query.pool.as_deref())
    };

    if query.round_robin {
        let pool_opt = if query.session_id.is_some() {
            effective_proxy_pool
        } else if query
            .pool
            .as_deref()
            .is_some_and(crate::domain::is_bridge_resi_pool)
        {
            Some("bridge_resi")
        } else {
            query.pool.as_deref()
        };
        let cc_opt = if query.session_id.is_some() {
            cc_for_session
        } else {
            req_cc.as_deref()
        };
        let reg_opt = if query.session_id.is_some() {
            reg_for_session
        } else {
            req_reg.as_deref()
        };
        let mut account = format_module_proxy_account_with_region(
            pool_opt,
            cc_opt,
            reg_opt,
            query.session_id.as_deref(),
            query.provider.as_deref(),
            true,
            false,
            None,
        );
        account.push_str(&excl_suffix);
        return (account, "x");
    }
    if let Some(ref session) = query.session_id {
        let mut account = format_module_proxy_account_with_region(
            effective_proxy_pool,
            cc_for_session,
            reg_for_session,
            Some(session.as_str()),
            query.provider.as_deref(),
            false,
            query.dynamic_clean,
            None,
        );
        account.push_str(&excl_suffix);
        return (account, "x");
    }
    let preserve_bridge_scope = proxy.is_subscription_bridge_resi()
        || query
            .pool
            .as_deref()
            .is_some_and(crate::domain::is_bridge_resi_pool);
    let mut stateless_id = format!("id-{}", proxy.id);
    if preserve_bridge_scope {
        stateless_id.push_str("~pool-bridge_resi");
        if let Some(cc) = cc_for_session {
            stateless_id.push_str("~cc-");
            stateless_id.push_str(&cc.to_ascii_uppercase());
        }
    }
    if let Some(prov) = query
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        stateless_id.push_str("~prov-");
        stateless_id.push_str(&prov.to_ascii_lowercase());
    }
    stateless_id.push_str(&excl_suffix);
    (stateless_id, "x")
}

fn percent_encode_userinfo(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

fn build_authenticated_proxy_url(server: &str, username: &str, password: &str) -> String {
    let encoded_user = percent_encode_userinfo(username);
    let encoded_pass = percent_encode_userinfo(password);
    if let Some((scheme, rest)) = server.split_once("://") {
        format!("{scheme}://{encoded_user}:{encoded_pass}@{rest}")
    } else {
        format!("http://{encoded_user}:{encoded_pass}@{server}")
    }
}

pub fn build_module_proxy_json(
    server: &str,
    listener_port: u16,
    account: &str,
    password: &str,
    password_required: bool,
) -> Value {
    let fallback_port = if listener_port > 0 {
        listener_port
    } else {
        3128
    };
    let (host, port) = parse_server_host_port(server, fallback_port);
    let is_socks5 = server.starts_with("socks5://") || server.starts_with("socks5h://");
    let protocol = if is_socks5 { "socks5" } else { "http" };
    let http_server = force_http_bridge_scheme(server);
    let http_authed_url = build_authenticated_proxy_url(&http_server, account, password);
    let authed_url = if is_socks5 {
        build_authenticated_proxy_url(server, account, password)
    } else {
        http_authed_url.clone()
    };
    let local_url =
        build_authenticated_proxy_url(&format!("{protocol}://127.0.0.1:{port}"), account, password);
    let socks5_url =
        build_authenticated_proxy_url(&format!("socks5://{host}:{port}"), account, password);
    let ssh_tunnel = format!("ssh -N -L {port}:127.0.0.1:{port} ubuntu@{host}");
    json!({
        "enabled": listener_port > 0,
        "protocol": protocol,
        "server_address": host,
        "host": host,
        "port": port,
        "account": account,
        "username": account,
        "password": password,
        "password_required": password_required,
        "server": server,
        "http_proxy": http_authed_url,
        "https_proxy": http_authed_url,
        "socks5_proxy": socks5_url,
        "url": authed_url,
        "local_url": local_url,
        "ssh_tunnel": ssh_tunnel,
        "playwright_config": {
            "server": server,
            "username": account,
            "password": password
        }
    })
}

/// GET /module-proxy
pub fn handle_get_module_proxy(query_val: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let listener_port = service.get_proxy_listener_port();
    let behind_cf = query_val
        .get("behind_cloudflare")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let detected_ip = service.get_detected_public_ip();
    let server = resolve_interceptor_server(query_val, listener_port, detected_ip.as_deref());

    let pool = query_val
        .get("pool")
        .or_else(|| query_val.get("pool_name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_country = extract_country_query_from_json(query_val);
    let country_list = normalize_optional_country_list(raw_country.as_deref());
    let country = (!country_list.is_empty()).then(|| country_list.join(","));
    let exclude_countries = extract_exclude_countries_from_json(query_val);
    let region = normalize_optional_region_filter(query_val.get("region").and_then(|v| v.as_str()));
    let session = query_val
        .get("session_id")
        .or_else(|| query_val.get("session"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (provider, provider_inferred) = extract_or_infer_provider_from_json(query_val);
    let preferred_id = query_val
        .get("preferred_id")
        .or_else(|| query_val.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let round_robin = parse_bool_flag(query_val, &["round_robin", "round_robin_proxy"]);
    let dynamic_clean = parse_bool_flag(query_val, &["dynamic_clean", "clean_balance"]);

    let mut account = format_module_proxy_account_with_region(
        pool,
        country.as_deref(),
        region.as_deref(),
        session,
        provider.as_deref(),
        round_robin,
        dynamic_clean,
        preferred_id,
    );
    if !exclude_countries.is_empty() {
        account.push_str(&format!("~excl-{}", exclude_countries.join(",")));
    }

    let password_required = service.get_proxy_auth_password().is_some();
    let module_pw = if password_required {
        "<PROXY_PASSWORD>"
    } else {
        "x"
    };
    let mut payload = json!({
        "status": "ok",
        "interceptor_server": server,
        "behind_cloudflare": behind_cf,
        "provider_applied": provider,
        "provider_inferred": provider_inferred,
        "module_proxy": build_module_proxy_json(
            &server,
            listener_port,
            &account,
            module_pw,
            password_required,
        )
    });
    if behind_cf {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "cloudflare_note".to_string(),
                Value::String(
                    "Gateway hostname is behind Cloudflare CDN, which drops port 3128. Connect using the direct origin IP (with TCP 3128 open in firewall), SSH tunnel (ssh_tunnel), or 127.0.0.1 on the gateway host.".to_string(),
                ),
            );
        }
    }
    make_json_resp(200, payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_interceptor_url_appends_missing_port() {
        let (h, p, server) = normalize_interceptor_url("http://proxy.example", 3128);
        assert_eq!(h, "proxy.example");
        assert_eq!(p, 3128);
        assert_eq!(server, "http://proxy.example:3128");

        let (h2, p2, server2) = normalize_interceptor_url("https://gw.example:8443/path", 3128);
        assert_eq!(h2, "gw.example");
        assert_eq!(p2, 8443);
        assert_eq!(server2, "https://gw.example:8443/path");
    }

    #[test]
    fn test_build_authenticated_proxy_url_encodes_userinfo() {
        let url =
            build_authenticated_proxy_url("http://127.0.0.1:3128", "pool~US:a@b", "p@ss:w/rd#1");
        let expected = format!(
            "{}://{}:{}@127.0.0.1:3128",
            "http", "pool~US%3Aa%40b", "p%40ss%3Aw%2Frd%231"
        );
        assert_eq!(url, expected);
    }

    #[test]
    fn test_resolve_module_proxy_endpoint_uses_loopback_fallback() {
        let (host, port, server) = resolve_module_proxy_endpoint(None, 3128, None, false);
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 3128);
        assert_eq!(server, "http://127.0.0.1:3128");
    }

    #[test]
    fn test_format_module_proxy_account_with_region() {
        let acc = format_module_proxy_account_with_region(
            Some("residential"),
            None,
            Some("na1"),
            Some("worker1"),
            Some("muse"),
            true,
            false,
            None,
        );
        assert_eq!(acc, "residential~region-NA~worker1~muse~rr");

        let acc_bare = format_module_proxy_account_with_region(
            None,
            None,
            Some("EU"),
            None,
            None,
            false,
            false,
            None,
        );
        assert_eq!(acc_bare, "~region-EU~");

        let acc_id_prov = format_module_proxy_account_with_region(
            None,
            None,
            None,
            None,
            Some("Muse"),
            false,
            false,
            Some("gw-us.bifrostnetwork.cc:9521:resi"),
        );
        assert_eq!(
            acc_id_prov,
            "id-gw-us.bifrostnetwork.cc:9521:resi~prov-muse"
        );
    }
}
