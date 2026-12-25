//! Proxy Identity Normalization and Epoch Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use crate::domain::{
    extract_inline_session_token_from_id, UpstreamProxy, DEFAULT_UNHEALTHY_FAILURE_THRESHOLD,
    LOOPBACK_BRIDGE_FAILURE_THRESHOLD,
};

pub(super) const UNHEALTHY_FAILURE_THRESHOLD: u32 = DEFAULT_UNHEALTHY_FAILURE_THRESHOLD;
/// Lower consecutive-failure threshold for local bridge listeners (`127.0.0.1`, `::1`, `localhost`)
/// so dead Mihomo/Gost per-node ports trip fast without burning multi-worker retry budgets.
pub(super) const LOOPBACK_UNHEALTHY_FAILURE_THRESHOLD: u32 = LOOPBACK_BRIDGE_FAILURE_THRESHOLD;
/// Global circuit-breaker cooldown (seconds) applied when a loopback bridge port hits 2 failures.
pub(super) const LOOPBACK_CIRCUIT_BREAKER_COOLDOWN_SECS: u64 = 180;
/// Cooldown duration (seconds) to cache HTTP 407 auth/quota failures and avoid redialing dead proxies.
pub(super) const AUTH_407_QUARANTINE_TTL_SECS: u64 = 300;
/// Cooldown duration (seconds) after HTTP 429/403 rate-limit or anti-bot rejection.
pub(super) const RATE_LIMIT_COOLDOWN_TTL_SECS: u64 = 60;
/// Prefix pushed into `ProxySelectionQuery::exclude_ids` when an upstream proxy's own TCP/DNS
/// ingress `host:port` is unreachable, preventing single-gateway session rotation from retrying
/// fresh sticky tokens against a dead TCP listener.
pub(crate) const DEAD_INGRESS_EXCLUDE_PREFIX: &str = "dead_ingress:";

pub(crate) fn format_dead_ingress_exclusion(host: &str, port: u16) -> String {
    format!("{DEAD_INGRESS_EXCLUDE_PREFIX}{}:{port}", host.trim())
}

pub(crate) fn is_proxy_ingress_excluded(proxy: &UpstreamProxy, exclude_ids: &[String]) -> bool {
    exclude_ids.iter().any(|ex| {
        let Some(rest) = ex.trim().strip_prefix(DEAD_INGRESS_EXCLUDE_PREFIX) else {
            return false;
        };
        let Some((host, port_str)) = rest.rsplit_once(':') else {
            return false;
        };
        port_str
            .parse::<u16>()
            .is_ok_and(|p| proxy.port == p && proxy.host.eq_ignore_ascii_case(host.trim()))
    })
}

pub(super) fn is_healthy_or_half_open(proxy: &UpstreamProxy, now_secs: u64) -> bool {
    proxy.is_healthy_or_half_open(now_secs)
}

pub(crate) fn is_loopback_proxy_id(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.starts_with('[') {
        return trimmed.split_once("]:").is_some_and(|(h, _)| {
            h.trim_start_matches('[')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
    }
    if trimmed.starts_with("::1:") {
        return true;
    }
    trimmed.split_once(':').is_some_and(|(host, _)| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

pub(super) fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Returns true if `proxy` refers to the same underlying upstream account as `candidate_id`,
/// even when `candidate_id` has dynamic country (`-cc-jp`, `-country-US`) or sticky (`-sessid-...`)
/// suffixes appended, or when `candidate_id` is a `dead_ingress:<host>:<port>` endpoint marker.
pub(crate) fn same_proxy_identity(proxy: &UpstreamProxy, candidate_id: &str) -> bool {
    let trimmed = candidate_id.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(DEAD_INGRESS_EXCLUDE_PREFIX) {
        let Some((host, port_str)) = rest.rsplit_once(':') else {
            return false;
        };
        return port_str
            .parse::<u16>()
            .is_ok_and(|p| proxy.port == p && proxy.host.eq_ignore_ascii_case(host.trim()));
    }
    if proxy.id.eq_ignore_ascii_case(trimmed) {
        return true;
    }
    let mut parts = trimmed.splitn(3, ':');
    let Some(host) = parts.next() else {
        return false;
    };
    let Some(port) = parts.next().and_then(|p| p.parse::<u16>().ok()) else {
        return false;
    };
    if !proxy.host.eq_ignore_ascii_case(host) || proxy.port != port {
        return false;
    }
    match (parts.next(), proxy.auth.as_ref()) {
        (Some(cand_user), Some(auth)) => strip_dynamic_username_suffixes(cand_user)
            .eq_ignore_ascii_case(strip_dynamic_username_suffixes(&auth.username)),
        (None, None) => true,
        _ => false,
    }
}

/// Returns `true` when `base_proxy` is a rotating residential session gateway and `candidate_id`
/// represents a specific materialized sticky session instance (`-session-<tok>-`, `-sessid-<tok>-`,
/// `_sid.<tok>`) distinct from `base_proxy`'s default template token.
///
/// Prevents a single dirty/congested sticky residential exit session from poisoning or locking out
/// the entire rotating residential gateway across other sessions and countries.
pub(crate) fn is_distinct_sticky_session_instance(
    base_proxy: &UpstreamProxy,
    candidate_id: &str,
) -> bool {
    let trimmed = candidate_id.trim();
    if !base_proxy.supports_session_token_rotation() || base_proxy.id.eq_ignore_ascii_case(trimmed)
    {
        return false;
    }
    if !same_proxy_identity(base_proxy, trimmed) {
        return false;
    }
    let Some(cand_tok) = extract_inline_session_token_from_id(trimmed) else {
        return false;
    };
    let base_tok = base_proxy
        .auth
        .as_ref()
        .and_then(|a| extract_inline_session_token_from_id(&a.username))
        .or_else(|| extract_inline_session_token_from_id(&base_proxy.id));
    base_tok.is_none_or(|bt| !bt.eq_ignore_ascii_case(cand_tok))
}

fn strip_dynamic_username_suffixes(username: &str) -> &str {
    let lower = username.to_ascii_lowercase();
    let mut cut = username.len();
    for marker in [
        "-sessid-",
        "-session-",
        "_session_",
        "~session-",
        "-sess-",
        "-ttl-",
        "-cc-",
        "_cc_",
        "-country-",
        "_country-",
        "-zone-",
        "_cr.",
        "_sid.",
        "-sid-",
        "_ttl.",
    ] {
        if let Some(pos) = lower.find(marker) {
            if pos < cut {
                cut = pos;
            }
        }
    }
    &username[..cut]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_same_proxy_identity_matches_session_and_ttl_suffixes() {
        let template = UpstreamProxy::parse(
            "socks5://resi.eco_4a51f9c944-session-{session}-ttl-300:secret@gw-us.bifrostnetwork.cc:9521",
            Some("Bifrost"),
            Some("JP"),
            None,
        )
        .expect("parse template");
        assert!(same_proxy_identity(
            &template,
            "gw-us.bifrostnetwork.cc:9521:resi.eco_4a51f9c944-session-37c046540ec6-ttl-300"
        ));
        assert!(same_proxy_identity(
            &template,
            &format_dead_ingress_exclusion("gw-us.bifrostnetwork.cc", 9521)
        ));
        assert!(is_proxy_ingress_excluded(
            &template,
            &[format_dead_ingress_exclusion(
                "gw-us.bifrostnetwork.cc",
                9521
            )]
        ));
        assert!(!is_proxy_ingress_excluded(
            &template,
            &[format_dead_ingress_exclusion(
                "gw-eu.bifrostnetwork.cc",
                9521
            )]
        ));
        assert!(is_distinct_sticky_session_instance(
            &template,
            "gw-us.bifrostnetwork.cc:9521:resi.eco_4a51f9c944-session-37c046540ec6-ttl-300"
        ));
        assert!(!same_proxy_identity(
            &template,
            "gw-us.bifrostnetwork.cc:9521:other_account-session-37c046540ec6-ttl-300"
        ));

        let di = UpstreamProxy::parse(
            "http://di_user:secret@gw.dataimpulse.com:823",
            Some("DataImpulse"),
            Some("US"),
            None,
        )
        .expect("parse dataimpulse");
        assert!(same_proxy_identity(
            &di,
            "gw.dataimpulse.com:823:di_user_cr.us_sid.deadbeef_ttl.10m"
        ));
        assert!(is_distinct_sticky_session_instance(
            &di,
            "gw.dataimpulse.com:823:di_user_cr.us_sid.deadbeef_ttl.10m"
        ));
    }
}
