//! Proxy Identity Normalization and Epoch Helpers.
//!
//! Clean Architecture: Application Layer Submodule (`proxy_pool`).

use crate::domain::UpstreamProxy;

pub(super) const UNHEALTHY_FAILURE_THRESHOLD: u32 = 3;
/// Lower consecutive-failure threshold for local bridge listeners (`127.0.0.1`, `::1`, `localhost`)
/// so dead Mihomo/Gost per-node ports trip fast without burning multi-worker retry budgets.
pub(super) const LOOPBACK_UNHEALTHY_FAILURE_THRESHOLD: u32 = 2;
/// Global circuit-breaker cooldown (seconds) applied when a loopback bridge port hits 2 failures.
pub(super) const LOOPBACK_CIRCUIT_BREAKER_COOLDOWN_SECS: u64 = 180;
/// Cooldown duration (seconds) to cache HTTP 407 auth/quota failures and avoid redialing dead proxies.
pub(super) const AUTH_407_QUARANTINE_TTL_SECS: u64 = 300;
/// Cooldown duration (seconds) after HTTP 429/403 rate-limit or anti-bot rejection.
pub(super) const RATE_LIMIT_COOLDOWN_TTL_SECS: u64 = 60;

pub(super) fn effective_unhealthy_threshold(proxy: &UpstreamProxy) -> u32 {
    if proxy.is_loopback_host() {
        LOOPBACK_UNHEALTHY_FAILURE_THRESHOLD
    } else {
        UNHEALTHY_FAILURE_THRESHOLD
    }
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

/// Returns true if `proxy` refers to the same underlying upstream account as `candidate_id`,
/// even when `candidate_id` has dynamic country (`-cc-jp`, `-country-US`) or sticky (`-sessid-...`)
/// suffixes appended.
pub(crate) fn same_proxy_identity(proxy: &UpstreamProxy, candidate_id: &str) -> bool {
    let trimmed = candidate_id.trim();
    if trimmed.is_empty() {
        return false;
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
    }
}
