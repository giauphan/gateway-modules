//! SOCKS5 Upstream Probe & Automatic Port-80 -> HTTPS Port-443 Fallback (`proxy_server::probe_socks5`).
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server`).
//! Many Mihomo / Clash Meta (Hysteria2 / VLESS / QUIC) exit nodes accept local `127.0.0.1:279xx`
//! SOCKS5 handshakes immediately (`0x00`) and then drop or blackhole outbound plaintext HTTP `:80`
//! streams (`0` bytes EOF or packet DROP timeout), even though HTTPS `:443` traffic succeeds in
//! `< 500ms`. Conversely, when the remote airport exit node behind a local SOCKS5 bridge is dead
//! (e.g. Hysteria2 `404` auth failure), local SOCKS5 `0x00` still succeeds while both `:80` and
//! `:443` close or time out with `0` bytes.
//!
//! This adapter:
//! 1. Measures per-attempt socket deadlines independently (`step_started`) so a port-`:80` timeout
//!    never double-subtracts `overall_started.elapsed()` from the HTTPS `:443` fallback budget.
//! 2. Caps the initial port-`:80` budget to `<= 1.6s` (`timeout / 3`) when HTTPS `:443` fallback
//!    applies, reserving `>= 65%` of the probe timeout for TLS `:443` verification.
//! 3. Reports clear remote-exit-node diagnostics instead of misleading HTTP parser or `EAGAIN`
//!    (`os error 11`) errors when a SOCKS5 tunnel closes or times out with `0` upstream bytes.

use super::probe::{
    connect_proxy_with_timeout, make_result_base, send_tunneled_http_get, ProbeTarget,
    ProxyProbeResult, MIN_PROBE_TIMEOUT_MS,
};
use super::upstream_stream::UpstreamStream;
use super::utils::perform_socks5_connect_detailed;
use crate::domain::UpstreamProxy;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Socks5StepFailureKind {
    ProxyTcpConnectFailed,
    AuthRejected,
    TunnelOrHttpFailed,
}

pub fn clarify_socks5_zero_byte_error(proxy: &UpstreamProxy, err: &str) -> Option<String> {
    let is_loopback = proxy.is_loopback_host();
    if err.contains("Empty or malformed HTTP response over SOCKS5 proxy") {
        if err.contains("timed out") {
            return Some(if is_loopback {
                "Upstream exit node behind local SOCKS5 bridge timed out with 0 bytes (remote node unreachable or dead)".to_string()
            } else {
                "SOCKS5 proxy tunnel timed out with 0 bytes from target (upstream exit unreachable)"
                    .to_string()
            });
        }
        if err.contains("0 bytes") || err.contains("connection reset") || err.contains("read error")
        {
            return Some(if is_loopback {
                "Upstream exit node behind local SOCKS5 bridge closed stream with 0 bytes (remote node unreachable or auth failed)".to_string()
            } else {
                "SOCKS5 proxy closed tunnel with 0 bytes before HTTP response".to_string()
            });
        }
    }
    if err.starts_with("TLS handshake over SOCKS5 tunnel failed:") {
        let low = err.to_ascii_lowercase();
        let is_timeout = low.contains("timed out")
            || low.contains("would block")
            || low.contains("temporarily unavailable")
            || low.contains("os error 11");
        if is_timeout {
            return Some(if is_loopback {
                "Upstream exit node behind local SOCKS5 bridge timed out during TLS handshake (remote node unreachable or dead)".to_string()
            } else {
                format!("{err} (upstream exit timed out during TLS handshake)")
            });
        }
        if low.contains("end of file")
            || low.contains("eof")
            || low.contains("connection reset")
            || low.contains("broken pipe")
        {
            return Some(if is_loopback {
                "Upstream exit node behind local SOCKS5 bridge closed TLS handshake with 0 bytes (remote node dead or auth failed)".to_string()
            } else {
                format!("{err} (upstream exit dropped TLS handshake)")
            });
        }
    }
    None
}

fn probe_via_socks5_single_target(
    proxy: &UpstreamProxy,
    target: &ProbeTarget<'_>,
    attempt_timeout: Duration,
    overall_started: Instant,
) -> (ProxyProbeResult, Option<Socks5StepFailureKind>) {
    let step_started = Instant::now();
    let mut res = make_result_base(proxy, target.url, overall_started);
    let stream = match connect_proxy_with_timeout(proxy, attempt_timeout) {
        Ok(s) => s,
        Err(e) => {
            res.latency_ms =
                u64::try_from(overall_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            res.error = Some(e);
            return (res, Some(Socks5StepFailureKind::ProxyTcpConnectFailed));
        }
    };

    let handshake_budget = attempt_timeout
        .saturating_sub(step_started.elapsed())
        .max(Duration::from_millis(MIN_PROBE_TIMEOUT_MS));
    let _ = stream.set_read_timeout(Some(handshake_budget));
    let _ = stream.set_write_timeout(Some(handshake_budget));

    let tunneled = match perform_socks5_connect_detailed(
        stream,
        target.host,
        target.port,
        proxy.auth.as_ref(),
    ) {
        Ok(t) => t,
        Err((is_auth_err, msg)) => {
            res.latency_ms =
                u64::try_from(overall_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            res.auth_error = is_auth_err;
            res.error = Some(msg);
            let kind = if is_auth_err {
                Socks5StepFailureKind::AuthRejected
            } else {
                Socks5StepFailureKind::TunnelOrHttpFailed
            };
            return (res, Some(kind));
        }
    };

    let _ = tunneled.set_nonblocking(false);
    let io_budget = attempt_timeout
        .saturating_sub(step_started.elapsed())
        .max(Duration::from_millis(MIN_PROBE_TIMEOUT_MS));
    let _ = tunneled.set_read_timeout(Some(io_budget));
    let _ = tunneled.set_write_timeout(Some(io_budget));

    let mut tunnel_stream = if target.is_https {
        match UpstreamStream::connect_tls(tunneled, target.host) {
            Ok(tls) => tls,
            Err(e) => {
                res.latency_ms =
                    u64::try_from(overall_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let raw_err = format!("TLS handshake over SOCKS5 tunnel failed: {e}");
                res.error =
                    Some(clarify_socks5_zero_byte_error(proxy, &raw_err).unwrap_or(raw_err));
                return (res, Some(Socks5StepFailureKind::TunnelOrHttpFailed));
            }
        }
    } else {
        UpstreamStream::Plain(tunneled)
    };

    let mut http_res = send_tunneled_http_get(
        &mut tunnel_stream,
        proxy,
        target,
        overall_started,
        "SOCKS5 proxy",
    );
    if !http_res.ok && http_res.http_status.is_none() {
        if let Some(clarified) = http_res
            .error
            .as_deref()
            .and_then(|e| clarify_socks5_zero_byte_error(proxy, e))
        {
            http_res.error = Some(clarified);
        }
    }
    let fail_kind = (!http_res.ok).then_some(Socks5StepFailureKind::TunnelOrHttpFailed);
    (http_res, fail_kind)
}

fn supports_socks5_https_port443_fallback(target: &ProbeTarget<'_>) -> bool {
    let clean_host = target.host.trim().trim_matches(['[', ']']);
    !target.is_https
        && target.port == 80
        && !clean_host.is_empty()
        && clean_host.parse::<IpAddr>().is_err()
}

pub(super) fn probe_via_socks5_proxy(
    proxy: &UpstreamProxy,
    target: &ProbeTarget<'_>,
    timeout: Duration,
    overall_started: Instant,
) -> ProxyProbeResult {
    let can_fallback_https = supports_socks5_https_port443_fallback(target);
    let first_budget = if can_fallback_https && timeout >= Duration::from_millis(1_800) {
        (timeout / 3).clamp(Duration::from_millis(750), Duration::from_millis(1_600))
    } else {
        timeout
    };

    let (first_res, fail_kind) =
        probe_via_socks5_single_target(proxy, target, first_budget, overall_started);
    if first_res.ok
        || first_res.auth_error
        || first_res.http_status.is_some()
        || !can_fallback_https
        || fail_kind != Some(Socks5StepFailureKind::TunnelOrHttpFailed)
    {
        return first_res;
    }

    let elapsed = overall_started.elapsed();
    if elapsed >= timeout {
        return first_res;
    }
    let https_budget = timeout
        .saturating_sub(elapsed)
        .max(Duration::from_millis(MIN_PROBE_TIMEOUT_MS));
    let https_url = format!("https://{}{}", target.host, target.path_and_query);
    let https_target = ProbeTarget {
        url: &https_url,
        is_https: true,
        host: target.host,
        port: 443,
        path_and_query: target.path_and_query,
    };

    let (mut https_res, _) =
        probe_via_socks5_single_target(proxy, &https_target, https_budget, overall_started);
    if https_res.ok || https_res.auth_error || https_res.http_status.is_some() {
        return https_res;
    }

    // Both plain-HTTP :80 and HTTPS :443 failed over SOCKS5: report the :443 diagnostic (restoring
    // the caller's original target_url metadata) so dead exit nodes surface clearly.
    https_res.target_url = target.url.to_string();
    https_res
}
