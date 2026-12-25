//! HTTPS CONNECT Upstream Dialing and Multi-Hop Failover.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`proxy_server`).
//! Evaluates Proxy Guard routing rules and establishes upstream HTTP/HTTPS/SOCKS5 or direct
//! tunnels with multi-hop failover, 1-hop dead-ingress eviction, fast-cut residential
//! congestion rotation, and concurrency slot guarding.

#[cfg(test)]
pub(super) use super::tunnel_handshake::perform_connect_handshake;
pub(super) use super::tunnel_handshake::{
    record_connect_failure, try_dial_connect_proxy, ConnectError,
};
use super::upstream_stream::UpstreamStream;
use super::utils::try_connect_target_socket;
use super::ProxySlotGuard;
use crate::domain::{
    is_explicit_non_resi_pool, is_residential_pool_or_tag, is_shared_captcha_host,
    is_static_or_unmetered_pool, resolve_effective_target_provider, resolve_route_pool_target,
    CleanProxyTier, ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, RuleAction,
    UpstreamProxy,
};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::proxy_pool::format_dead_ingress_exclusion;
use crate::service::{current_utc_time_str, ProxyGuardService};

const MAX_CONNECT_FAILOVER_ATTEMPTS: usize = 5;

pub(super) struct EstablishedTunnel<'a> {
    pub upstream: UpstreamStream,
    pub leftover: Vec<u8>,
    pub pool_label: String,
    pub host_port: String,
    pub is_residential: bool,
    pub can_rotate_resi: bool,
    pub defer_loopback_health: bool,
    pub base_proxy_id: Option<String>,
    pub selected_proxy_id: Option<String>,
    pub dial_rtt_ms: u64,
    pub allow_heavy: bool,
    pub session_id: Option<String>,
    pub client_ip: Option<String>,
    pub caller_provider: Option<String>,
    _slot_guard: Option<ProxySlotGuard<'a>>,
}

struct ConnectDialOutcome<'a> {
    stream: UpstreamStream,
    leftover: Vec<u8>,
    is_resi: bool,
    can_rotate_resi: bool,
    defer_loopback_health: bool,
    base_proxy_id: Option<String>,
    dial_rtt_ms: u64,
    pool_label: String,
    proxy_id: Option<String>,
    slot_guard: Option<ProxySlotGuard<'a>>,
}

pub(super) enum TunnelOpenError {
    Blocked,
    NoCleanProxy,
    UpstreamFailed,
}

fn query_allows_heavy_payload(query: &ProxySelectionQuery) -> bool {
    query.tag.as_deref().is_some_and(|t| {
        matches!(
            t.trim().to_ascii_lowercase().as_str(),
            "allow_heavy" | "allowheavy" | "allow-heavy" | "unmetered"
        )
    })
}

fn log_connect_error(
    service: &ProxyGuardService,
    id: String,
    host_port: &str,
    reason: String,
    client_ip: Option<&str>,
) {
    service.log_request(RequestLogEntry {
        id,
        timestamp: current_utc_time_str(),
        method: "CONNECT".to_string(),
        url: format!("https://{host_port}/"),
        host: host_port.to_string(),
        action: "Upstream Failed (502)".to_string(),
        category: "ProxyError".to_string(),
        reason,
        bytes_saved: 0,
        client_ip: client_ip.map(str::to_string),
        upstream_proxy: None,
    });
}

pub(super) fn open_connect_tunnel<'a>(
    client_ip: Option<&str>,
    host_port: &str,
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<&str>,
) -> Result<EstablishedTunnel<'a>, TunnelOpenError> {
    let unverified_public_raw_ip = super::upstream_stream::is_public_raw_ip_host_port(host_port);
    open_connect_tunnel_with_eval(
        client_ip,
        host_port,
        host_port,
        unverified_public_raw_ip,
        service,
        query,
        fallback_upstream,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn open_connect_tunnel_with_eval<'a>(
    client_ip: Option<&str>,
    direct_host_port: &str,
    eval_host_port: &str,
    reject_unverified_resi: bool,
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<&str>,
) -> Result<EstablishedTunnel<'a>, TunnelOpenError> {
    let static_unmetered_client = service.is_static_unmetered_query(query);
    let fake_url = format!("https://{eval_host_port}/");
    let mut decision = service.preview_url_decision(&fake_url, "CONNECT", None);
    if decision.is_blocked() {
        if static_unmetered_client {
            decision.action = RuleAction::ForwardUpstream;
            decision.estimated_bytes_saved = 0;
        } else {
            service.commit_live_proxy_decision(&decision, client_ip, None);
            return Err(TunnelOpenError::Blocked);
        }
    } else if static_unmetered_client && decision.action == RuleAction::BypassDirect {
        decision.action = RuleAction::ForwardUpstream;
        decision.estimated_bytes_saved = 0;
    }

    let mut resolved_query = query.clone();
    if resolved_query.client_ip.is_none() {
        resolved_query.client_ip = client_ip.map(str::to_string);
    }
    let client_requested_non_resi = is_explicit_non_resi_pool(resolved_query.pool.as_deref());
    let pre_allow_heavy = query_allows_heavy_payload(&resolved_query);
    let mut rule_forced_resi_route = false;
    let forbid_resi = reject_unverified_resi && !pre_allow_heavy;
    let force_round_robin = resolved_query.round_robin
        || resolved_query.strategy == Some(ProxyRotationStrategy::RoundRobin);
    resolved_query.lease_affinity = !force_round_robin;
    if resolved_query.provider.is_none()
        && !force_round_robin
        && is_shared_captcha_host(eval_host_port)
    {
        resolved_query.provider = service.resolve_active_lease_provider(
            resolved_query.client_ip.as_deref(),
            resolved_query.session_id.as_deref(),
        );
    }
    let caller_provider = resolved_query.provider.clone();
    let allowed_providers = service.get_resi_allowed_providers();
    if forbid_resi && !allowed_providers.is_empty() {
        resolved_query.provider = None;
    } else {
        resolved_query.provider = resolve_effective_target_provider(
            resolved_query.provider.as_deref(),
            eval_host_port,
            &allowed_providers,
        );
    }

    let log_err =
        |id: String, msg: String| log_connect_error(service, id, eval_host_port, msg, client_ip);
    let mut dialed = match &decision.action {
        RuleAction::BypassDirect => match try_connect_target_socket(direct_host_port) {
            Some(s) => ConnectDialOutcome {
                stream: UpstreamStream::Plain(s),
                leftover: Vec::new(),
                is_resi: false,
                can_rotate_resi: false,
                defer_loopback_health: false,
                base_proxy_id: None,
                dial_rtt_ms: 0,
                pool_label: "direct".to_string(),
                proxy_id: None,
                slot_guard: None,
            },
            None => {
                log_err(
                    format!("err_connect_{direct_host_port}"),
                    format!("Direct CONNECT failed to {direct_host_port}"),
                );
                return Err(TunnelOpenError::UpstreamFailed);
            }
        },
        RuleAction::RoutePool(pool_name) => {
            let (effective_pool, rule_forced_resi) =
                resolve_route_pool_target(resolved_query.pool.as_deref(), pool_name);
            let effective_forbid_resi = forbid_resi || (reject_unverified_resi && rule_forced_resi);
            if effective_forbid_resi && is_residential_pool_or_tag(&effective_pool) {
                service.record_raw_ip_resi_block(&fake_url, client_ip);
                return Err(TunnelOpenError::Blocked);
            }
            let mut pool_query = resolved_query.clone();
            pool_query.pool = Some(effective_pool.clone());
            if pool_query.preferred_id.as_deref().is_some_and(|pid| {
                !service
                    .find_proxy_pool(pid)
                    .is_some_and(|p| p.eq_ignore_ascii_case(&effective_pool))
            }) {
                pool_query.preferred_id = None;
            }
            if pool_query.clean_tier() == CleanProxyTier::CleanStrict
                && service.select_proxy(&pool_query).is_none()
            {
                log_err(
                    format!("err_clean_{effective_pool}"),
                    format!(
                        "No clean proxy (CleanScore >= 85) available in pool '{effective_pool}'"
                    ),
                );
                return Err(TunnelOpenError::NoCleanProxy);
            }
            match dial_named_pool_connect_tunnel(
                service,
                &pool_query,
                eval_host_port,
                effective_forbid_resi,
            ) {
                Some(est) => {
                    rule_forced_resi_route = rule_forced_resi;
                    est
                }
                None if effective_forbid_resi => {
                    service.record_raw_ip_resi_block(&fake_url, client_ip);
                    return Err(TunnelOpenError::Blocked);
                }
                None => {
                    log_err(
                        format!("err_connect_{effective_pool}"),
                        format!(
                            "All CONNECT upstream proxies in pool '{effective_pool}' failed or quarantined"
                        ),
                    );
                    return Err(TunnelOpenError::UpstreamFailed);
                }
            }
        }
        _ => {
            let req_label = resolved_query
                .pool
                .clone()
                .unwrap_or_else(|| "default".to_string());
            if forbid_resi && is_residential_pool_or_tag(&req_label) {
                service.record_raw_ip_resi_block(&fake_url, client_ip);
                return Err(TunnelOpenError::Blocked);
            }
            if resolved_query.clean_tier() == CleanProxyTier::CleanStrict
                && service.has_proxies()
                && service.select_proxy(&resolved_query).is_none()
            {
                log_err(
                    format!("err_clean_{eval_host_port}"),
                    format!("No clean proxy (CleanScore >= 85) available for {eval_host_port}"),
                );
                return Err(TunnelOpenError::NoCleanProxy);
            }
            match dial_connect_tunnel(
                service,
                &resolved_query,
                fallback_upstream,
                eval_host_port,
                forbid_resi,
            ) {
                Some(est) => est,
                None if forbid_resi => {
                    service.record_raw_ip_resi_block(&fake_url, client_ip);
                    return Err(TunnelOpenError::Blocked);
                }
                None => {
                    log_err(
                        format!("err_connect_{eval_host_port}"),
                        format!(
                            "Upstream CONNECT tunnel failed for {eval_host_port} (pool={req_label})"
                        ),
                    );
                    return Err(TunnelOpenError::UpstreamFailed);
                }
            }
        }
    };
    dialed.is_resi = dialed.is_resi || is_residential_pool_or_tag(&dialed.pool_label);
    let routed_static_unmetered = !dialed.is_resi
        && (static_unmetered_client
            || is_static_or_unmetered_pool(&dialed.pool_label)
            || dialed
                .proxy_id
                .as_deref()
                .is_some_and(|pid| service.is_static_proxy_id(pid)));
    if routed_static_unmetered {
        service.record_unlogged_static_forward();
    } else {
        service.commit_live_proxy_decision(&decision, client_ip, dialed.proxy_id.clone());
    }

    let allow_heavy = service.allows_heavy_payload_for_route(
        &resolved_query,
        eval_host_port,
        dialed.is_resi,
        rule_forced_resi_route,
        client_requested_non_resi,
    );

    Ok(EstablishedTunnel {
        upstream: dialed.stream,
        leftover: dialed.leftover,
        pool_label: dialed.pool_label,
        host_port: eval_host_port.to_string(),
        is_residential: dialed.is_resi,
        can_rotate_resi: dialed.can_rotate_resi,
        defer_loopback_health: dialed.defer_loopback_health,
        base_proxy_id: dialed.base_proxy_id,
        selected_proxy_id: dialed.proxy_id,
        dial_rtt_ms: dialed.dial_rtt_ms,
        allow_heavy,
        session_id: resolved_query.effective_session_id().map(str::to_string),
        client_ip: resolved_query.client_ip.clone(),
        caller_provider: caller_provider.or(resolved_query.provider),
        _slot_guard: dialed.slot_guard,
    })
}

fn finalize_established_dial<'a>(
    service: &'a ProxyGuardService,
    winner: &UpstreamProxy,
    established: (UpstreamStream, Vec<u8>),
    rtt_us: u64,
    query: &ProxySelectionQuery,
    attempt_provider: Option<&str>,
    slot_guard: ProxySlotGuard<'a>,
) -> ConnectDialOutcome<'a> {
    let (stream, leftover) = established;
    let concrete_id = winner.concrete_id();
    // Local Mihomo/Gost bridges (`127.0.0.1:279xx`) accept SOCKS5/CONNECT immediately (`< 1ms`)
    // before dialing the remote exit server. Defer recording `success` until `total_rx > 0`
    // arrives from upstream so dead remote exit nodes never self-heal `failure_count` to `0`.
    let defer_loopback_health = winner.is_loopback_host() && leftover.is_empty();
    if !defer_loopback_health {
        service.record_proxy_latency_us(&concrete_id, rtt_us, true);
        service.record_proxy_result(&winner.id, true);
        if let Some(prov) = attempt_provider {
            service.record_provider_proxy_outcome(&concrete_id, prov, true);
        }
    }
    ConnectDialOutcome {
        stream,
        leftover,
        is_resi: winner.is_residential_product(),
        can_rotate_resi: winner.can_rotate_exit_session(),
        defer_loopback_health,
        base_proxy_id: Some(winner.id.clone()),
        dial_rtt_ms: rtt_us / 1_000,
        pool_label: winner.effective_pool_label(query.pool.as_deref()),
        proxy_id: Some(concrete_id),
        slot_guard: Some(slot_guard),
    }
}

fn apply_failed_attempt_exclusion(
    attempt_query: &mut ProxySelectionQuery,
    failed_proxy: &UpstreamProxy,
    is_group_host_failure: bool,
    ingress_unreachable: bool,
) -> String {
    if attempt_query.preferred_id.is_some()
        && attempt_query.country.is_none()
        && !failed_proxy.is_region_only()
    {
        attempt_query.country.clone_from(&failed_proxy.country);
    }
    attempt_query.preferred_id = None;
    let concrete_id = failed_proxy.concrete_id();
    if !is_group_host_failure {
        if ingress_unreachable {
            attempt_query
                .exclude_ids
                .push(format_dead_ingress_exclusion(
                    &failed_proxy.host,
                    failed_proxy.port,
                ));
            attempt_query.exclude_ids.push(failed_proxy.id.clone());
        } else {
            attempt_query.exclude_ids.push(concrete_id.clone());
        }
    }
    if ingress_unreachable && !is_group_host_failure {
        failed_proxy.id.clone()
    } else {
        concrete_id
    }
}

fn dial_named_pool_connect_tunnel<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    host_port: &str,
    forbid_resi: bool,
) -> Option<ConnectDialOutcome<'a>> {
    let mut attempt_query = query.clone();
    let mut current = service.select_proxy(&attempt_query)?;

    for attempt_idx in 0..MAX_CONNECT_FAILOVER_ATTEMPTS {
        if forbid_resi && current.is_residential_product() {
            attempt_query.exclude_ids.push(current.id.clone());
            current = service.select_fallback(&current.id, &attempt_query)?;
            continue;
        }
        let Some(slot_guard) = ProxySlotGuard::try_acquire(service, &current.id) else {
            attempt_query.exclude_ids.push(current.id.clone());
            current = service.select_fallback(&current.id, &attempt_query)?;
            continue;
        };

        if attempt_idx == 0 {
            match super::hedged_dial::dial_primary_with_happy_eyeballs_hedge(
                service,
                current,
                slot_guard,
                &attempt_query,
                host_port,
                forbid_resi,
            ) {
                super::hedged_dial::FirstAttemptOutcome::Established {
                    proxy: winner,
                    stream,
                    leftover,
                    rtt_us,
                    slot_guard: win_guard,
                } => {
                    return Some(finalize_established_dial(
                        service,
                        &winner,
                        (stream, leftover),
                        rtt_us,
                        query,
                        attempt_query.provider.as_deref(),
                        win_guard,
                    ));
                }
                super::hedged_dial::FirstAttemptOutcome::BothFailed {
                    primary,
                    primary_err,
                    primary_rtt_us,
                    backup,
                } => {
                    service.record_proxy_latency_us(&primary.concrete_id(), primary_rtt_us, false);
                    let is_group_host_failure =
                        primary.is_group_proxy_member() && primary_err != ConnectError::Auth407;
                    let p_ingress_dead = primary_err == ConnectError::ProxyTcpUnreachable;
                    record_connect_failure(service, &primary, primary_err, &attempt_query);
                    let mut last_failed_id = apply_failed_attempt_exclusion(
                        &mut attempt_query,
                        &primary,
                        is_group_host_failure,
                        p_ingress_dead,
                    );
                    if let Some(boxed_backup) = backup {
                        let (b_proxy, b_err, b_rtt) = *boxed_backup;
                        service.record_proxy_latency_us(&b_proxy.concrete_id(), b_rtt, false);
                        let b_group =
                            b_proxy.is_group_proxy_member() && b_err != ConnectError::Auth407;
                        let b_ingress_dead = b_err == ConnectError::ProxyTcpUnreachable;
                        record_connect_failure(service, &b_proxy, b_err, &attempt_query);
                        last_failed_id = apply_failed_attempt_exclusion(
                            &mut attempt_query,
                            &b_proxy,
                            b_group,
                            b_ingress_dead,
                        );
                    }
                    current = service.select_fallback(&last_failed_id, &attempt_query)?;
                    continue;
                }
            }
        }

        let dial_started = std::time::Instant::now();
        match try_dial_connect_proxy(&current, host_port) {
            Ok(established) => {
                let rtt_us = u64::try_from(dial_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                return Some(finalize_established_dial(
                    service,
                    &current,
                    established,
                    rtt_us,
                    query,
                    attempt_query.provider.as_deref(),
                    slot_guard,
                ));
            }
            Err(err) => {
                let rtt_us = u64::try_from(dial_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                service.record_proxy_latency_us(&current.concrete_id(), rtt_us, false);
                drop(slot_guard);
                let is_group_host_failure =
                    current.is_group_proxy_member() && err != ConnectError::Auth407;
                let ingress_dead = err == ConnectError::ProxyTcpUnreachable;
                record_connect_failure(service, &current, err, &attempt_query);
                let failed_id = apply_failed_attempt_exclusion(
                    &mut attempt_query,
                    &current,
                    is_group_host_failure,
                    ingress_dead,
                );
                current = service.select_fallback(&failed_id, &attempt_query)?;
            }
        }
    }
    None
}

fn dial_connect_tunnel<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_url: Option<&str>,
    host_port: &str,
    forbid_resi: bool,
) -> Option<ConnectDialOutcome<'a>> {
    if let Some(est) = dial_named_pool_connect_tunnel(service, query, host_port, forbid_resi) {
        return Some(est);
    }

    if !service.has_proxies() {
        if let Some(up) = fallback_url {
            if let Ok(parsed) = UpstreamProxy::parse(up, None, None, None) {
                if forbid_resi && parsed.is_residential_product() {
                    return None;
                }
                let dial_started = std::time::Instant::now();
                if let Ok((s, leftover)) = try_dial_connect_proxy(&parsed, host_port) {
                    let rtt_ms =
                        u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let pool_lbl = parsed.effective_pool_label(query.pool.as_deref());
                    return Some(ConnectDialOutcome {
                        stream: s,
                        leftover,
                        is_resi: parsed.is_residential_product(),
                        can_rotate_resi: parsed.can_rotate_exit_session(),
                        defer_loopback_health: false,
                        base_proxy_id: Some(parsed.id.clone()),
                        dial_rtt_ms: rtt_ms,
                        pool_label: pool_lbl,
                        proxy_id: Some(parsed.id),
                        slot_guard: None,
                    });
                }
            }
        }
        let fallback_lbl = query.pool.clone().unwrap_or_else(|| "default".to_string());
        return try_connect_target_socket(host_port).map(|s| ConnectDialOutcome {
            stream: UpstreamStream::Plain(s),
            leftover: Vec::new(),
            is_resi: false,
            can_rotate_resi: false,
            defer_loopback_health: false,
            base_proxy_id: None,
            dial_rtt_ms: 0,
            pool_label: fallback_lbl,
            proxy_id: None,
            slot_guard: None,
        });
    }
    None
}

#[cfg(test)]
#[path = "tunnel_dial_tests.rs"]
mod tests;
