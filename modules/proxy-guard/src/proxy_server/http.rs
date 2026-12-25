//! HTTP Request Handler and Upstream Forwarding.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

use super::http_dial::{
    build_upstream_request_headers, dial_named_pool_upstream, dial_upstream,
    inject_header_before_end, record_http_upstream_failure, strip_header_case_insensitive,
    MAX_HTTP_FAILOVER_ATTEMPTS,
};
use super::http_response::{
    abort_resi_http, estimate_http_abort_saved_bytes, handle_bounded_revalidation_response,
    is_http_response_complete, send_http_502_or_retryable, should_retry_upstream_status,
    RevalidationContext, RevalidationOutcome,
};
use super::http_stream::{
    detect_heavy_media_http_response, forward_request_body, needs_first_body_probe,
    pipe_response_with_prefix, read_initial_response_headers, send_blocked_response,
    RequestBodyForwardError, ResiQuotas, DEFAULT_RESI_MAX_PAYLOAD_BYTES,
};
use super::upstream_stream::UpstreamStream;
use super::utils::{
    extract_host_port, has_ambiguous_http_framing, is_chunked_transfer_encoding,
    parse_content_length, try_connect_target_socket,
};
use super::ProxySlotGuard;
use crate::domain::{
    is_explicit_non_resi_pool, is_metered_residential_pool_or_tag, is_residential_pool_or_tag,
    is_shared_captcha_host, is_static_or_unmetered_pool, resolve_effective_target_provider,
    resolve_route_pool_target, CleanProxyTier, ProxyRotationStrategy, ProxySelectionQuery,
    RuleAction, UpstreamProxy,
};
use crate::http_cache::{is_cached_response_encoding_compatible, CacheLookup, HttpResponseCache};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::request_optimizer::strip_tracking_params_from_url;
use crate::service::ProxyGuardService;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;

const RESI_HTTP_CONGESTED_TTFB_MS: u64 = 4_500;

#[allow(clippy::too_many_arguments)]
pub fn handle_http_request(
    client: &mut TcpStream,
    method: &str,
    target: &str,
    header_bytes: &[u8],
    body_prefix: &[u8],
    service: &ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_upstream: Option<String>,
) {
    if let Some(reason) = has_ambiguous_http_framing(header_bytes) {
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nX-Proxy-Guard-Reason: {reason}\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request"
        );
        let _ = client
            .write_all(resp.as_bytes())
            .and_then(|()| client.flush());
        return;
    }

    let client_ip = client.peer_addr().ok().map(|a| a.ip().to_string());
    let static_unmetered_client = service.is_static_unmetered_query(query);
    let mut decision = service.preview_url_decision(target, method, None);
    if decision.is_blocked() {
        if static_unmetered_client {
            decision.action = RuleAction::ForwardUpstream;
            decision.estimated_bytes_saved = 0;
        } else {
            service.commit_live_proxy_decision(&decision, client_ip.as_deref(), None);
            send_blocked_response(client, &decision);
            return;
        }
    } else if static_unmetered_client && decision.action == RuleAction::BypassDirect {
        decision.action = RuleAction::ForwardUpstream;
        decision.estimated_bytes_saved = 0;
    }

    let canonical_target = strip_tracking_params_from_url(target);
    let cache = service.http_cache();
    let cacheable = cache.is_request_cacheable(method, &canonical_target, header_bytes);
    let cache_key = if cacheable {
        Some(HttpResponseCache::cache_key_for_request(
            method,
            &canonical_target,
            header_bytes,
        ))
    } else {
        None
    };
    let mut revalidate_state: Option<(String, std::sync::Arc<Vec<u8>>)> = None;

    if let Some(ref key) = cache_key {
        match cache.lookup(key) {
            CacheLookup::Hit(cached)
                if is_cached_response_encoding_compatible(&cached.raw_response, header_bytes) =>
            {
                if let Err(e) = client
                    .write_all(&cached.raw_response)
                    .and_then(|()| client.flush())
                {
                    eprintln!("[proxy-guard] HTTP cache hit write failed: {e}");
                }
                if static_unmetered_client {
                    service.record_unlogged_static_forward();
                } else {
                    service.commit_live_proxy_decision(&decision, client_ip.as_deref(), None);
                    service.record_cache_hit(cached.raw_response.len() as u64);
                }
                return;
            }
            CacheLookup::Revalidate { etag, entry }
                if is_cached_response_encoding_compatible(&entry.raw_response, header_bytes) =>
            {
                revalidate_state = Some((etag, entry.raw_response));
            }
            _ => {
                service.record_cache_miss();
            }
        }
    }

    let target_host_port = extract_host_port(target, 80);
    let has_streaming_body = is_chunked_transfer_encoding(header_bytes)
        || parse_content_length(header_bytes).unwrap_or(0) > body_prefix.len();
    let max_attempts = if has_streaming_body {
        1
    } else {
        MAX_HTTP_FAILOVER_ATTEMPTS
    };

    let mut attempt_query = query.clone();
    if attempt_query.client_ip.is_none() {
        attempt_query.client_ip = client_ip.clone();
    }
    let force_round_robin = attempt_query.round_robin
        || attempt_query.strategy == Some(ProxyRotationStrategy::RoundRobin);
    attempt_query.lease_affinity = !force_round_robin;
    if attempt_query.provider.is_none()
        && !force_round_robin
        && is_shared_captcha_host(&target_host_port)
    {
        attempt_query.provider = service.resolve_active_lease_provider(
            attempt_query.client_ip.as_deref(),
            attempt_query.session_id.as_deref(),
        );
    }
    let pre_allow_heavy = attempt_query.tag.as_deref().is_some_and(|t| {
        matches!(
            t.trim().to_ascii_lowercase().as_str(),
            "allow_heavy" | "allowheavy" | "allow-heavy" | "unmetered"
        )
    });
    let unverified_public_raw_ip =
        super::upstream_stream::is_public_raw_ip_host_port(&target_host_port) && !pre_allow_heavy;
    if unverified_public_raw_ip
        && attempt_query
            .pool
            .as_deref()
            .is_some_and(is_residential_pool_or_tag)
    {
        service.record_raw_ip_resi_block(target, client_ip.as_deref());
        let _ = client
            .write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 23\r\nConnection: close\r\n\r\nBlocked by Proxy Guard\n",
            )
            .and_then(|()| client.flush());
        return;
    }
    let allowed_providers = service.get_resi_allowed_providers();
    if unverified_public_raw_ip && !allowed_providers.is_empty() {
        attempt_query.provider = None;
    } else {
        attempt_query.provider = resolve_effective_target_provider(
            attempt_query.provider.as_deref(),
            &target_host_port,
            &allowed_providers,
        );
    }
    let mut last_retryable_chunk: Option<(Vec<u8>, u64)> = None;
    let mut consecutive_403_in_flow: u32 = 0;

    if attempt_query.clean_tier() == CleanProxyTier::CleanStrict
        && decision.action != RuleAction::BypassDirect
    {
        let mut probe_q = attempt_query.clone();
        if let RuleAction::RoutePool(ref pname) = decision.action {
            let (effective_pool, _) =
                resolve_route_pool_target(attempt_query.pool.as_deref(), pname);
            probe_q.pool = Some(effective_pool);
        }
        if service.has_proxies() && service.select_proxy(&probe_q).is_none() {
            if let Err(e) = client
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nX-Proxy-Guard-Reason: no-clean-proxy\r\nContent-Length: 25\r\nConnection: close\r\n\r\nNo Clean Proxy Available\n")
                .and_then(|()| client.flush())
            {
                eprintln!("[proxy-guard] HTTP 503 write failed: {e}");
            }
            return;
        }
    }

    let client_requested_non_resi = is_explicit_non_resi_pool(attempt_query.pool.as_deref());
    let mut decision_committed = false;

    for attempt in 0..max_attempts {
        let mut rule_forced_resi = false;
        let (mut upstream, proxy_opt, pool_label, _slot_guard): (
            UpstreamStream,
            Option<UpstreamProxy>,
            String,
            Option<ProxySlotGuard<'_>>,
        ) = match &decision.action {
            RuleAction::BypassDirect => match try_connect_target_socket(&target_host_port) {
                Some(s) => (UpstreamStream::Plain(s), None, "direct".to_string(), None),
                None => {
                    send_http_502_or_retryable(
                        client,
                        service,
                        "direct",
                        None,
                        format!("err_http_{target_host_port}"),
                        method,
                        target,
                        &target_host_port,
                        format!("Direct TCP connect failed to {target_host_port}"),
                        client_ip,
                    );
                    return;
                }
            },
            RuleAction::RoutePool(pool_name) => {
                let (effective_pool, forced_resi) =
                    resolve_route_pool_target(attempt_query.pool.as_deref(), pool_name);
                rule_forced_resi = forced_resi;
                let mut pool_query = attempt_query.clone();
                pool_query.pool = Some(effective_pool.clone());
                if pool_query.preferred_id.as_deref().is_some_and(|pid| {
                    !service
                        .find_proxy_pool(pid)
                        .is_some_and(|p| p.eq_ignore_ascii_case(&effective_pool))
                }) {
                    pool_query.preferred_id = None;
                }
                match dial_named_pool_upstream(service, &pool_query, &target_host_port) {
                    Some((s, p, guard)) => {
                        let actual_lbl = p.effective_pool_label(Some(&effective_pool));
                        (s, Some(p), actual_lbl, Some(guard))
                    }
                    None => {
                        send_http_502_or_retryable(
                            client,
                            service,
                            &effective_pool,
                            last_retryable_chunk.as_ref(),
                            format!("err_http_{effective_pool}"),
                            method,
                            target,
                            &target_host_port,
                            format!(
                                "All upstream proxies in pool '{effective_pool}' failed or unavailable"
                            ),
                            client_ip,
                        );
                        return;
                    }
                }
            }
            _ => {
                let label = attempt_query
                    .pool
                    .clone()
                    .unwrap_or_else(|| "default".to_string());
                match dial_upstream(
                    service,
                    &attempt_query,
                    fallback_upstream.as_deref(),
                    &target_host_port,
                ) {
                    Some((s, p, guard)) => {
                        let actual_lbl = p.as_ref().map_or_else(
                            || label.clone(),
                            |px| px.effective_pool_label(attempt_query.pool.as_deref()),
                        );
                        (s, p, actual_lbl, guard)
                    }
                    None => {
                        send_http_502_or_retryable(
                            client,
                            service,
                            &label,
                            last_retryable_chunk.as_ref(),
                            format!("err_http_{target_host_port}"),
                            method,
                            target,
                            &target_host_port,
                            format!(
                                "Upstream proxy dial failed for {target_host_port} (pool={label})"
                            ),
                            client_ip,
                        );
                        return;
                    }
                }
            }
        };

        let mut optimized_headers =
            build_upstream_request_headers(header_bytes, &canonical_target, proxy_opt.as_ref());
        if let Some((ref etag, _)) = revalidate_state {
            optimized_headers = strip_header_case_insensitive(optimized_headers, "if-none-match");
            optimized_headers =
                inject_header_before_end(optimized_headers, &format!("If-None-Match: {etag}\r\n"));
        }

        let routed_is_resi = proxy_opt
            .as_ref()
            .is_some_and(UpstreamProxy::is_residential_product)
            || is_residential_pool_or_tag(&pool_label);
        let routed_is_metered_resi =
            routed_is_resi && is_metered_residential_pool_or_tag(&pool_label);
        let proxy_id_opt = proxy_opt.as_ref().map(|p| p.id.clone());
        if !decision_committed {
            decision_committed = true;
            let routed_static = !routed_is_resi
                && (static_unmetered_client
                    || proxy_opt
                        .as_ref()
                        .is_some_and(UpstreamProxy::is_static_or_unmetered_product)
                    || is_static_or_unmetered_pool(&pool_label));
            if routed_static {
                service.record_unlogged_static_forward();
            } else {
                service.commit_live_proxy_decision(
                    &decision,
                    client_ip.as_deref(),
                    proxy_id_opt.clone(),
                );
            }
        }

        let allow_heavy = service.allows_heavy_payload_for_route(
            &attempt_query,
            target,
            routed_is_resi,
            rule_forced_resi,
            client_requested_non_resi,
        );
        let is_resi_route = !allow_heavy && routed_is_metered_resi;
        let max_resi_rx = is_resi_route.then_some(DEFAULT_RESI_MAX_PAYLOAD_BYTES);
        let resi_quotas = ResiQuotas::new(
            is_resi_route.then(|| {
                service.resi_session_quota_bucket(
                    attempt_query.effective_session_id(),
                    attempt_query.client_ip.as_deref(),
                )
            }),
            if is_resi_route {
                service.resi_ip_quota_bucket(attempt_query.client_ip.as_deref())
            } else {
                None
            },
        );

        if is_resi_route {
            if let Some(reason) = resi_quotas.check_pre_forward(
                header_bytes,
                body_prefix,
                DEFAULT_RESI_MAX_PAYLOAD_BYTES,
            ) {
                abort_resi_http(
                    client,
                    service,
                    &resi_quotas,
                    &pool_label,
                    None,
                    method,
                    target,
                    &target_host_port,
                    reason,
                    client_ip,
                    proxy_id_opt,
                );
                return;
            }
        }

        let mut bytes_tx = optimized_headers.len() as u64;
        if upstream.write_all(&optimized_headers).is_err() {
            if let Some(ref proxy) = proxy_opt {
                record_http_upstream_failure(
                    service,
                    &proxy.concrete_id(),
                    &attempt_query,
                    "Failed to write HTTP request headers to upstream proxy",
                );
                if attempt + 1 < max_attempts && !has_streaming_body {
                    attempt_query.exclude_ids.push(proxy.concrete_id());
                    continue;
                }
            }
            if let Err(e) = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n") {
                eprintln!("[proxy-guard] HTTP 502 write failed: {e}");
            }
            return;
        }

        let streamed_body_tx = match forward_request_body(
            client,
            &mut upstream,
            header_bytes,
            body_prefix,
            max_resi_rx,
        ) {
            Ok(sent) => sent,
            Err(RequestBodyForwardError::BodyCapExceeded(sent_body)) => {
                bytes_tx = bytes_tx.saturating_add(sent_body);
                abort_resi_http(
                    client,
                    service,
                    &resi_quotas,
                    &pool_label,
                    Some((bytes_tx, 0)),
                    method,
                    target,
                    &target_host_port,
                    "resi-request-body-exceeded",
                    client_ip,
                    proxy_id_opt,
                );
                return;
            }
            Err(RequestBodyForwardError::Io) => {
                if let Some(ref proxy) = proxy_opt {
                    record_http_upstream_failure(
                        service,
                        &proxy.concrete_id(),
                        &attempt_query,
                        "Failed to forward HTTP request body to upstream proxy",
                    );
                }
                if let Err(e) = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n") {
                    eprintln!("[proxy-guard] HTTP 502 write failed: {e}");
                }
                return;
            }
        };
        bytes_tx = bytes_tx.saturating_add(streamed_body_tx);
        if let Err(e) = upstream.flush() {
            eprintln!("[proxy-guard] HTTP upstream flush failed: {e}");
        }

        let cache_cfg = cache.config();
        let max_capture = if cacheable {
            cache_cfg.max_body_bytes.saturating_add(16_384)
        } else {
            0
        };

        let can_retry = attempt + 1 < max_attempts && !has_streaming_body;
        if let (Some(key), Some((expected_etag, cached_raw))) =
            (&cache_key, revalidate_state.as_ref())
        {
            match handle_bounded_revalidation_response(
                client,
                &mut upstream,
                proxy_opt.as_ref(),
                &mut attempt_query,
                &mut consecutive_403_in_flow,
                RevalidationContext {
                    service,
                    cache: cache.as_ref(),
                    cache_key: key,
                    expected_etag,
                    canonical_target: &canonical_target,
                    header_bytes,
                    cached_raw,
                    max_capture,
                    can_retry,
                    is_resi_route,
                    max_resi_rx,
                    resi_quotas: &resi_quotas,
                    pool_label: &pool_label,
                    bytes_tx,
                    method,
                    target,
                    target_host_port: &target_host_port,
                    client_ip: client_ip.clone(),
                    proxy_id_opt: proxy_id_opt.clone(),
                },
            ) {
                RevalidationOutcome::Retry(resp_bytes, tx) => {
                    last_retryable_chunk = Some((resp_bytes, tx));
                    continue;
                }
                RevalidationOutcome::RetryNoChunk => continue,
                RevalidationOutcome::Completed => return,
            }
        }

        let resp_wait_started = Instant::now();
        let mut first_buf = read_initial_response_headers(&mut upstream);
        let http_ttfb_ms =
            u64::try_from(resp_wait_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if first_buf.is_empty() {
            resi_quotas.deduct(bytes_tx);
            if let Some(ref proxy) = proxy_opt {
                let cid = proxy.concrete_id();
                if proxy.can_rotate_exit_session() {
                    service.rotate_dirty_resi_session(
                        attempt_query.effective_session_id(),
                        Some(&cid),
                        None,
                    );
                }
                record_http_upstream_failure(
                    service,
                    &cid,
                    &attempt_query,
                    "Empty response from upstream proxy",
                );
                if can_retry {
                    attempt_query.exclude_ids.push(cid);
                    continue;
                }
            }
            if let Err(e) = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n") {
                eprintln!("[proxy-guard] HTTP 502 write failed: {e}");
            }
            return;
        }
        if http_ttfb_ms >= RESI_HTTP_CONGESTED_TTFB_MS {
            if let Some(proxy) = proxy_opt.as_ref().filter(|p| p.can_rotate_exit_session()) {
                let cid = proxy.concrete_id();
                service.record_proxy_latency_us(&cid, http_ttfb_ms.saturating_mul(1_000), false);
                service.rotate_dirty_resi_session(
                    attempt_query.effective_session_id(),
                    Some(&cid),
                    None,
                );
            }
        }

        if should_retry_upstream_status(
            service,
            proxy_opt.as_ref(),
            &mut attempt_query,
            &first_buf,
            can_retry,
            &resi_quotas,
            bytes_tx,
            &mut consecutive_403_in_flow,
        ) {
            if is_http_response_complete(&first_buf, method) {
                last_retryable_chunk = Some((first_buf, bytes_tx));
            }
            continue;
        }

        if is_resi_route && needs_first_body_probe(&first_buf, method) {
            let mut probe_buf = [0u8; 4096];
            let probe_n = upstream.read(&mut probe_buf).unwrap_or_default();
            if probe_n > 0 {
                first_buf.extend_from_slice(&probe_buf[..probe_n]);
            }
        }
        let prefix: &[u8] = &first_buf;

        if is_resi_route {
            if let Some(reason) = detect_heavy_media_http_response(prefix, max_resi_rx) {
                abort_resi_http(
                    client,
                    service,
                    &resi_quotas,
                    &pool_label,
                    Some((bytes_tx, prefix.len() as u64)),
                    method,
                    target,
                    &target_host_port,
                    reason,
                    client_ip,
                    proxy_id_opt,
                );
                return;
            }
        }

        let pipe_cap = resi_quotas.effective_pipe_cap(max_resi_rx, bytes_tx);
        if pipe_cap == Some(0) {
            abort_resi_http(
                client,
                service,
                &resi_quotas,
                &pool_label,
                Some((bytes_tx, prefix.len() as u64)),
                method,
                target,
                &target_host_port,
                "resi-session-quota-exhausted",
                client_ip,
                proxy_id_opt,
            );
            return;
        }
        resi_quotas.deduct(bytes_tx);
        let (bytes_rx, captured_opt, saw_407, abort_reason) = pipe_response_with_prefix(
            prefix,
            &mut upstream,
            client,
            max_capture,
            pipe_cap,
            is_resi_route.then_some(&resi_quotas),
        );
        if abort_reason.is_none() && !saw_407 {
            if let (Some(key), Some(captured)) = (cache_key, captured_opt) {
                cache.store(&key, &canonical_target, &captured);
            }
        }
        service.record_upstream_transfer(&pool_label, bytes_tx, bytes_rx);
        if routed_is_metered_resi {
            service.record_resi_host_transfer(&target_host_port, bytes_tx, bytes_rx);
        }
        if let Some(reason) = abort_reason {
            let saved = estimate_http_abort_saved_bytes(reason, bytes_rx);
            service.record_aborted_heavy_stream(saved);
        }
        return;
    }
}
