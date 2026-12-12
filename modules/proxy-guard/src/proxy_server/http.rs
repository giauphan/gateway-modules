//! HTTP Request Handler and Upstream Forwarding.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

use super::http_dial::{
    build_upstream_request_headers, dial_named_pool_upstream, dial_upstream,
    inject_header_before_end, record_http_rate_limit, record_http_upstream_failure,
    strip_header_case_insensitive, MAX_HTTP_FAILOVER_ATTEMPTS,
};
use super::http_stream::{
    detect_heavy_media_http_response, detect_http_rate_limit_status, forward_request_body,
    is_http_407_prefix, needs_first_body_probe, pipe_response_with_prefix, read_bounded_response,
    read_initial_response_headers, send_blocked_response, send_heavy_media_aborted_response,
    BoundedResponseRead, RequestBodyForwardError, ResiQuotas, DEFAULT_RESI_MAX_PAYLOAD_BYTES,
};
use super::upstream_stream::UpstreamStream;
use super::utils::{
    extract_host_port, is_chunked_transfer_encoding, parse_content_length,
    try_connect_target_socket,
};
use super::ProxySlotGuard;
use crate::domain::{
    is_shared_captcha_host, resolve_effective_target_provider, CleanProxyTier,
    ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, RuleAction, UpstreamProxy,
};
use crate::http_cache::{is_not_modified_response, CacheLookup, HttpResponseCache};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::request_optimizer::strip_tracking_params_from_url;
use crate::service::{current_utc_time_str, ProxyGuardService};
use std::io::{Read, Write};
use std::net::TcpStream;

#[allow(clippy::too_many_arguments)]
fn should_retry_upstream_status(
    service: &ProxyGuardService,
    proxy_opt: Option<&UpstreamProxy>,
    attempt_query: &mut ProxySelectionQuery,
    resp_chunk: &[u8],
    can_retry: bool,
    resi_quotas: &ResiQuotas,
    bytes_tx: u64,
) -> bool {
    if is_http_407_prefix(resp_chunk) {
        if let Some(proxy) = proxy_opt {
            service.record_proxy_auth_failure_with_reason(
                &proxy.id,
                Some("HTTP 407 Proxy Authentication Required"),
            );
            if let Some(ref prov) = attempt_query.provider {
                service.invalidate_client_provider_lease(
                    attempt_query.client_ip.as_deref(),
                    attempt_query.session_id.as_deref(),
                    prov,
                );
            }
            if can_retry {
                resi_quotas.deduct(bytes_tx.saturating_add(resp_chunk.len() as u64));
                attempt_query.exclude_ids.push(proxy.id.clone());
                return true;
            }
        }
    } else if let Some(code) = detect_http_rate_limit_status(resp_chunk) {
        if let Some(proxy) = proxy_opt {
            record_http_rate_limit(service, &proxy.id, code, attempt_query);
            if can_retry {
                resi_quotas.deduct(bytes_tx.saturating_add(resp_chunk.len() as u64));
                attempt_query.exclude_ids.push(proxy.id.clone());
                return true;
            }
        }
    } else if let Some(proxy) = proxy_opt {
        service.record_proxy_result(&proxy.id, true);
        if let Some(ref prov) = attempt_query.provider {
            service.record_provider_proxy_outcome(&proxy.id, prov, true);
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn send_http_502_or_retryable(
    client: &mut TcpStream,
    service: &ProxyGuardService,
    pool_label: &str,
    last_retryable_chunk: Option<&(Vec<u8>, u64)>,
    id: String,
    method: &str,
    target: &str,
    host: &str,
    reason: String,
    client_ip: Option<String>,
) {
    if let Some((chunk_retry, tx_retry)) = last_retryable_chunk {
        service.record_upstream_transfer(pool_label, *tx_retry, chunk_retry.len() as u64);
        if let Err(e) = client.write_all(chunk_retry).and_then(|()| client.flush()) {
            eprintln!("[proxy-guard] HTTP retryable response write failed: {e}");
        }
        return;
    }
    service.log_request(RequestLogEntry {
        id,
        timestamp: current_utc_time_str(),
        method: method.to_ascii_uppercase(),
        url: target.to_string(),
        host: host.to_string(),
        action: "Upstream Failed (502)".to_string(),
        category: "ProxyError".to_string(),
        reason,
        bytes_saved: 0,
        client_ip,
        upstream_proxy: None,
    });
    if let Err(e) = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n") {
        eprintln!("[proxy-guard] HTTP 502 write failed: {e}");
    }
}

#[allow(clippy::too_many_arguments)]
fn abort_resi_http(
    client: &mut TcpStream,
    service: &ProxyGuardService,
    quotas: &ResiQuotas,
    pool_label: &str,
    transfer: Option<(u64, u64)>,
    method: &str,
    target: &str,
    host: &str,
    reason: &str,
    client_ip: Option<String>,
    upstream_proxy: Option<String>,
) {
    if let Some((tx, rx)) = transfer {
        service.record_upstream_transfer(pool_label, tx, rx);
        quotas.deduct(tx.saturating_add(rx));
    }
    service.record_aborted_heavy_stream(5_000_000);
    service.log_request(RequestLogEntry {
        id: format!("abort_http_{host}"),
        timestamp: current_utc_time_str(),
        method: method.to_ascii_uppercase(),
        url: target.to_string(),
        host: host.to_string(),
        action: "Blocked Heavy Media (204)".to_string(),
        category: "Layer2MediaGuard".to_string(),
        reason: format!("Aborted RESI response ({reason}) before body pipe"),
        bytes_saved: 5_000_000,
        client_ip,
        upstream_proxy,
    });
    send_heavy_media_aborted_response(client, reason);
}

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
    let client_ip = client.peer_addr().ok().map(|a| a.ip().to_string());
    let decision = service.evaluate_url_for_live_proxy(target, method, None, client_ip.as_deref());
    if decision.is_blocked() {
        send_blocked_response(client, &decision);
        return;
    }

    // Canonicalize URL by stripping tracking query parameters BEFORE cache lookup/key hashing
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
            CacheLookup::Hit(cached) => {
                let _ = client.write_all(&cached.raw_response);
                let _ = client.flush();
                service.record_cache_hit(cached.raw_response.len() as u64);
                return;
            }
            CacheLookup::Revalidate { etag, entry } => {
                revalidate_state = Some((etag, entry.raw_response));
            }
            CacheLookup::Miss => {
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
    attempt_query.provider = resolve_effective_target_provider(
        attempt_query.provider.as_deref(),
        &target_host_port,
        &service.get_resi_allowed_providers(),
    );
    let mut last_retryable_chunk: Option<(Vec<u8>, u64)> = None;

    if attempt_query.clean_tier() == CleanProxyTier::CleanStrict
        && decision.action != RuleAction::BypassDirect
    {
        let mut probe_q = attempt_query.clone();
        if let RuleAction::RoutePool(ref pname) = decision.action {
            probe_q.pool = Some(pname.clone());
        }
        if service.has_proxies() && service.select_proxy(&probe_q).is_none() {
            let _ = client.write_all(b"HTTP/1.1 503 Service Unavailable\r\nX-Proxy-Guard-Reason: no-clean-proxy\r\nContent-Length: 25\r\nConnection: close\r\n\r\nNo Clean Proxy Available\n");
            let _ = client.flush();
            return;
        }
    }

    let allow_heavy = attempt_query.tag.as_deref().is_some_and(|t| {
        matches!(
            t.trim().to_ascii_lowercase().as_str(),
            "allow_heavy" | "allowheavy" | "allow-heavy" | "unmetered"
        )
    });

    for attempt in 0..max_attempts {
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
                let mut pool_query = attempt_query.clone();
                pool_query.pool = Some(pool_name.clone());
                pool_query.lease_affinity = false;
                if pool_query.preferred_id.as_deref().is_some_and(|pid| {
                    !service
                        .find_proxy_pool(pid)
                        .is_some_and(|p| p.eq_ignore_ascii_case(pool_name))
                }) {
                    pool_query.preferred_id = None;
                }
                match dial_named_pool_upstream(service, &pool_query, &target_host_port) {
                    Some((s, p, guard)) => (s, Some(p), pool_name.clone(), Some(guard)),
                    None => {
                        send_http_502_or_retryable(
                            client,
                            service,
                            pool_name,
                            last_retryable_chunk.as_ref(),
                            format!("err_http_{pool_name}"),
                            method,
                            target,
                            &target_host_port,
                            format!(
                                "All upstream proxies in pool '{pool_name}' failed or unavailable"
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
                    Some((s, p, guard)) => (s, p, label, guard),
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

        let is_resi_route = !allow_heavy
            && (proxy_opt
                .as_ref()
                .is_some_and(UpstreamProxy::is_residential_product)
                || crate::domain::is_residential_pool_or_tag(&pool_label));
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
        let proxy_id_opt = proxy_opt.as_ref().map(|p| p.id.clone());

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
                    &proxy.id,
                    &attempt_query,
                    "Failed to write HTTP request headers to upstream proxy",
                );
                if attempt + 1 < max_attempts && !has_streaming_body {
                    attempt_query.exclude_ids.push(proxy.id.clone());
                    continue;
                }
            }
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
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
                        &proxy.id,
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
        let _ = upstream.flush();

        let cache_cfg = cache.config();
        let max_capture = if cacheable {
            cache_cfg.max_body_bytes.saturating_add(16_384)
        } else {
            0
        };

        let can_retry = attempt + 1 < max_attempts && !has_streaming_body;
        if let (Some(key), Some((_, cached_raw))) = (&cache_key, revalidate_state.as_ref()) {
            match read_bounded_response(&mut upstream, max_capture.max(65536)) {
                BoundedResponseRead::Complete(resp_bytes) => {
                    let rx = resp_bytes.len() as u64;
                    if should_retry_upstream_status(
                        service,
                        proxy_opt.as_ref(),
                        &mut attempt_query,
                        &resp_bytes,
                        can_retry,
                        &resi_quotas,
                        bytes_tx,
                    ) {
                        last_retryable_chunk = Some((resp_bytes, bytes_tx));
                        continue;
                    }
                    if is_resi_route {
                        if let Some(reason) =
                            detect_heavy_media_http_response(&resp_bytes, max_resi_rx)
                        {
                            abort_resi_http(
                                client,
                                service,
                                &resi_quotas,
                                &pool_label,
                                Some((bytes_tx, rx)),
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
                    service.record_upstream_transfer(&pool_label, bytes_tx, rx);
                    resi_quotas.deduct(bytes_tx.saturating_add(rx));
                    if is_not_modified_response(&resp_bytes) {
                        let served = cache
                            .refresh_not_modified(key, &canonical_target)
                            .map(|e| e.raw_response)
                            .unwrap_or_else(|| cached_raw.clone());
                        let _ = client.write_all(&served);
                        let _ = client.flush();
                        service.record_cache_hit(served.len() as u64);
                        return;
                    }
                    cache.store(key, &canonical_target, &resp_bytes);
                    let _ = client.write_all(&resp_bytes);
                    let _ = client.flush();
                    return;
                }
                BoundedResponseRead::Overflow(prefix_bytes) => {
                    // Stream the already-consumed prefix + remaining socket bytes without losing status/headers!
                    if is_resi_route {
                        if let Some(reason) =
                            detect_heavy_media_http_response(&prefix_bytes, max_resi_rx)
                        {
                            abort_resi_http(
                                client,
                                service,
                                &resi_quotas,
                                &pool_label,
                                Some((bytes_tx, prefix_bytes.len() as u64)),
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
                    if let Some(ref proxy) = proxy_opt {
                        service.record_proxy_result(&proxy.id, true);
                    }
                    let pipe_cap = resi_quotas.effective_pipe_cap(max_resi_rx, bytes_tx);
                    if pipe_cap == Some(0) {
                        abort_resi_http(
                            client,
                            service,
                            &resi_quotas,
                            &pool_label,
                            Some((bytes_tx, prefix_bytes.len() as u64)),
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
                    let (bytes_rx, _, _, aborted) = pipe_response_with_prefix(
                        &prefix_bytes,
                        &mut upstream,
                        client,
                        0,
                        pipe_cap,
                        is_resi_route.then_some(&resi_quotas),
                    );
                    service.record_upstream_transfer(&pool_label, bytes_tx, bytes_rx);
                    if aborted {
                        service.record_aborted_heavy_stream(5_000_000);
                    }
                    return;
                }
                BoundedResponseRead::IoError => {
                    resi_quotas.deduct(bytes_tx);
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    return;
                }
            }
        }

        // Read full initial response headers (up to 16 KiB) before writing to client so
        // HTTP 407 / 429 / 403 & Layer-2 Media Guard inspect all headers even with large CSP/Set-Cookie.
        let mut first_buf = read_initial_response_headers(&mut upstream);
        if first_buf.is_empty() {
            resi_quotas.deduct(bytes_tx);
            if let Some(ref proxy) = proxy_opt {
                record_http_upstream_failure(
                    service,
                    &proxy.id,
                    &attempt_query,
                    "Empty response from upstream proxy",
                );
                if can_retry {
                    attempt_query.exclude_ids.push(proxy.id.clone());
                    continue;
                }
            }
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }

        if should_retry_upstream_status(
            service,
            proxy_opt.as_ref(),
            &mut attempt_query,
            &first_buf,
            can_retry,
            &resi_quotas,
            bytes_tx,
        ) {
            last_retryable_chunk = Some((first_buf, bytes_tx));
            continue;
        }

        // When the initial read stopped at the header terminator, pull one more chunk so
        // Layer-2 magic-byte detection still runs if TCP split headers and body.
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
        let (bytes_rx, captured_opt, saw_407, aborted) = pipe_response_with_prefix(
            prefix,
            &mut upstream,
            client,
            max_capture,
            pipe_cap,
            is_resi_route.then_some(&resi_quotas),
        );
        service.record_upstream_transfer(&pool_label, bytes_tx, bytes_rx);
        if aborted {
            service.record_aborted_heavy_stream(5_000_000);
        } else if !saw_407 {
            if let (Some(key), Some(captured)) = (cache_key, captured_opt) {
                cache.store(&key, &canonical_target, &captured);
            }
        }
        return;
    }
}
