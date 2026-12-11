//! HTTP Request Handler and Upstream Forwarding.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

use super::http_stream::{
    detect_heavy_media_http_response, detect_http_rate_limit_status, forward_request_body,
    is_http_407_prefix, needs_first_body_probe, pipe_response_with_prefix, read_bounded_response,
    send_blocked_response, send_heavy_media_aborted_response, BoundedResponseRead,
    DEFAULT_RESI_MAX_PAYLOAD_BYTES,
};
use super::upstream_stream::UpstreamStream;
use super::utils::{
    base64_encode, extract_host_port, is_chunked_transfer_encoding, parse_content_length,
    perform_socks5_connect, split_host_port, try_connect_socket, try_connect_target_socket,
};
use super::ProxySlotGuard;
use crate::domain::{
    infer_provider_from_host, is_shared_captcha_host, CleanProxyTier, ProxyProtocol,
    ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, RuleAction, UpstreamProxy,
};
use crate::http_cache::{is_not_modified_response, CacheLookup, HttpResponseCache};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::request_optimizer::{
    optimize_request_headers_for_target, strip_tracking_params_from_url,
};
use crate::service::{current_utc_time_str, ProxyGuardService};
use std::io::{Read, Write};
use std::net::TcpStream;

const MAX_HTTP_FAILOVER_ATTEMPTS: usize = 5;

fn ensure_absolute_form_for_http_proxy(headers: &[u8], target: &str) -> Vec<u8> {
    let Ok(s) = std::str::from_utf8(headers) else {
        return headers.to_vec();
    };
    let Some((req_line, rest)) = s.split_once("\r\n") else {
        return headers.to_vec();
    };
    let mut parts = req_line.splitn(3, ' ');
    let Some(method) = parts.next() else {
        return headers.to_vec();
    };
    let Some(raw_uri) = parts.next() else {
        return headers.to_vec();
    };
    let Some(version) = parts.next() else {
        return headers.to_vec();
    };
    if raw_uri.starts_with('/') && (target.starts_with("http://") || target.starts_with("https://"))
    {
        format!("{method} {target} {version}\r\n{rest}").into_bytes()
    } else {
        headers.to_vec()
    }
}

fn strip_header_case_insensitive(headers: Vec<u8>, name_lower: &str) -> Vec<u8> {
    let Ok(s) = std::str::from_utf8(&headers) else {
        return headers;
    };
    let mut out = String::with_capacity(s.len());
    for (idx, line) in s.split("\r\n").enumerate() {
        if idx > 0 {
            if let Some((k, _)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case(name_lower) {
                    continue;
                }
            }
        }
        if !out.is_empty() {
            out.push_str("\r\n");
        }
        out.push_str(line);
    }
    out.into_bytes()
}

fn build_upstream_request_headers(
    headers: &[u8],
    target: &str,
    proxy_opt: Option<&UpstreamProxy>,
) -> Vec<u8> {
    let via_http_proxy = matches!(
        proxy_opt.map(|p| p.protocol),
        Some(ProxyProtocol::Http | ProxyProtocol::Https)
    );
    let prepared = if via_http_proxy {
        ensure_absolute_form_for_http_proxy(headers, target)
    } else {
        headers.to_vec()
    };
    let mut optimized = optimize_request_headers_for_target(&prepared, via_http_proxy);
    let Some(proxy) =
        proxy_opt.filter(|p| matches!(p.protocol, ProxyProtocol::Http | ProxyProtocol::Https))
    else {
        return optimized;
    };

    if let Some(ref a) = proxy.auth {
        let creds = format!("{}:{}", a.username, a.password);
        let auth_line = format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(creds.as_bytes())
        );
        optimized = inject_header_before_end(optimized, &auth_line);
    }
    optimized
}

fn inject_header_before_end(mut headers: Vec<u8>, header_line: &str) -> Vec<u8> {
    if headers.ends_with(b"\r\n\r\n") {
        let insert_pos = headers.len() - 2;
        let mut new_hdr = Vec::with_capacity(headers.len() + header_line.len());
        new_hdr.extend_from_slice(&headers[..insert_pos]);
        new_hdr.extend_from_slice(header_line.as_bytes());
        new_hdr.extend_from_slice(b"\r\n");
        headers = new_hdr;
    } else if headers.ends_with(b"\n\n") {
        let insert_pos = headers.len() - 1;
        let clean_line = header_line.trim_end_matches(['\r', '\n']);
        let mut new_hdr = Vec::with_capacity(headers.len() + clean_line.len() + 1);
        new_hdr.extend_from_slice(&headers[..insert_pos]);
        new_hdr.extend_from_slice(clean_line.as_bytes());
        new_hdr.extend_from_slice(b"\n\n");
        headers = new_hdr;
    }
    headers
}

fn record_http_upstream_failure(
    service: &ProxyGuardService,
    proxy_id: &str,
    query: &ProxySelectionQuery,
    reason: &str,
) {
    if let Some(ref prov) = query.provider {
        if let Some(ref cip) = query.client_ip {
            service.record_proxy_client_failure(proxy_id, cip, Some(prov), Some(reason));
        }
        service.record_provider_proxy_outcome(proxy_id, prov, false);
        service.invalidate_client_provider_lease(
            query.client_ip.as_deref(),
            query.session_id.as_deref(),
            prov,
        );
    } else {
        service.record_proxy_failure_with_reason(proxy_id, Some(reason));
    }
}

fn record_http_rate_limit(
    service: &ProxyGuardService,
    proxy_id: &str,
    code: u16,
    query: &ProxySelectionQuery,
) {
    if let Some(ref prov) = query.provider {
        service.record_provider_rate_limit_cooldown(proxy_id, prov);
        service.invalidate_client_provider_lease(
            query.client_ip.as_deref(),
            query.session_id.as_deref(),
            prov,
        );
    } else {
        service.record_proxy_rate_limit_cooldown(
            proxy_id,
            code,
            Some(&format!("HTTP {code} rate-limit / anti-bot block")),
        );
    }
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
    if attempt_query.provider.is_none() {
        if !force_round_robin && is_shared_captcha_host(&target_host_port) {
            attempt_query.provider = service.resolve_active_lease_provider(
                attempt_query.client_ip.as_deref(),
                attempt_query.session_id.as_deref(),
            );
        }
        if attempt_query.provider.is_none() {
            if let Some(inferred) = infer_provider_from_host(&target_host_port) {
                attempt_query.provider = Some(inferred.into_owned());
            }
        }
    }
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
                    service.log_request(RequestLogEntry {
                        id: format!("err_http_{target_host_port}"),
                        timestamp: current_utc_time_str(),
                        method: method.to_ascii_uppercase(),
                        url: target.to_string(),
                        host: target_host_port.clone(),
                        action: "Upstream Failed (502)".to_string(),
                        category: "ProxyError".to_string(),
                        reason: format!("Direct TCP connect failed to {target_host_port}"),
                        bytes_saved: 0,
                        client_ip: client_ip.clone(),
                        upstream_proxy: None,
                    });
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    return;
                }
            },
            RuleAction::RoutePool(pool_name) => {
                let mut pool_query = attempt_query.clone();
                pool_query.pool = Some(pool_name.clone());
                match dial_named_pool_upstream(service, &pool_query, &target_host_port) {
                    Some((s, p, guard)) => (s, Some(p), pool_name.clone(), Some(guard)),
                    None => {
                        if let Some((ref chunk_retry, tx_retry)) = last_retryable_chunk {
                            service.record_upstream_transfer(
                                pool_name,
                                tx_retry,
                                chunk_retry.len() as u64,
                            );
                            let _ = client.write_all(chunk_retry);
                            let _ = client.flush();
                            return;
                        }
                        service.log_request(RequestLogEntry {
                            id: format!("err_http_{pool_name}"),
                            timestamp: current_utc_time_str(),
                            method: method.to_ascii_uppercase(),
                            url: target.to_string(),
                            host: target_host_port.clone(),
                            action: "Upstream Failed (502)".to_string(),
                            category: "ProxyError".to_string(),
                            reason: format!(
                                "All upstream proxies in pool '{pool_name}' failed or unavailable"
                            ),
                            bytes_saved: 0,
                            client_ip: client_ip.clone(),
                            upstream_proxy: None,
                        });
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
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
                        if let Some((ref chunk_retry, tx_retry)) = last_retryable_chunk {
                            service.record_upstream_transfer(
                                &label,
                                tx_retry,
                                chunk_retry.len() as u64,
                            );
                            let _ = client.write_all(chunk_retry);
                            let _ = client.flush();
                            return;
                        }
                        service.log_request(RequestLogEntry {
                            id: format!("err_http_{target_host_port}"),
                            timestamp: current_utc_time_str(),
                            method: method.to_ascii_uppercase(),
                            url: target.to_string(),
                            host: target_host_port.clone(),
                            action: "Upstream Failed (502)".to_string(),
                            category: "ProxyError".to_string(),
                            reason: format!(
                                "Upstream proxy dial failed for {target_host_port} (pool={label})"
                            ),
                            bytes_saved: 0,
                            client_ip: client_ip.clone(),
                            upstream_proxy: None,
                        });
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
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
                || matches!(
                    pool_label.trim().to_ascii_lowercase().as_str(),
                    "residential" | "resi"
                ));
        let max_resi_rx = is_resi_route.then_some(DEFAULT_RESI_MAX_PAYLOAD_BYTES);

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

        let Ok(streamed_body_tx) =
            forward_request_body(client, &mut upstream, header_bytes, body_prefix)
        else {
            if let Some(ref proxy) = proxy_opt {
                record_http_upstream_failure(
                    service,
                    &proxy.id,
                    &attempt_query,
                    "Failed to forward HTTP request body to upstream proxy",
                );
            }
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        };
        bytes_tx = bytes_tx.saturating_add(streamed_body_tx);
        let _ = upstream.flush();

        let cache_cfg = cache.config();
        let max_capture = if cacheable {
            cache_cfg.max_body_bytes.saturating_add(16_384)
        } else {
            0
        };

        if let (Some(key), Some((_, cached_raw))) = (&cache_key, revalidate_state.as_ref()) {
            match read_bounded_response(&mut upstream, max_capture.max(65536)) {
                BoundedResponseRead::Complete(resp_bytes) => {
                    let rx = resp_bytes.len() as u64;
                    if is_http_407_prefix(&resp_bytes) {
                        if let Some(ref proxy) = proxy_opt {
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
                            if attempt + 1 < max_attempts && !has_streaming_body {
                                attempt_query.exclude_ids.push(proxy.id.clone());
                                last_retryable_chunk = Some((resp_bytes, bytes_tx));
                                continue;
                            }
                        }
                    } else if let Some(code) = detect_http_rate_limit_status(&resp_bytes) {
                        if let Some(ref proxy) = proxy_opt {
                            record_http_rate_limit(service, &proxy.id, code, &attempt_query);
                            if attempt + 1 < max_attempts && !has_streaming_body {
                                attempt_query.exclude_ids.push(proxy.id.clone());
                                last_retryable_chunk = Some((resp_bytes, bytes_tx));
                                continue;
                            }
                        }
                    } else if let Some(ref proxy) = proxy_opt {
                        service.record_proxy_result(&proxy.id, true);
                        if let Some(ref prov) = attempt_query.provider {
                            service.record_provider_proxy_outcome(&proxy.id, prov, true);
                        }
                    }
                    if is_resi_route {
                        if let Some(reason) =
                            detect_heavy_media_http_response(&resp_bytes, max_resi_rx)
                        {
                            service.record_upstream_transfer(&pool_label, bytes_tx, rx);
                            service.record_aborted_heavy_stream(5_000_000);
                            send_heavy_media_aborted_response(client, reason);
                            return;
                        }
                    }
                    service.record_upstream_transfer(&pool_label, bytes_tx, rx);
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
                            service.record_upstream_transfer(
                                &pool_label,
                                bytes_tx,
                                prefix_bytes.len() as u64,
                            );
                            service.record_aborted_heavy_stream(5_000_000);
                            send_heavy_media_aborted_response(client, reason);
                            return;
                        }
                    }
                    if let Some(ref proxy) = proxy_opt {
                        service.record_proxy_result(&proxy.id, true);
                    }
                    let (bytes_rx, _, _, aborted) = pipe_response_with_prefix(
                        &prefix_bytes,
                        &mut upstream,
                        client,
                        0,
                        max_resi_rx,
                    );
                    service.record_upstream_transfer(&pool_label, bytes_tx, bytes_rx);
                    if aborted {
                        service.record_aborted_heavy_stream(5_000_000);
                    }
                    return;
                }
                BoundedResponseRead::IoError => {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    return;
                }
            }
        }

        // Peek the first chunk before writing to client so HTTP 407 / 429 / 403 & Layer-2 Media Guard run first
        let mut first_buf = [0u8; 4096];
        let first_n: usize = upstream.read(&mut first_buf).unwrap_or_default();

        if first_n == 0 {
            if let Some(ref proxy) = proxy_opt {
                record_http_upstream_failure(
                    service,
                    &proxy.id,
                    &attempt_query,
                    "Empty response from upstream proxy",
                );
                if attempt + 1 < max_attempts && !has_streaming_body {
                    attempt_query.exclude_ids.push(proxy.id.clone());
                    continue;
                }
            }
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }

        if is_http_407_prefix(&first_buf[..first_n]) {
            if let Some(ref proxy) = proxy_opt {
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
                if attempt + 1 < max_attempts && !has_streaming_body {
                    attempt_query.exclude_ids.push(proxy.id.clone());
                    last_retryable_chunk = Some((first_buf[..first_n].to_vec(), bytes_tx));
                    continue;
                }
            }
        } else if let Some(code) = detect_http_rate_limit_status(&first_buf[..first_n]) {
            if let Some(ref proxy) = proxy_opt {
                record_http_rate_limit(service, &proxy.id, code, &attempt_query);
                if attempt + 1 < max_attempts && !has_streaming_body {
                    attempt_query.exclude_ids.push(proxy.id.clone());
                    last_retryable_chunk = Some((first_buf[..first_n].to_vec(), bytes_tx));
                    continue;
                }
            }
        } else if let Some(ref proxy) = proxy_opt {
            service.record_proxy_result(&proxy.id, true);
            if let Some(ref prov) = attempt_query.provider {
                service.record_provider_proxy_outcome(&proxy.id, prov, true);
            }
        }

        // When the first read stopped at the header terminator, pull one more chunk so
        // Layer-2 magic-byte detection still runs if TCP split headers and body.
        let mut probed_chunk = Vec::new();
        if is_resi_route && needs_first_body_probe(&first_buf[..first_n], method) {
            let mut probe_buf = [0u8; 4096];
            let probe_n = upstream.read(&mut probe_buf).unwrap_or_default();
            if probe_n > 0 {
                probed_chunk.reserve(first_n + probe_n);
                probed_chunk.extend_from_slice(&first_buf[..first_n]);
                probed_chunk.extend_from_slice(&probe_buf[..probe_n]);
            }
        }
        let prefix: &[u8] = if probed_chunk.is_empty() {
            &first_buf[..first_n]
        } else {
            &probed_chunk
        };

        if is_resi_route {
            if let Some(reason) = detect_heavy_media_http_response(prefix, max_resi_rx) {
                service.record_upstream_transfer(&pool_label, bytes_tx, prefix.len() as u64);
                service.record_aborted_heavy_stream(5_000_000);
                service.log_request(RequestLogEntry {
                    id: format!("abort_http_{target_host_port}"),
                    timestamp: current_utc_time_str(),
                    method: method.to_ascii_uppercase(),
                    url: target.to_string(),
                    host: target_host_port,
                    action: "Blocked Heavy Media (204)".to_string(),
                    category: "Layer2MediaGuard".to_string(),
                    reason: format!("Aborted RESI response ({reason}) before body pipe"),
                    bytes_saved: 5_000_000,
                    client_ip,
                    upstream_proxy: proxy_opt.as_ref().map(|p| p.id.clone()),
                });
                send_heavy_media_aborted_response(client, reason);
                return;
            }
        }

        let (bytes_rx, captured_opt, saw_407, aborted) =
            pipe_response_with_prefix(prefix, &mut upstream, client, max_capture, max_resi_rx);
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

/// Dials strictly from the requested named pool (fail-closed) with per-proxy concurrency slot checks.
fn dial_named_pool_upstream<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    target_host_port: &str,
) -> Option<(UpstreamStream, UpstreamProxy, ProxySlotGuard<'a>)> {
    let mut local_query = query.clone();
    for _ in 0..MAX_HTTP_FAILOVER_ATTEMPTS {
        let proxy = service.select_proxy(&local_query)?;
        let Some(slot_guard) = ProxySlotGuard::try_acquire(service, &proxy.id) else {
            local_query.exclude_ids.push(proxy.id.clone());
            continue;
        };
        match try_dial_proxy(&proxy, target_host_port) {
            Ok(stream) => return Some((stream, proxy, slot_guard)),
            Err(reason) => {
                drop(slot_guard);
                record_http_upstream_failure(service, &proxy.id, &local_query, &reason);
                local_query.exclude_ids.push(proxy.id.clone());
            }
        }
    }
    None
}

fn try_dial_proxy(proxy: &UpstreamProxy, target_host_port: &str) -> Result<UpstreamStream, String> {
    let addr = format!("{}:{}", proxy.host, proxy.port);
    let stream =
        try_connect_socket(&addr).ok_or_else(|| "Upstream proxy TCP dial failed".to_string())?;
    match proxy.protocol {
        ProxyProtocol::Socks5 => {
            let (th, port_num) = split_host_port(target_host_port, 80);
            perform_socks5_connect(stream, th, port_num, proxy.auth.as_ref())
                .map(UpstreamStream::Plain)
                .ok_or_else(|| "Upstream SOCKS5 handshake failed".to_string())
        }
        ProxyProtocol::Https => UpstreamStream::connect_tls(stream, &proxy.host),
        ProxyProtocol::Http => Ok(UpstreamStream::Plain(stream)),
    }
}

/// Connects to upstream with multi-proxy selection, concurrency slot limiting, and automatic failover retry.
fn dial_upstream<'a>(
    service: &'a ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_url: Option<&str>,
    target_host_port: &str,
) -> Option<(
    UpstreamStream,
    Option<UpstreamProxy>,
    Option<ProxySlotGuard<'a>>,
)> {
    let mut local_query = query.clone();
    for _ in 0..MAX_HTTP_FAILOVER_ATTEMPTS {
        let Some(proxy) = service.select_proxy(&local_query) else {
            break;
        };
        let Some(slot_guard) = ProxySlotGuard::try_acquire(service, &proxy.id) else {
            local_query.exclude_ids.push(proxy.id.clone());
            continue;
        };
        match try_dial_proxy(&proxy, target_host_port) {
            Ok(stream) => return Some((stream, Some(proxy), Some(slot_guard))),
            Err(reason) => {
                drop(slot_guard);
                record_http_upstream_failure(service, &proxy.id, &local_query, &reason);
                local_query.exclude_ids.push(proxy.id.clone());
            }
        }
    }

    if !service.has_proxies() {
        if let Some(up) = fallback_url {
            if let Ok(parsed) = UpstreamProxy::parse(up, None, None, None) {
                if let Ok(stream) = try_dial_proxy(&parsed, target_host_port) {
                    return Some((stream, Some(parsed), None));
                }
            }
        }

        return try_connect_target_socket(target_host_port)
            .map(|s| (UpstreamStream::Plain(s), None, None));
    }
    None
}
