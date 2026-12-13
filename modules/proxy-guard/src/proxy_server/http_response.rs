//! HTTP Upstream Response Handling, Retry Evaluation, RESI Aborts, and ETag Revalidation.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer (`proxy_server`).

use super::http_dial::record_http_rate_limit;
use super::http_stream::{
    detect_heavy_media_http_response, detect_http_block_status, is_http_407_prefix,
    pipe_response_with_prefix, read_bounded_response, send_heavy_media_aborted_response,
    BoundedResponseRead, ResiQuotas, UpstreamBlockStatus, DEFAULT_RESI_MAX_PAYLOAD_BYTES,
};
use super::upstream_stream::UpstreamStream;
use crate::domain::{ProxySelectionQuery, RequestLogEntry, UpstreamProxy};
use crate::http_cache::{is_cached_response_encoding_compatible, is_not_modified_response};
use crate::ports::{HttpCachePort, MetricsPort, ProxyPoolManagementPort};
use crate::service::{
    current_utc_time_str, ProxyGuardService, MAX_CONSECUTIVE_403_BEFORE_FAIL_FAST,
};
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;

pub(super) enum RevalidationOutcome {
    Retry(Vec<u8>, u64),
    Completed,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn should_retry_upstream_status(
    service: &ProxyGuardService,
    proxy_opt: Option<&UpstreamProxy>,
    attempt_query: &mut ProxySelectionQuery,
    resp_chunk: &[u8],
    can_retry: bool,
    resi_quotas: &ResiQuotas,
    bytes_tx: u64,
    consecutive_403_in_flow: &mut u32,
) -> bool {
    let caller_scope = attempt_query
        .effective_session_id()
        .or(attempt_query.client_ip.as_deref());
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
    } else if let Some(block_status) = detect_http_block_status(resp_chunk) {
        if let Some(proxy) = proxy_opt {
            record_http_rate_limit(service, &proxy.id, block_status.code(), attempt_query);
            match block_status {
                UpstreamBlockStatus::RateLimited429 => {
                    if can_retry {
                        resi_quotas.deduct(bytes_tx.saturating_add(resp_chunk.len() as u64));
                        attempt_query.exclude_ids.push(proxy.id.clone());
                        return true;
                    }
                }
                UpstreamBlockStatus::Forbidden403 => {
                    *consecutive_403_in_flow = consecutive_403_in_flow.saturating_add(1);
                    let (_count, provider_fail_fast) = service.record_provider_403(
                        attempt_query.provider.as_deref(),
                        caller_scope,
                        Some(&proxy.id),
                    );
                    let fail_fast = *consecutive_403_in_flow
                        >= MAX_CONSECUTIVE_403_BEFORE_FAIL_FAST
                        || provider_fail_fast;
                    if can_retry && !fail_fast {
                        resi_quotas.deduct(bytes_tx.saturating_add(resp_chunk.len() as u64));
                        attempt_query.exclude_ids.push(proxy.id.clone());
                        return true;
                    }
                }
            }
        }
    } else {
        service.reset_provider_403(attempt_query.provider.as_deref(), caller_scope);
        if let Some(proxy) = proxy_opt {
            service.record_proxy_result(&proxy.id, true);
            if let Some(ref prov) = attempt_query.provider {
                service.record_provider_proxy_outcome(&proxy.id, prov, true);
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_http_502_or_retryable(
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

pub(super) fn estimate_http_abort_saved_bytes(reason: &str, consumed_rx: u64) -> u64 {
    if reason.starts_with("resi-session-quota")
        || reason.starts_with("resi-ip-quota")
        || reason == "resi-request-body-exceeded"
    {
        return 0;
    }
    DEFAULT_RESI_MAX_PAYLOAD_BYTES.saturating_sub(consumed_rx)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn abort_resi_http(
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
    let consumed_rx = transfer.map_or(0, |(_, rx)| rx);
    if let Some((tx, rx)) = transfer {
        service.record_upstream_transfer(pool_label, tx, rx);
        quotas.deduct(tx.saturating_add(rx));
    }
    let saved_bytes = estimate_http_abort_saved_bytes(reason, consumed_rx);
    service.record_aborted_heavy_stream(saved_bytes);
    service.log_request(RequestLogEntry {
        id: format!("abort_http_{host}"),
        timestamp: current_utc_time_str(),
        method: method.to_ascii_uppercase(),
        url: target.to_string(),
        host: host.to_string(),
        action: "Blocked Heavy Media (204)".to_string(),
        category: "Layer2MediaGuard".to_string(),
        reason: format!("Aborted RESI response ({reason}) before body pipe"),
        bytes_saved: saved_bytes,
        client_ip,
        upstream_proxy,
    });
    send_heavy_media_aborted_response(client, reason);
}

pub(super) struct RevalidationContext<'a> {
    pub service: &'a ProxyGuardService,
    pub cache: &'a dyn HttpCachePort,
    pub cache_key: &'a str,
    pub canonical_target: &'a str,
    pub header_bytes: &'a [u8],
    pub cached_raw: &'a Arc<Vec<u8>>,
    pub max_capture: usize,
    pub can_retry: bool,
    pub is_resi_route: bool,
    pub max_resi_rx: Option<u64>,
    pub resi_quotas: &'a ResiQuotas,
    pub pool_label: &'a str,
    pub bytes_tx: u64,
    pub method: &'a str,
    pub target: &'a str,
    pub target_host_port: &'a str,
    pub client_ip: Option<String>,
    pub proxy_id_opt: Option<String>,
}

pub(super) fn handle_bounded_revalidation_response(
    client: &mut TcpStream,
    upstream: &mut UpstreamStream,
    proxy_opt: Option<&UpstreamProxy>,
    attempt_query: &mut ProxySelectionQuery,
    consecutive_403_in_flow: &mut u32,
    ctx: RevalidationContext<'_>,
) -> RevalidationOutcome {
    match read_bounded_response(upstream, ctx.max_capture.max(65536)) {
        BoundedResponseRead::Complete(resp_bytes) => {
            let rx = resp_bytes.len() as u64;
            if should_retry_upstream_status(
                ctx.service,
                proxy_opt,
                attempt_query,
                &resp_bytes,
                ctx.can_retry,
                ctx.resi_quotas,
                ctx.bytes_tx,
                consecutive_403_in_flow,
            ) {
                return RevalidationOutcome::Retry(resp_bytes, ctx.bytes_tx);
            }
            if ctx.is_resi_route {
                if let Some(reason) = detect_heavy_media_http_response(&resp_bytes, ctx.max_resi_rx)
                {
                    abort_resi_http(
                        client,
                        ctx.service,
                        ctx.resi_quotas,
                        ctx.pool_label,
                        Some((ctx.bytes_tx, rx)),
                        ctx.method,
                        ctx.target,
                        ctx.target_host_port,
                        reason,
                        ctx.client_ip,
                        ctx.proxy_id_opt,
                    );
                    return RevalidationOutcome::Completed;
                }
            }
            ctx.service
                .record_upstream_transfer(ctx.pool_label, ctx.bytes_tx, rx);
            ctx.resi_quotas.deduct(ctx.bytes_tx.saturating_add(rx));
            if is_not_modified_response(&resp_bytes) {
                let served = ctx
                    .cache
                    .refresh_not_modified(ctx.cache_key, ctx.canonical_target)
                    .filter(|e| {
                        is_cached_response_encoding_compatible(&e.raw_response, ctx.header_bytes)
                    })
                    .map(|e| e.raw_response)
                    .unwrap_or_else(|| ctx.cached_raw.clone());
                if let Err(e) = client.write_all(&served).and_then(|()| client.flush()) {
                    eprintln!("[proxy-guard] HTTP 304 cached response write failed: {e}");
                }
                ctx.service.record_cache_hit(served.len() as u64);
                return RevalidationOutcome::Completed;
            }
            ctx.cache
                .store(ctx.cache_key, ctx.canonical_target, &resp_bytes);
            if let Err(e) = client.write_all(&resp_bytes).and_then(|()| client.flush()) {
                eprintln!("[proxy-guard] HTTP revalidated response write failed: {e}");
            }
            RevalidationOutcome::Completed
        }
        BoundedResponseRead::Overflow(prefix_bytes) => {
            if ctx.is_resi_route {
                if let Some(reason) =
                    detect_heavy_media_http_response(&prefix_bytes, ctx.max_resi_rx)
                {
                    abort_resi_http(
                        client,
                        ctx.service,
                        ctx.resi_quotas,
                        ctx.pool_label,
                        Some((ctx.bytes_tx, prefix_bytes.len() as u64)),
                        ctx.method,
                        ctx.target,
                        ctx.target_host_port,
                        reason,
                        ctx.client_ip,
                        ctx.proxy_id_opt,
                    );
                    return RevalidationOutcome::Completed;
                }
            }
            if let Some(proxy) = proxy_opt {
                ctx.service.record_proxy_result(&proxy.id, true);
            }
            let pipe_cap = ctx
                .resi_quotas
                .effective_pipe_cap(ctx.max_resi_rx, ctx.bytes_tx);
            if pipe_cap == Some(0) {
                abort_resi_http(
                    client,
                    ctx.service,
                    ctx.resi_quotas,
                    ctx.pool_label,
                    Some((ctx.bytes_tx, prefix_bytes.len() as u64)),
                    ctx.method,
                    ctx.target,
                    ctx.target_host_port,
                    "resi-session-quota-exhausted",
                    ctx.client_ip,
                    ctx.proxy_id_opt,
                );
                return RevalidationOutcome::Completed;
            }
            ctx.resi_quotas.deduct(ctx.bytes_tx);
            let (bytes_rx, _, _, abort_reason) = pipe_response_with_prefix(
                &prefix_bytes,
                upstream,
                client,
                0,
                pipe_cap,
                ctx.is_resi_route.then_some(ctx.resi_quotas),
            );
            ctx.service
                .record_upstream_transfer(ctx.pool_label, ctx.bytes_tx, bytes_rx);
            if let Some(reason) = abort_reason {
                let saved = estimate_http_abort_saved_bytes(reason, bytes_rx);
                ctx.service.record_aborted_heavy_stream(saved);
            }
            RevalidationOutcome::Completed
        }
        BoundedResponseRead::IoError => {
            ctx.resi_quotas.deduct(ctx.bytes_tx);
            if let Err(e) = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n") {
                eprintln!("[proxy-guard] HTTP 502 write failed: {e}");
            }
            RevalidationOutcome::Completed
        }
    }
}
