//! HTTP Request Handler and Upstream Forwarding.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.

use super::http_stream::{
    forward_request_body, pipe_response, read_bounded_response, send_blocked_response,
};
use super::upstream_stream::UpstreamStream;
use super::utils::{
    base64_encode, extract_host_port, perform_socks5_connect, split_host_port, try_connect_socket,
    try_connect_target_socket,
};
use crate::domain::{
    ProxyProtocol, ProxySelectionQuery, RequestLogEntry, RuleAction, UpstreamProxy,
};
use crate::http_cache::{is_not_modified_response, CacheLookup, HttpResponseCache};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::request_optimizer::optimize_request_headers;
use crate::service::{current_utc_time_str, ProxyGuardService};
use std::io::Write;
use std::net::{Shutdown, TcpStream};

fn inject_proxy_auth(headers: &[u8], proxy_opt: Option<&UpstreamProxy>) -> Vec<u8> {
    let mut optimized = optimize_request_headers(headers);
    let proxy = match proxy_opt {
        Some(p) if matches!(p.protocol, ProxyProtocol::Http | ProxyProtocol::Https) => p,
        _ => return optimized,
    };

    if let Some(ref a) = proxy.auth {
        let creds = format!("{}:{}", a.username, a.password);
        let auth_line = format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(creds.as_bytes())
        );
        if optimized.ends_with(b"\r\n\r\n") {
            let insert_pos = optimized.len() - 2;
            let mut new_hdr = Vec::with_capacity(optimized.len() + auth_line.len());
            new_hdr.extend_from_slice(&optimized[..insert_pos]);
            new_hdr.extend_from_slice(auth_line.as_bytes());
            new_hdr.extend_from_slice(b"\r\n");
            optimized = new_hdr;
        }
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
    }
    headers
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
    let decision = service.evaluate_url_with_client(target, method, None, client_ip.as_deref());
    if decision.is_blocked() {
        send_blocked_response(client, &decision);
        return;
    }

    // Safe HTTP Response Cache (opt-in, strictly no MITM, bypasses auth/write/sensitive paths)
    let cache = service.http_cache();
    let cacheable = cache.is_request_cacheable(method, target, header_bytes);
    let cache_key = if cacheable {
        Some(HttpResponseCache::cache_key(method, target))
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
    let (mut upstream, proxy_opt, pool_label): (UpstreamStream, Option<UpstreamProxy>, String) =
        match &decision.action {
            RuleAction::BypassDirect => match try_connect_target_socket(&target_host_port) {
                Some(s) => (UpstreamStream::Plain(s), None, "direct".to_string()),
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
                let mut pool_query = query.clone();
                pool_query.pool = Some(pool_name.clone());
                match dial_named_pool_upstream(service, &pool_query, &target_host_port) {
                    Some((s, p)) => (s, Some(p), pool_name.clone()),
                    None => {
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
                let label = query.pool.clone().unwrap_or_else(|| "default".to_string());
                match dial_upstream(
                    service,
                    query,
                    fallback_upstream.as_deref(),
                    &target_host_port,
                ) {
                    Some((s, p)) => (s, p, label),
                    None => {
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

    let mut optimized_headers = inject_proxy_auth(header_bytes, proxy_opt.as_ref());
    if let Some((ref etag, _)) = revalidate_state {
        optimized_headers =
            inject_header_before_end(optimized_headers, &format!("If-None-Match: {etag}\r\n"));
    }

    let mut bytes_tx = optimized_headers.len() as u64;
    if upstream.write_all(&optimized_headers).is_err() {
        if let Some(ref proxy) = proxy_opt {
            service.record_proxy_failure_with_reason(
                &proxy.id,
                Some("Failed to write HTTP request headers to upstream proxy"),
            );
        }
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    }

    if forward_request_body(client, &mut upstream, header_bytes, body_prefix).is_err() {
        if let Some(ref proxy) = proxy_opt {
            service.record_proxy_failure_with_reason(
                &proxy.id,
                Some("Failed to forward HTTP request body to upstream proxy"),
            );
        }
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    }
    bytes_tx = bytes_tx.saturating_add(body_prefix.len() as u64);

    if let Some(ref proxy) = proxy_opt {
        service.record_proxy_result(&proxy.id, true);
    }

    let _ = upstream.flush();
    let _ = client.shutdown(Shutdown::Read);
    upstream.shutdown_write();

    let cache_cfg = cache.config();
    let max_capture = if cacheable {
        cache_cfg.max_body_bytes.saturating_add(16_384)
    } else {
        0
    };

    if let (Some(key), Some((_, cached_raw))) = (&cache_key, revalidate_state) {
        if let Some(resp_bytes) = read_bounded_response(&mut upstream, max_capture.max(65536)) {
            let rx = resp_bytes.len() as u64;
            service.record_upstream_transfer(&pool_label, bytes_tx, rx);
            if is_not_modified_response(&resp_bytes) {
                let served = cache
                    .refresh_not_modified(key, target)
                    .map(|e| e.raw_response)
                    .unwrap_or(cached_raw);
                let _ = client.write_all(&served);
                let _ = client.flush();
                service.record_cache_hit(served.len() as u64);
                return;
            }
            cache.store(key, target, &resp_bytes);
            let _ = client.write_all(&resp_bytes);
            let _ = client.flush();
            return;
        }
    }

    let (bytes_rx, captured_opt, saw_407) = pipe_response(&mut upstream, client, max_capture);
    if saw_407 {
        if let Some(ref proxy) = proxy_opt {
            service.record_proxy_auth_failure_with_reason(
                &proxy.id,
                Some("HTTP 407 Proxy Authentication Required"),
            );
        }
    }
    service.record_upstream_transfer(&pool_label, bytes_tx, bytes_rx);
    if !saw_407 {
        if let (Some(key), Some(captured)) = (cache_key, captured_opt) {
            cache.store(&key, target, &captured);
        }
    }
}

/// Dials strictly from the requested named pool (fail-closed).
fn dial_named_pool_upstream(
    service: &ProxyGuardService,
    query: &ProxySelectionQuery,
    target_host_port: &str,
) -> Option<(UpstreamStream, UpstreamProxy)> {
    let proxy = service.select_proxy(query)?;
    match try_dial_proxy(&proxy, target_host_port) {
        Ok(stream) => return Some((stream, proxy)),
        Err(reason) => service.record_proxy_failure_with_reason(&proxy.id, Some(&reason)),
    }
    if let Some(fallback_proxy) = service.select_fallback(&proxy.id, query) {
        match try_dial_proxy(&fallback_proxy, target_host_port) {
            Ok(stream) => return Some((stream, fallback_proxy)),
            Err(reason) => {
                service.record_proxy_failure_with_reason(&fallback_proxy.id, Some(&reason));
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

/// Connects to upstream with multi-proxy selection and automatic failover retry.
fn dial_upstream(
    service: &ProxyGuardService,
    query: &ProxySelectionQuery,
    fallback_url: Option<&str>,
    target_host_port: &str,
) -> Option<(UpstreamStream, Option<UpstreamProxy>)> {
    if let Some(proxy) = service.select_proxy(query) {
        match try_dial_proxy(&proxy, target_host_port) {
            Ok(stream) => return Some((stream, Some(proxy))),
            Err(reason) => service.record_proxy_failure_with_reason(&proxy.id, Some(&reason)),
        }
        if let Some(fallback_proxy) = service.select_fallback(&proxy.id, query) {
            match try_dial_proxy(&fallback_proxy, target_host_port) {
                Ok(stream) => return Some((stream, Some(fallback_proxy))),
                Err(reason) => {
                    service.record_proxy_failure_with_reason(&fallback_proxy.id, Some(&reason));
                }
            }
        }
    }

    if let Some(up) = fallback_url {
        if let Ok(parsed) = UpstreamProxy::parse(up, None, None, None) {
            if let Ok(stream) = try_dial_proxy(&parsed, target_host_port) {
                return Some((stream, Some(parsed)));
            }
        }
    }

    try_connect_target_socket(target_host_port).map(|s| (UpstreamStream::Plain(s), None))
}
