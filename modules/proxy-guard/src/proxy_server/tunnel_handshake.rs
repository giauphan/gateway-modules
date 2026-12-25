//! Upstream `CONNECT` / `SOCKS5` Handshake Execution and Failure Attribution.
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::tunnel_handshake`).
//! Extracted from `tunnel_dial.rs` to keep every module below `< 800` LOC and clearly
//! distinguish dead upstream proxy ingress sockets (`ConnectError::ProxyTcpUnreachable`)
//! from per-session residential exit-router rejections (`ConnectError::Other`).

use super::upstream_stream::UpstreamStream;
use super::utils::{base64_encode, find_header_end, split_host_port, try_connect_socket};
use crate::domain::{
    is_permanent_tls_cert_error, ProxyAuth, ProxyProtocol, ProxySelectionQuery, UpstreamProxy,
};
use crate::ports::ProxyPoolManagementPort;
use crate::service::ProxyGuardService;
use std::borrow::Cow;
use std::io::{Read, Write};
use std::time::Duration;

const RESI_SOCKS5_FAST_CUT_TIMEOUT: Duration = Duration::from_millis(3_200);
const GROUP_HOST_FAILURE_QUARANTINE_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ConnectError {
    Auth407,
    ProxyTcpUnreachable,
    TlsFailed(String),
    Other,
}

pub(super) fn perform_connect_handshake(
    mut stream: UpstreamStream,
    host_port: &str,
    auth: Option<&ProxyAuth>,
) -> Result<(UpstreamStream, Vec<u8>), ConnectError> {
    let auth_hdr = auth.map_or_else(String::new, |a| {
        let creds = format!("{}:{}", a.username, a.password);
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(creds.as_bytes())
        )
    });

    let connect_req =
        format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n{auth_hdr}\r\n");
    if stream
        .write_all(connect_req.as_bytes())
        .and_then(|()| stream.flush())
        .is_err()
    {
        return Err(ConnectError::Other);
    }

    let mut resp_header_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let mut total_consumed = 0usize;
    loop {
        while find_header_end(&resp_header_buf).is_none() {
            if total_consumed.saturating_add(resp_header_buf.len()) >= 16384 {
                return Err(ConnectError::Other);
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return Err(ConnectError::Other),
                Ok(n) => resp_header_buf.extend_from_slice(&chunk[..n]),
            }
        }
        let resp_end = find_header_end(&resp_header_buf).ok_or(ConnectError::Other)?;
        let header_str = String::from_utf8_lossy(&resp_header_buf[..resp_end]);
        let mut status_parts = header_str.lines().next().unwrap_or("").split_whitespace();
        let proto = status_parts.next().unwrap_or("");
        let status_code = status_parts.next().unwrap_or("");
        if !proto.starts_with("HTTP/") {
            return Err(ConnectError::Other);
        }
        let is_1xx = status_code.len() == 3
            && status_code.starts_with('1')
            && status_code.bytes().all(|b| b.is_ascii_digit());
        if is_1xx {
            total_consumed = total_consumed.saturating_add(resp_end);
            resp_header_buf.drain(..resp_end);
            continue;
        }
        if status_code == "407" {
            return Err(ConnectError::Auth407);
        }
        let is_2xx = status_code.len() == 3
            && status_code.starts_with('2')
            && status_code.bytes().all(|b| b.is_ascii_digit());
        if is_2xx {
            stream.set_read_timeout(Some(Duration::from_secs(15)));
            stream.set_write_timeout(Some(Duration::from_secs(15)));
            return Ok((stream, resp_header_buf[resp_end..].to_vec()));
        }
        return Err(ConnectError::Other);
    }
}

pub(super) fn try_dial_connect_proxy(
    proxy: &UpstreamProxy,
    host_port: &str,
) -> Result<(UpstreamStream, Vec<u8>), ConnectError> {
    if let Some(prewarmed) = super::upstream_pool::try_checkout_prewarmed(proxy) {
        match (proxy.protocol, prewarmed) {
            (ProxyProtocol::Socks5, UpstreamStream::Plain(pre_tcp)) => {
                let (th, port_num) = split_host_port(host_port, 443);
                match super::utils::perform_socks5_connect_with_greeting(
                    pre_tcp,
                    th,
                    port_num,
                    proxy.auth.as_ref(),
                    true,
                ) {
                    Ok(s) => return Ok((UpstreamStream::Plain(s), Vec::new())),
                    Err((true, _)) => return Err(ConnectError::Auth407),
                    Err((false, _)) => {}
                }
            }
            (ProxyProtocol::Http | ProxyProtocol::Https, pre_stream) => {
                match perform_connect_handshake(pre_stream, host_port, proxy.auth.as_ref()) {
                    Ok(established) => return Ok(established),
                    Err(ConnectError::Auth407) => return Err(ConnectError::Auth407),
                    Err(_) => {}
                }
            }
            _ => {}
        }
    }

    let addr = format!("{}:{}", proxy.host, proxy.port);
    let stream = try_connect_socket(&addr).ok_or(ConnectError::ProxyTcpUnreachable)?;
    if proxy.can_rotate_exit_session() {
        let _ = stream.set_read_timeout(Some(RESI_SOCKS5_FAST_CUT_TIMEOUT));
        let _ = stream.set_write_timeout(Some(RESI_SOCKS5_FAST_CUT_TIMEOUT));
    }
    let res = match proxy.protocol {
        ProxyProtocol::Socks5 => {
            let (th, port_num) = split_host_port(host_port, 443);
            match super::utils::perform_socks5_connect_detailed(
                stream,
                th,
                port_num,
                proxy.auth.as_ref(),
            ) {
                Ok(s) => Ok((UpstreamStream::Plain(s), Vec::new())),
                Err((true, _)) => Err(ConnectError::Auth407),
                Err((false, _)) => Err(ConnectError::Other),
            }
        }
        ProxyProtocol::Https => {
            let tls_stream =
                UpstreamStream::connect_tls_with_sni(stream, &proxy.host, proxy.tls_server_name())
                    .map_err(ConnectError::TlsFailed)?;
            perform_connect_handshake(tls_stream, host_port, proxy.auth.as_ref())
        }
        ProxyProtocol::Http => perform_connect_handshake(
            UpstreamStream::Plain(stream),
            host_port,
            proxy.auth.as_ref(),
        ),
    };
    if res.is_ok() {
        super::upstream_pool::schedule_background_prewarm(proxy);
    }
    res
}

pub(super) fn record_connect_failure(
    service: &ProxyGuardService,
    proxy: &UpstreamProxy,
    err: ConnectError,
    query: &ProxySelectionQuery,
) {
    match err {
        ConnectError::Auth407 => service.record_proxy_auth_failure_with_reason(
            &proxy.id,
            Some("HTTP 407 Proxy Authentication Required (CONNECT)"),
        ),
        ConnectError::TlsFailed(ref msg) if is_permanent_tls_cert_error(msg) => {
            service.record_permanent_tls_cert_failure(proxy, query, msg);
        }
        other if proxy.is_group_proxy_member() => {
            let _ = other;
            service.record_group_host_health(
                &proxy.id,
                &[(
                    proxy.host.clone(),
                    false,
                    GROUP_HOST_FAILURE_QUARANTINE_SECS,
                )],
            );
            let concrete_id = proxy.concrete_id();
            if let Some(ref prov) = query.provider {
                if let Some(ref cip) = query.client_ip {
                    service.record_proxy_client_failure(
                        &concrete_id,
                        cip,
                        Some(prov),
                        Some("Upstream group host CONNECT dial/handshake failed"),
                    );
                }
                service.record_provider_proxy_outcome(&concrete_id, prov, false);
            }
        }
        ConnectError::ProxyTcpUnreachable => {
            let reason = format!(
                "Failed to connect to proxy {}:{} (upstream proxy ingress TCP unreachable)",
                proxy.host, proxy.port
            );
            service.invalidate_proxy_exit_ip(&proxy.id, None);
            if let Some(ref prov) = query.provider {
                service.record_provider_proxy_outcome(&proxy.id, prov, false);
            }
            service.record_proxy_failure_with_reason(&proxy.id, Some(&reason));
        }
        other => {
            let reason = match other {
                ConnectError::TlsFailed(msg) => Cow::Owned(msg),
                ConnectError::Other | ConnectError::Auth407 | ConnectError::ProxyTcpUnreachable => {
                    Cow::Borrowed("Upstream CONNECT tunnel dial/handshake failed")
                }
            };
            let concrete_id = proxy.concrete_id();
            if proxy.can_rotate_exit_session() {
                service.rotate_dirty_resi_session(
                    query.effective_session_id(),
                    Some(&concrete_id),
                    None,
                );
            }
            let single_rotatable_gw = service.is_single_rotating_session_gateway(proxy, query);
            service.invalidate_proxy_exit_ip(&proxy.id, None);
            if single_rotatable_gw || proxy.can_rotate_exit_session() {
                if let Some(ref prov) = query.provider {
                    service.record_provider_proxy_outcome(&concrete_id, prov, false);
                }
                if proxy.is_loopback_host() {
                    service.record_proxy_failure_with_reason(&proxy.id, Some(&reason));
                }
            } else if let Some(ref prov) = query.provider {
                if let Some(ref cip) = query.client_ip {
                    service.record_proxy_client_failure(&proxy.id, cip, Some(prov), Some(&reason));
                }
                service.record_provider_proxy_outcome(&proxy.id, prov, false);
                if proxy.is_loopback_host() {
                    service.record_proxy_failure_with_reason(&proxy.id, Some(&reason));
                }
            } else {
                service.record_proxy_failure_with_reason(&proxy.id, Some(&reason));
            }
        }
    }
    if let Some(ref prov) = query.provider {
        service.invalidate_client_provider_lease(
            query.client_ip.as_deref(),
            query.session_id.as_deref(),
            prov,
        );
    }
}
