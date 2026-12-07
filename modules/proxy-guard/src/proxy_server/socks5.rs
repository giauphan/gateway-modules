//! Inbound SOCKS5 (RFC 1928 / RFC 1929) Listener Adapter.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.
//! Shares rule evaluation, upstream pool selection, SSRF protection, failover,
//! and bidirectional splicing with HTTP CONNECT via `tunnel.rs`.

use super::tunnel::{open_connect_tunnel, splice_established_tunnel, TunnelOpenError};
use super::utils::{constant_time_eq, extract_proxy_query_from_socks5_username};
use crate::domain::ProxySelectionQuery;
use crate::ports::ProxyPoolManagementPort;
use crate::service::ProxyGuardService;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpStream};

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_METHOD_NONE: u8 = 0x00;
const AUTH_METHOD_USERPASS: u8 = 0x02;
const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;

const RFC1929_VERSION: u8 = 0x01;
const RFC1929_SUCCESS: u8 = 0x00;
const RFC1929_FAILURE: u8 = 0x01;

const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED_BY_RULESET: u8 = 0x02;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

fn send_raw_and_flush(client: &mut TcpStream, bytes: &[u8]) -> bool {
    client.write_all(bytes).is_ok() && client.flush().is_ok()
}

fn send_socks5_reply(client: &mut TcpStream, rep: u8) -> bool {
    send_raw_and_flush(
        client,
        &[SOCKS5_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0],
    )
}

fn read_rfc1929_credentials(client: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut ver_ulen = [0u8; 2];
    client.read_exact(&mut ver_ulen).ok()?;
    let ver = ver_ulen[0];
    let ulen = usize::from(ver_ulen[1]);
    let mut uname_bytes = vec![0u8; ulen];
    if ulen > 0 {
        client.read_exact(&mut uname_bytes).ok()?;
    }

    let mut plen_buf = [0u8; 1];
    client.read_exact(&mut plen_buf).ok()?;
    let plen = usize::from(plen_buf[0]);
    let mut passwd_bytes = vec![0u8; plen];
    if plen > 0 {
        client.read_exact(&mut passwd_bytes).ok()?;
    }

    if ver != RFC1929_VERSION {
        return None;
    }
    let username = std::str::from_utf8(&uname_bytes).ok()?.to_string();
    Some((username, passwd_bytes))
}

fn negotiate_socks5_auth(
    client: &mut TcpStream,
    methods: &[u8],
    expected_pw: Option<&str>,
) -> Option<ProxySelectionQuery> {
    if let Some(expected) = expected_pw {
        if !methods.contains(&AUTH_METHOD_USERPASS) {
            let _ok = send_raw_and_flush(client, &[SOCKS5_VERSION, AUTH_METHOD_NO_ACCEPTABLE]);
            return None;
        }
        if !send_raw_and_flush(client, &[SOCKS5_VERSION, AUTH_METHOD_USERPASS]) {
            return None;
        }
        return match read_rfc1929_credentials(client) {
            Some((username, passwd))
                if !username.trim().is_empty()
                    && constant_time_eq(&passwd, expected.as_bytes()) =>
            {
                if !send_raw_and_flush(client, &[RFC1929_VERSION, RFC1929_SUCCESS]) {
                    return None;
                }
                Some(extract_proxy_query_from_socks5_username(&username))
            }
            _ => {
                let _ok = send_raw_and_flush(client, &[RFC1929_VERSION, RFC1929_FAILURE]);
                None
            }
        };
    }

    if methods.contains(&AUTH_METHOD_USERPASS) {
        if !send_raw_and_flush(client, &[SOCKS5_VERSION, AUTH_METHOD_USERPASS]) {
            return None;
        }
        return match read_rfc1929_credentials(client) {
            Some((username, _)) => {
                if !send_raw_and_flush(client, &[RFC1929_VERSION, RFC1929_SUCCESS]) {
                    return None;
                }
                Some(extract_proxy_query_from_socks5_username(&username))
            }
            None => {
                let _ok = send_raw_and_flush(client, &[RFC1929_VERSION, RFC1929_FAILURE]);
                None
            }
        };
    }

    if methods.contains(&AUTH_METHOD_NONE) {
        if !send_raw_and_flush(client, &[SOCKS5_VERSION, AUTH_METHOD_NONE]) {
            return None;
        }
        return Some(ProxySelectionQuery::default());
    }

    let _ok = send_raw_and_flush(client, &[SOCKS5_VERSION, AUTH_METHOD_NO_ACCEPTABLE]);
    None
}

fn read_socks5_connect_target(client: &mut TcpStream) -> Option<String> {
    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).ok()?;
    let ver = hdr[0];
    let cmd = hdr[1];
    let atyp = hdr[3];

    if ver != SOCKS5_VERSION {
        let _ok = send_socks5_reply(client, REP_GENERAL_FAILURE);
        return None;
    }
    if cmd != CMD_CONNECT {
        let _ok = send_socks5_reply(client, REP_CMD_NOT_SUPPORTED);
        return None;
    }

    let (host_port, port) = match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            client.read_exact(&mut buf).ok()?;
            let ip = Ipv4Addr::from([buf[0], buf[1], buf[2], buf[3]]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            (format!("{ip}:{port}"), port)
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            client.read_exact(&mut len_buf).ok()?;
            let dlen = usize::from(len_buf[0]);
            if dlen == 0 {
                let _ok = send_socks5_reply(client, REP_GENERAL_FAILURE);
                return None;
            }
            let mut buf = vec![0u8; dlen + 2];
            client.read_exact(&mut buf).ok()?;
            let Ok(domain) = std::str::from_utf8(&buf[..dlen]) else {
                let _ok = send_socks5_reply(client, REP_GENERAL_FAILURE);
                return None;
            };
            if domain.trim().is_empty() || domain.chars().any(char::is_control) {
                let _ok = send_socks5_reply(client, REP_GENERAL_FAILURE);
                return None;
            }
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            (format!("{domain}:{port}"), port)
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            client.read_exact(&mut buf).ok()?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            (format!("[{ip}]:{port}"), port)
        }
        _ => {
            let _ok = send_socks5_reply(client, REP_ATYP_NOT_SUPPORTED);
            return None;
        }
    };

    if port == 0 {
        let _ok = send_socks5_reply(client, REP_GENERAL_FAILURE);
        return None;
    }

    Some(host_port)
}

/// Handles an inbound SOCKS5 connection after the initial `0x05` version byte was consumed.
pub fn handle_socks5_client(
    client: &mut TcpStream,
    service: &ProxyGuardService,
    fallback_upstream: Option<String>,
) {
    let mut nmethods_buf = [0u8; 1];
    if client.read_exact(&mut nmethods_buf).is_err() {
        return;
    }
    let nmethods = usize::from(nmethods_buf[0]);
    if nmethods == 0 {
        let _ok = send_raw_and_flush(client, &[SOCKS5_VERSION, AUTH_METHOD_NO_ACCEPTABLE]);
        return;
    }

    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).is_err() {
        return;
    }

    service.sync_proxy_daemon_state_if_due();

    let expected_pw = service.get_proxy_auth_password().filter(|p| !p.is_empty());
    let Some(mut proxy_query) = negotiate_socks5_auth(client, &methods, expected_pw.as_deref())
    else {
        return;
    };

    let Some(host_port) = read_socks5_connect_target(client) else {
        return;
    };

    let client_ip = client.peer_addr().ok().map(|a| a.ip().to_string());
    proxy_query.client_ip = client_ip.clone();
    let tunnel = match open_connect_tunnel(
        client_ip.as_deref(),
        &host_port,
        service,
        &proxy_query,
        fallback_upstream.as_deref(),
    ) {
        Ok(t) => t,
        Err(TunnelOpenError::Blocked) => {
            let _ok = send_socks5_reply(client, REP_NOT_ALLOWED_BY_RULESET);
            return;
        }
        Err(TunnelOpenError::UpstreamFailed) => {
            let _ok = send_socks5_reply(client, REP_CONNECTION_REFUSED);
            return;
        }
    };

    if let Err(e) = client.set_nodelay(true) {
        eprintln!("[proxy-guard] Warning: Failed to set TCP_NODELAY on SOCKS5 client: {e}");
    }
    tunnel.upstream.set_nodelay(true);

    if !send_socks5_reply(client, REP_SUCCEEDED) {
        return;
    }

    splice_established_tunnel(client, tunnel, &[], service);
}
