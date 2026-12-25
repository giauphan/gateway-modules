//! Inbound SOCKS5 (RFC 1928 / RFC 1929) Listener Adapter.
//!
//! Clean Architecture: Interface Adapters / Infrastructure Layer.
//! Shares rule evaluation, upstream pool selection, SSRF protection, failover,
//! and bidirectional splicing with HTTP CONNECT via `tunnel.rs`.

use super::socks5_udp::handle_socks5_udp_associate;
use super::socks5_udp_codec::UdpClientEndpointHint;
use super::tunnel::{
    complete_deferred_raw_ip_tunnel, open_connect_tunnel, splice_established_tunnel,
    TunnelOpenError,
};
use super::upstream_stream::should_defer_raw_ip_sni_dial;
use super::utils::{constant_time_eq, extract_proxy_query_from_socks5_username};
use crate::domain::{ProxyAuth, ProxySelectionQuery};
use crate::ports::ProxyPoolManagementPort;
use crate::service::ProxyGuardService;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};

pub(super) const SOCKS5_VERSION: u8 = 0x05;
const AUTH_METHOD_NONE: u8 = 0x00;
const AUTH_METHOD_USERPASS: u8 = 0x02;
const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;

const RFC1929_VERSION: u8 = 0x01;
const RFC1929_SUCCESS: u8 = 0x00;
const RFC1929_FAILURE: u8 = 0x01;

const CMD_CONNECT: u8 = 0x01;
pub(super) const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub(super) const ATYP_IPV4: u8 = 0x01;
pub(super) const ATYP_DOMAIN: u8 = 0x03;
pub(super) const ATYP_IPV6: u8 = 0x04;

pub(super) const REP_SUCCEEDED: u8 = 0x00;
pub(super) const REP_GENERAL_FAILURE: u8 = 0x01;
pub(super) const REP_NOT_ALLOWED_BY_RULESET: u8 = 0x02;
pub(super) const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
pub(super) const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

enum Socks5Command {
    Connect(String),
    UdpAssociate(UdpClientEndpointHint),
}

fn send_raw_and_flush(client: &mut TcpStream, bytes: &[u8]) -> bool {
    client.write_all(bytes).is_ok() && client.flush().is_ok()
}

pub(super) fn send_socks5_reply(client: &mut TcpStream, rep: u8) -> bool {
    send_raw_and_flush(
        client,
        &[SOCKS5_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0],
    )
}

pub(super) fn send_socks5_reply_addr(client: &mut TcpStream, rep: u8, addr: SocketAddr) -> bool {
    let mut pkt = Vec::with_capacity(22);
    pkt.extend_from_slice(&[SOCKS5_VERSION, rep, 0x00]);
    match addr {
        SocketAddr::V4(v4) => {
            pkt.push(ATYP_IPV4);
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            if let Some(v4_ip) = v6.ip().to_ipv4_mapped() {
                pkt.push(ATYP_IPV4);
                pkt.extend_from_slice(&v4_ip.octets());
                pkt.extend_from_slice(&v6.port().to_be_bytes());
            } else {
                pkt.push(ATYP_IPV6);
                pkt.extend_from_slice(&v6.ip().octets());
                pkt.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
    }
    send_raw_and_flush(client, &pkt)
}

/// Negotiates SOCKS5 method selection and optional RFC 1929 username/password auth
/// as an outbound SOCKS5 client toward an upstream SOCKS5 server.
pub(super) fn negotiate_upstream_socks5_auth(
    stream: &mut TcpStream,
    auth: Option<&ProxyAuth>,
) -> Option<()> {
    if auth.is_some() {
        stream
            .write_all(&[SOCKS5_VERSION, 0x02, AUTH_METHOD_NONE, AUTH_METHOD_USERPASS])
            .ok()?;
    } else {
        stream
            .write_all(&[SOCKS5_VERSION, 0x01, AUTH_METHOD_NONE])
            .ok()?;
    }

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).ok()?;
    if method_resp[0] != SOCKS5_VERSION {
        return None;
    }

    if method_resp[1] == AUTH_METHOD_USERPASS {
        let a = auth?;
        let u_bytes = a.username.as_bytes();
        let p_bytes = a.password.as_bytes();
        if u_bytes.len() > 255 || p_bytes.len() > 255 {
            return None;
        }
        let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
        auth_req.push(RFC1929_VERSION);
        auth_req.push(u_bytes.len() as u8);
        auth_req.extend_from_slice(u_bytes);
        auth_req.push(p_bytes.len() as u8);
        auth_req.extend_from_slice(p_bytes);
        stream.write_all(&auth_req).ok()?;

        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).ok()?;
        if auth_resp[1] != RFC1929_SUCCESS {
            return None;
        }
    } else if method_resp[1] != AUTH_METHOD_NONE {
        return None;
    }

    Some(())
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

enum ParsedAddr {
    V4(Ipv4Addr, u16),
    Domain(String, u16),
    V6(Ipv6Addr, u16),
}

fn read_socks5_request(client: &mut TcpStream) -> Option<Socks5Command> {
    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).ok()?;
    let ver = hdr[0];
    let cmd = hdr[1];
    let atyp = hdr[3];

    if ver != SOCKS5_VERSION {
        let _ok = send_socks5_reply(client, REP_GENERAL_FAILURE);
        return None;
    }
    if cmd != CMD_CONNECT && cmd != CMD_UDP_ASSOCIATE {
        let _ok = send_socks5_reply(client, REP_CMD_NOT_SUPPORTED);
        return None;
    }

    let parsed = match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            client.read_exact(&mut buf).ok()?;
            let ip = Ipv4Addr::from([buf[0], buf[1], buf[2], buf[3]]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            ParsedAddr::V4(ip, port)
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
            ParsedAddr::Domain(domain.to_string(), port)
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            client.read_exact(&mut buf).ok()?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            ParsedAddr::V6(ip, port)
        }
        _ => {
            let _ok = send_socks5_reply(client, REP_ATYP_NOT_SUPPORTED);
            return None;
        }
    };

    if cmd == CMD_UDP_ASSOCIATE {
        let hint = match parsed {
            ParsedAddr::V4(ip, port) => UdpClientEndpointHint {
                expected_ip: (!ip.is_unspecified()).then_some(IpAddr::V4(ip)),
                expected_port: port,
            },
            ParsedAddr::Domain(_, port) => UdpClientEndpointHint {
                expected_ip: None,
                expected_port: port,
            },
            ParsedAddr::V6(ip, port) => UdpClientEndpointHint {
                expected_ip: (!ip.is_unspecified()).then_some(IpAddr::V6(ip)),
                expected_port: port,
            },
        };
        return Some(Socks5Command::UdpAssociate(hint));
    }

    let (host_port, port) = match parsed {
        ParsedAddr::V4(ip, port) => (format!("{ip}:{port}"), port),
        ParsedAddr::Domain(domain, port) => (format!("{domain}:{port}"), port),
        ParsedAddr::V6(ip, port) => (format!("[{ip}]:{port}"), port),
    };
    if port == 0 {
        let _ok = send_socks5_reply(client, REP_GENERAL_FAILURE);
        return None;
    }

    Some(Socks5Command::Connect(host_port))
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

    let Some(command) = read_socks5_request(client) else {
        return;
    };

    let client_ip = client.peer_addr().ok().map(|a| a.ip().to_string());
    proxy_query.client_ip = client_ip.clone();

    match command {
        Socks5Command::UdpAssociate(hint) => {
            handle_socks5_udp_associate(
                client,
                hint,
                service,
                &proxy_query,
                fallback_upstream.as_deref(),
            );
        }
        Socks5Command::Connect(host_port) => {
            if should_defer_raw_ip_sni_dial(&host_port) {
                if let Err(e) = client.set_nodelay(true) {
                    eprintln!(
                        "[proxy-guard] Warning: Failed to set TCP_NODELAY on SOCKS5 client: {e}"
                    );
                }
                if !send_socks5_reply(client, REP_SUCCEEDED) {
                    return;
                }
                complete_deferred_raw_ip_tunnel(
                    client,
                    &host_port,
                    &[],
                    client_ip.as_deref(),
                    service,
                    &proxy_query,
                    fallback_upstream.as_deref(),
                );
                return;
            }

            let tunnel = match open_connect_tunnel(
                client_ip.as_deref(),
                &host_port,
                service,
                &proxy_query,
                fallback_upstream.as_deref(),
            ) {
                Ok(t) => t,
                Err(TunnelOpenError::Blocked | TunnelOpenError::NoCleanProxy) => {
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
    }
}
