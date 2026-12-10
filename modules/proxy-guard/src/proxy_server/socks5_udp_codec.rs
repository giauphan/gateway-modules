//! RFC 1928 Section 7 SOCKS5 UDP Datagram Framing & Endpoint Helpers.
//!
//! Clean Architecture: Interface Adapters Layer (Submodule of `socks5_udp`).

use super::socks5::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};
use std::borrow::Cow;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(super) const UDP_MAX_DATAGRAM_BYTES: usize = 65_527;
pub(super) const UDP_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone)]
pub(super) struct UdpRelayState {
    pub client_peer: Arc<Mutex<Option<SocketAddr>>>,
    pub stop_flag: Arc<AtomicBool>,
    pub last_activity_ms: Arc<AtomicU64>,
}

pub(super) fn current_epoch_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy)]
pub(super) struct UdpClientEndpointHint {
    pub expected_ip: Option<IpAddr>,
    pub expected_port: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UdpPacket<'a> {
    pub target_host: Cow<'a, str>,
    pub target_port: u16,
    pub is_ipv6: bool,
    pub payload: &'a [u8],
}

pub(super) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Parses an RFC 1928 Section 7 SOCKS5 UDP datagram header (`RSV=0, FRAG=0`).
/// Fragmented packets (`FRAG != 0`) and malformed headers return `None` per RFC 1928.
pub(crate) fn parse_socks5_udp_packet(packet: &[u8]) -> Option<UdpPacket<'_>> {
    if packet.len() < 4 || packet[0] != 0x00 || packet[1] != 0x00 || packet[2] != 0x00 {
        return None;
    }

    match packet[3] {
        ATYP_IPV4 => {
            if packet.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::from([packet[4], packet[5], packet[6], packet[7]]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            if port == 0 {
                return None;
            }
            Some(UdpPacket {
                target_host: Cow::Owned(ip.to_string()),
                target_port: port,
                is_ipv6: false,
                payload: &packet[10..],
            })
        }
        ATYP_DOMAIN => {
            if packet.len() < 5 {
                return None;
            }
            let dlen = usize::from(packet[4]);
            let end_idx = 5 + dlen + 2;
            if dlen == 0 || packet.len() < end_idx {
                return None;
            }
            let domain = std::str::from_utf8(&packet[5..5 + dlen]).ok()?;
            if domain.trim().is_empty() || domain.chars().any(char::is_control) {
                return None;
            }
            let port = u16::from_be_bytes([packet[5 + dlen], packet[6 + dlen]]);
            if port == 0 {
                return None;
            }
            Some(UdpPacket {
                target_host: Cow::Borrowed(domain),
                target_port: port,
                is_ipv6: false,
                payload: &packet[end_idx..],
            })
        }
        ATYP_IPV6 => {
            if packet.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            if port == 0 {
                return None;
            }
            Some(UdpPacket {
                target_host: Cow::Owned(ip.to_string()),
                target_port: port,
                is_ipv6: true,
                payload: &packet[22..],
            })
        }
        _ => None,
    }
}

/// Wraps a raw UDP payload with an RFC 1928 Section 7 SOCKS5 UDP header.
pub(crate) fn build_socks5_udp_packet(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src {
        SocketAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            if let Some(v4_ip) = v6.ip().to_ipv4_mapped() {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&v4_ip.octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            } else {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
    }
    out.extend_from_slice(payload);
    out
}

pub(super) fn is_expected_client_udp_source(
    src: SocketAddr,
    peer_ip: Option<IpAddr>,
    hint: &UdpClientEndpointHint,
) -> bool {
    let src_ip = normalize_ip(src.ip());
    if let Some(expected_peer) = peer_ip {
        if src_ip != normalize_ip(expected_peer) {
            return false;
        }
    }
    if let Some(expected_ip) = hint.expected_ip {
        if src_ip != normalize_ip(expected_ip) {
            return false;
        }
    }
    if hint.expected_port != 0 && src.port() != hint.expected_port {
        return false;
    }
    true
}

pub(super) fn bind_client_udp_socket(client: &TcpStream) -> Option<UdpSocket> {
    let bind_addr = match client.local_addr() {
        Ok(SocketAddr::V4(v4)) if !v4.ip().is_unspecified() => {
            SocketAddr::V4(SocketAddrV4::new(*v4.ip(), 0))
        }
        Ok(SocketAddr::V6(v6)) => {
            if let Some(mapped) = v6.ip().to_ipv4_mapped() {
                SocketAddr::V4(SocketAddrV4::new(mapped, 0))
            } else if !v6.ip().is_unspecified() {
                SocketAddr::V6(SocketAddrV6::new(*v6.ip(), 0, 0, v6.scope_id()))
            } else {
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            }
        }
        _ => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
    };
    UdpSocket::bind(bind_addr).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_and_build_socks5_udp_packet_ipv4_domain_ipv6() {
        let v4_pkt = [
            0x00, 0x00, 0x00, ATYP_IPV4, 1, 1, 1, 1, 0x00, 0x35, b'h', b'i',
        ];
        let parsed = parse_socks5_udp_packet(&v4_pkt).expect("valid v4");
        assert_eq!(parsed.target_host.as_ref(), "1.1.1.1");
        assert_eq!(parsed.target_port, 53);
        assert!(!parsed.is_ipv6);
        assert_eq!(parsed.payload, b"hi");

        let domain_pkt = [
            0x00,
            0x00,
            0x00,
            ATYP_DOMAIN,
            11,
            b'e',
            b'x',
            b'a',
            b'm',
            b'p',
            b'l',
            b'e',
            b'.',
            b'c',
            b'o',
            b'm',
            0x01,
            0xbb,
            b'o',
            b'k',
        ];
        let parsed_dom = parse_socks5_udp_packet(&domain_pkt).expect("valid domain");
        assert_eq!(parsed_dom.target_host.as_ref(), "example.com");
        assert_eq!(parsed_dom.target_port, 443);
        assert_eq!(parsed_dom.payload, b"ok");

        let mut v6_pkt = vec![0x00, 0x00, 0x00, ATYP_IPV6];
        let v6_ip: Ipv6Addr = "2001:4860:4860::8888".parse().expect("valid ipv6");
        v6_pkt.extend_from_slice(&v6_ip.octets());
        v6_pkt.extend_from_slice(&443u16.to_be_bytes());
        v6_pkt.extend_from_slice(b"q");
        let parsed_v6 = parse_socks5_udp_packet(&v6_pkt).expect("valid v6");
        assert_eq!(parsed_v6.target_host.as_ref(), "2001:4860:4860::8888");
        assert_eq!(parsed_v6.target_port, 443);
        assert!(parsed_v6.is_ipv6);
        assert_eq!(parsed_v6.payload, b"q");

        // Fragmented datagrams (FRAG != 0) must be dropped per RFC 1928
        let mut frag_pkt = v4_pkt;
        frag_pkt[2] = 0x01;
        assert!(parse_socks5_udp_packet(&frag_pkt).is_none());

        // Built datagram roundtrips through parser
        let built = build_socks5_udp_packet(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)),
            b"dns-resp",
        );
        let roundtrip = parse_socks5_udp_packet(&built).expect("roundtrip");
        assert_eq!(roundtrip.target_host.as_ref(), "8.8.8.8");
        assert_eq!(roundtrip.target_port, 53);
        assert_eq!(roundtrip.payload, b"dns-resp");
    }
}
