//! Zero-redirect DNS-pinned SSRF-hardened remote file fetcher (`UrlFetchPort`).

use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

use crate::domain::DomainError;
use crate::ports::UrlFetchPort;

pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            is_forbidden_ipv6(v6)
        }
    }
}

const fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || oct[0] == 0
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 0b0100_0000)
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        || oct[0] >= 240
}

const fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let is_v4_compat =
        seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0;
    let is_nat64_well_known = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 1;
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_v4_compat
        || is_nat64_well_known
        || is_nat64_local
        || is_teredo
        || (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || seg[0] == 0x2002
}

#[derive(Debug)]
struct PinnedSsrfResolver {
    allow_loopback_test: bool,
    pinned_addrs: Vec<SocketAddr>,
    fallback: DefaultResolver,
}

impl Resolver for PinnedSsrfResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        if !self.pinned_addrs.is_empty() {
            let mut out = self.empty();
            for &addr in self.pinned_addrs.iter().take(16) {
                if !self.allow_loopback_test && is_forbidden_ssrf_ip(addr.ip()) {
                    return Err(ureq::Error::HostNotFound);
                }
                out.push(addr);
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
        let addrs = self.fallback.resolve(uri, config, timeout)?;
        if !self.allow_loopback_test && addrs.iter().any(|a| is_forbidden_ssrf_ip(a.ip())) {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addrs)
    }
}

pub struct SsrfGuardedUrlFetcher {
    allow_http_loopback_for_tests: bool,
}

impl SsrfGuardedUrlFetcher {
    pub const fn production() -> Self {
        Self {
            allow_http_loopback_for_tests: false,
        }
    }

    pub const fn new_for_test_loopback() -> Self {
        Self {
            allow_http_loopback_for_tests: true,
        }
    }

    fn validate_and_resolve(
        &self,
        raw_url: &str,
    ) -> Result<(String, Vec<SocketAddr>), DomainError> {
        let trimmed = raw_url.trim();
        let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            if !self.allow_http_loopback_for_tests {
                return Err(DomainError::Validation(
                    "source_url must use https://".to_string(),
                ));
            }
            (false, r)
        } else {
            return Err(DomainError::Validation(
                "source_url must start with https://".to_string(),
            ));
        };

        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(DomainError::Validation(
                "source_url has invalid or credential-bearing host".to_string(),
            ));
        }

        let (host, port) = parse_host_and_port(authority, if is_https { 443 } else { 80 })?;
        if !self.allow_http_loopback_for_tests && is_internal_hostname(&host) {
            return Err(DomainError::Forbidden(format!(
                "SSRF guard blocked internal host '{host}'"
            )));
        }

        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| {
                DomainError::Validation(format!("DNS resolution failed for '{host}': {e}"))
            })?
            .collect();
        if addrs.is_empty() {
            return Err(DomainError::Validation(format!(
                "DNS returned zero addresses for '{host}'"
            )));
        }

        for addr in &addrs {
            if self.allow_http_loopback_for_tests && addr.ip().is_loopback() {
                continue;
            }
            if is_forbidden_ssrf_ip(addr.ip()) {
                return Err(DomainError::Forbidden(format!(
                    "SSRF guard blocked non-public IP {}",
                    addr.ip()
                )));
            }
        }
        Ok((trimmed.to_string(), addrs))
    }
}

pub fn is_internal_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    if h.is_empty()
        || h.eq_ignore_ascii_case("localhost")
        || h.eq_ignore_ascii_case("localhost.localdomain")
    {
        return true;
    }
    Path::new(h).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("local") || ext.eq_ignore_ascii_case("internal")
    })
}

impl UrlFetchPort for SsrfGuardedUrlFetcher {
    fn fetch_bytes(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<String>), DomainError> {
        let (clean_url, pinned_addrs) = self.validate_and_resolve(url)?;
        let config = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(8)))
            .timeout_global(Some(Duration::from_secs(60)))
            .build();
        let agent = ureq::Agent::with_parts(
            config,
            DefaultConnector::default(),
            PinnedSsrfResolver {
                allow_loopback_test: self.allow_http_loopback_for_tests,
                pinned_addrs,
                fallback: DefaultResolver::default(),
            },
        );

        let resp = agent
            .get(&clean_url)
            .call()
            .map_err(|e| DomainError::Upstream {
                status: 502,
                retryable: true,
                quota_exceeded: false,
                auth_expired: false,
                message: format!("source_url fetch failed: {e}"),
            })?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(DomainError::Forbidden(format!(
                "HTTP redirect ({status}) from source_url is blocked for SSRF safety"
            )));
        }
        if !(200..300).contains(&status) {
            return Err(DomainError::Upstream {
                status,
                retryable: status == 429 || (500..=599).contains(&status),
                quota_exceeded: false,
                auth_expired: false,
                message: format!("source_url returned HTTP {status}"),
            });
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut buf = Vec::new();
        resp.into_body()
            .into_reader()
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| DomainError::Upstream {
                status: 502,
                retryable: true,
                quota_exceeded: false,
                auth_expired: false,
                message: format!("source_url stream read failed: {e}"),
            })?;
        if buf.len() > max_bytes {
            return Err(DomainError::PayloadTooLarge(format!(
                "remote source_url payload exceeds max_file_bytes ({max_bytes})"
            )));
        }
        Ok((buf, content_type))
    }
}

fn parse_host_and_port(authority: &str, default_port: u16) -> Result<(String, u16), DomainError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (v6, after) = rest
            .split_once(']')
            .ok_or_else(|| DomainError::Validation("malformed IPv6 host in URL".into()))?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| DomainError::Validation("invalid port in URL".into()))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(DomainError::Validation("invalid authority in URL".into()));
        };
        return Ok((v6.to_string(), port));
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| DomainError::Validation("invalid port in URL".into()))?;
        return Ok((h.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}
