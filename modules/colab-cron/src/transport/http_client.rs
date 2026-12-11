//! Outbound HTTP Push Dispatcher & Notification Adapter (`ureq` + DNS-Pinned SSRF Guard).

use crate::domain::{
    extract_url_host_port, is_private_ip, validate_external_url, ColabWorker, DomainError,
    WorkerHardwareStats,
};
use crate::ports::{DispatchPayload, NotificationPort, WorkerPushDispatchPort};
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// Validates an external URL and resolves its DNS target, ensuring every resolved IP is public unicast when `!allow_private`.
///
/// # Errors
/// Returns `DomainError::InvalidUrl` on malformed syntax, `DomainError::SsrfBlocked` if any resolved IP is non-public,
/// or `DomainError::Dispatch` if DNS resolution fails.
pub fn resolve_and_validate_url(
    raw_url: &str,
    allow_private: bool,
) -> Result<(String, Vec<SocketAddr>), DomainError> {
    let clean_url = validate_external_url(raw_url, allow_private)?;
    let (host, port) = extract_url_host_port(&clean_url, allow_private)?;
    let resolved: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| {
            DomainError::Dispatch(format!("DNS resolution failed for '{host}:{port}': {e}"))
        })?
        .collect();
    if resolved.is_empty() {
        return Err(DomainError::Dispatch(format!(
            "DNS resolution returned no addresses for '{host}:{port}'"
        )));
    }
    if !allow_private && resolved.iter().any(|addr| is_private_ip(addr.ip())) {
        return Err(DomainError::SsrfBlocked { url: clean_url });
    }
    Ok((clean_url, resolved))
}

#[derive(Debug)]
struct PinnedSsrfResolver {
    allow_private: bool,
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
                if !self.allow_private && is_private_ip(addr.ip()) {
                    return Err(ureq::Error::HostNotFound);
                }
                out.push(addr);
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
        let addrs = self.fallback.resolve(uri, config, timeout)?;
        if !self.allow_private && addrs.iter().any(|addr| is_private_ip(addr.ip())) {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addrs)
    }
}

pub struct UreqWorkerDispatcher {
    allow_private_endpoints: bool,
    proxy_url: Option<String>,
}

impl UreqWorkerDispatcher {
    #[must_use]
    pub fn new(allow_private_endpoints: bool, proxy_url: Option<String>) -> Self {
        Self {
            allow_private_endpoints,
            proxy_url: proxy_url.filter(|s| !s.trim().is_empty()),
        }
    }

    fn prepare_target_and_agent(
        &self,
        raw_url: &str,
    ) -> Result<(String, ureq::Agent), DomainError> {
        let mut builder = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(15)))
            .timeout_connect(Some(Duration::from_secs(5)));

        if let Some(ref p_url) = self.proxy_url {
            let (clean_url, _) = resolve_and_validate_url(raw_url, self.allow_private_endpoints)?;
            let proxy = ureq::Proxy::new(p_url)
                .map_err(|e| DomainError::Dispatch(format!("invalid proxy_url '{p_url}': {e}")))?;
            builder = builder.proxy(Some(proxy));
            let config = builder.build();
            let agent = ureq::Agent::with_parts(
                config,
                DefaultConnector::default(),
                PinnedSsrfResolver {
                    allow_private: self.allow_private_endpoints,
                    pinned_addrs: Vec::new(),
                    fallback: DefaultResolver::default(),
                },
            );
            return Ok((clean_url, agent));
        }

        let (clean_url, pinned_addrs) =
            resolve_and_validate_url(raw_url, self.allow_private_endpoints)?;
        let config = builder.build();
        let agent = ureq::Agent::with_parts(
            config,
            DefaultConnector::default(),
            PinnedSsrfResolver {
                allow_private: self.allow_private_endpoints,
                pinned_addrs,
                fallback: DefaultResolver::default(),
            },
        );
        Ok((clean_url, agent))
    }
}

fn reject_redirect_status(status: ureq::http::StatusCode, target: &str) -> Result<(), DomainError> {
    if status.is_redirection() {
        return Err(DomainError::Dispatch(format!(
            "HTTP redirect ({}) from '{target}' is disabled for SSRF protection",
            status.as_u16()
        )));
    }
    Ok(())
}

impl WorkerPushDispatchPort for UreqWorkerDispatcher {
    fn push_job(&self, worker: &ColabWorker, payload: &DispatchPayload) -> Result<(), DomainError> {
        let base = worker.endpoint_url.as_deref().ok_or_else(|| {
            DomainError::Dispatch(format!("worker '{}' has no endpoint_url", worker.id))
        })?;
        let raw_target = format!("{}/run", base.trim().trim_end_matches('/'));
        let (target, agent) = self.prepare_target_and_agent(&raw_target)?;

        let resp = agent
            .post(&target)
            .send_json(payload)
            .map_err(|e| DomainError::Dispatch(format!("POST {target} failed: {e}")))?;
        reject_redirect_status(resp.status(), &target)
    }

    fn probe_health(&self, worker: &ColabWorker) -> Result<WorkerHardwareStats, DomainError> {
        let base = worker.endpoint_url.as_deref().ok_or_else(|| {
            DomainError::Dispatch(format!("worker '{}' has no endpoint_url", worker.id))
        })?;
        let raw_target = format!("{}/health", base.trim().trim_end_matches('/'));
        let (target, agent) = self.prepare_target_and_agent(&raw_target)?;

        let mut resp = agent
            .get(&target)
            .call()
            .map_err(|e| DomainError::Dispatch(format!("GET {target} failed: {e}")))?;
        reject_redirect_status(resp.status(), &target)?;
        let stats: WorkerHardwareStats = resp
            .body_mut()
            .read_json()
            .map_err(|e| DomainError::Dispatch(format!("invalid health JSON: {e}")))?;
        Ok(stats)
    }
}

impl NotificationPort for UreqWorkerDispatcher {
    fn send_webhook(&self, url: &str, body_json: &str) -> Result<(), DomainError> {
        let (clean_url, agent) = self.prepare_target_and_agent(url)?;
        let resp = agent
            .post(&clean_url)
            .header("content-type", "application/json")
            .send(body_json)
            .map_err(|e| DomainError::Dispatch(format!("webhook POST failed: {e}")))?;
        reject_redirect_status(resp.status(), &clean_url)
    }
}
