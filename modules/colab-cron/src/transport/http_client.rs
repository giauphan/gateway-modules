//! Outbound HTTP Push Dispatcher & Notification Adapter (`ureq` + SSRF Guard).

use crate::domain::{validate_external_url, ColabWorker, DomainError, WorkerHardwareStats};
use crate::ports::{DispatchPayload, NotificationPort, WorkerPushDispatchPort};
use std::time::Duration;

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

    fn build_agent(&self) -> Result<ureq::Agent, DomainError> {
        let mut builder = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .timeout_connect(Some(Duration::from_secs(5)));

        if let Some(ref p_url) = self.proxy_url {
            let proxy = ureq::Proxy::new(p_url)
                .map_err(|e| DomainError::Dispatch(format!("invalid proxy_url '{p_url}': {e}")))?;
            builder = builder.proxy(Some(proxy));
        }

        Ok(builder.build().into())
    }
}

impl WorkerPushDispatchPort for UreqWorkerDispatcher {
    fn push_job(&self, worker: &ColabWorker, payload: &DispatchPayload) -> Result<(), DomainError> {
        let base = worker.endpoint_url.as_deref().ok_or_else(|| {
            DomainError::Dispatch(format!("worker '{}' has no endpoint_url", worker.id))
        })?;
        let clean_base = validate_external_url(base, self.allow_private_endpoints)?;
        let target = format!("{}/run", clean_base.trim_end_matches('/'));
        let agent = self.build_agent()?;

        agent
            .post(&target)
            .send_json(payload)
            .map_err(|e| DomainError::Dispatch(format!("POST {target} failed: {e}")))?;
        Ok(())
    }

    fn probe_health(&self, worker: &ColabWorker) -> Result<WorkerHardwareStats, DomainError> {
        let base = worker.endpoint_url.as_deref().ok_or_else(|| {
            DomainError::Dispatch(format!("worker '{}' has no endpoint_url", worker.id))
        })?;
        let clean_base = validate_external_url(base, self.allow_private_endpoints)?;
        let target = format!("{}/health", clean_base.trim_end_matches('/'));
        let agent = self.build_agent()?;

        let mut resp = agent
            .get(&target)
            .call()
            .map_err(|e| DomainError::Dispatch(format!("GET {target} failed: {e}")))?;
        let stats: WorkerHardwareStats = resp
            .body_mut()
            .read_json()
            .map_err(|e| DomainError::Dispatch(format!("invalid health JSON: {e}")))?;
        Ok(stats)
    }
}

impl NotificationPort for UreqWorkerDispatcher {
    fn send_webhook(&self, url: &str, body_json: &str) -> Result<(), DomainError> {
        let clean_url = validate_external_url(url, self.allow_private_endpoints)?;
        let agent = self.build_agent()?;
        agent
            .post(&clean_url)
            .header("content-type", "application/json")
            .send(body_json)
            .map_err(|e| DomainError::Dispatch(format!("webhook POST failed: {e}")))?;
        Ok(())
    }
}
