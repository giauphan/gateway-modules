//! Duplicate Proxy Validation & Auto-Removal Handlers.
//!
//! Clean Architecture: Interface Adapters Layer (`handlers`).

use crate::domain::UpstreamProxy;
use crate::ports::ProxyPoolManagementPort;
use crate::proxy_server::probe::{
    probe_upstream_proxy, validate_probe_target_url, DEFAULT_PROBE_TARGET_URL,
    DEFAULT_PROBE_TIMEOUT_SECS,
};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::ProxyGuardService;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const DEDUP_PROBE_CONCURRENCY: usize = 16;

fn probe_exit_ips_for_dedup(
    proxies: &[UpstreamProxy],
    target_url: &str,
    timeout_secs: u64,
    force_resi_probe: bool,
) -> (BTreeMap<String, String>, usize, usize) {
    let candidates: Vec<&UpstreamProxy> = proxies
        .iter()
        .filter(|p| p.enabled && (force_resi_probe || !p.is_residential_product()))
        .collect();
    if candidates.is_empty() {
        return (BTreeMap::new(), 0, 0);
    }

    let mut exit_ips: BTreeMap<String, String> = BTreeMap::new();
    let mut probed_count = 0usize;
    let mut probe_failed_count = 0usize;

    for chunk in candidates.chunks(DEDUP_PROBE_CONCURRENCY) {
        let outcomes = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|proxy| {
                    let concrete = proxy.materialize_host(&proxy.host);
                    let id = proxy.id.clone();
                    scope.spawn(move || {
                        let res = probe_upstream_proxy(&concrete, target_url, timeout_secs);
                        (id, res)
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(item) = h.join() {
                    out.push(item);
                }
            }
            out
        });

        for (id, outcome) in outcomes {
            probed_count += 1;
            match outcome {
                Ok(probe) if probe.ok => {
                    if let Some(ip) = probe.exit_ip.filter(|s| !s.trim().is_empty()) {
                        exit_ips.insert(id, ip);
                    }
                }
                _ => probe_failed_count += 1,
            }
        }
    }

    (exit_ips, probed_count, probe_failed_count)
}

/// Core reusable execution for `POST /proxies/deduplicate` and MCP `deduplicate_proxies`.
pub fn execute_deduplicate_proxies(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<Value, (u16, String)> {
    service.reload_live_state();
    let dry_run = body
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let check_exit_ip = body
        .get("check_exit_ip")
        .or_else(|| body.get("probe_exit_ip"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let force_resi_probe = body
        .get("force_resi_probe")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let target_url = body
        .get("target_url")
        .or_else(|| body.get("test_url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROBE_TARGET_URL);
    let timeout_secs = body
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_PROBE_TIMEOUT_SECS);

    let (exit_ips, probed_count, probe_failed_count) = if check_exit_ip {
        validate_probe_target_url(target_url).map_err(|e| (400, e))?;
        let current = service.list_proxies();
        probe_exit_ips_for_dedup(&current, target_url, timeout_secs, force_resi_probe)
    } else {
        (BTreeMap::new(), 0, 0)
    };

    let report = service
        .deduplicate_proxies(&exit_ips, dry_run)
        .map_err(|e| (500, e))?;

    Ok(json!({
        "status": "ok",
        "dry_run": dry_run,
        "check_exit_ip": check_exit_ip,
        "probed_count": probed_count,
        "probe_failed_count": probe_failed_count,
        "total_before": report.total_before,
        "total_after": report.total_after,
        "removed_count": report.removed_count,
        "removed_ids": report.removed_ids,
        "duplicates": report.duplicates
    }))
}

/// POST /proxies/deduplicate (alias: POST /proxies/dedup)
pub fn handle_deduplicate_proxies(body: &Value, service: &ProxyGuardService) -> Value {
    match execute_deduplicate_proxies(body, service) {
        Ok(payload) => make_json_resp(200, payload),
        Err((status, msg)) => make_error_resp(status, &msg),
    }
}
