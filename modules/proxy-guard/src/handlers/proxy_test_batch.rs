//! Group & Concurrent Batch Proxy Probe Handlers.
//!
//! Clean Architecture: Interface Adapters Layer (`handlers`).
//! Runs bounded concurrent probes across group proxy hosts and `POST /proxies/test-all`.

use super::proxy_test::record_test_health_and_log;
use crate::domain::UpstreamProxy;
use crate::ports::ProxyPoolManagementPort;
use crate::proxy_server::probe::{
    probe_upstream_proxy, validate_probe_target_url, ProxyProbeResult, DEFAULT_PROBE_TARGET_URL,
    DEFAULT_PROBE_TIMEOUT_SECS,
};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::ProxyGuardService;
use serde::Serialize;
use serde_json::{json, Value};

const GROUP_TEST_CONCURRENCY: usize = 16;

#[derive(Debug, Clone, Serialize)]
pub struct ProxyGroupHostTest {
    pub host: String,
    pub port: u16,
    #[serde(flatten)]
    pub probe: ProxyProbeResult,
}

pub(super) fn representative_group_hosts(group: &UpstreamProxy) -> Vec<String> {
    let hosts = group.concrete_hosts();
    if hosts.len() <= 2 {
        return hosts;
    }
    vec![hosts[0].clone(), hosts[hosts.len() - 1].clone()]
}

pub(super) fn probe_group_proxy_hosts(
    group: &UpstreamProxy,
    target_url: &str,
    timeout_secs: u64,
) -> Result<(ProxyProbeResult, usize, Vec<ProxyGroupHostTest>), (u16, String)> {
    validate_probe_target_url(target_url).map_err(|e| (400, e))?;
    let hosts = representative_group_hosts(group);
    let targets: Vec<UpstreamProxy> = hosts.iter().map(|h| group.materialize_host(h)).collect();
    let mut group_results: Vec<ProxyGroupHostTest> = Vec::with_capacity(targets.len());

    for chunk in targets.chunks(GROUP_TEST_CONCURRENCY) {
        let chunk_res: Vec<ProxyGroupHostTest> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|proxy| {
                    scope.spawn(move || {
                        let probe = probe_upstream_proxy(proxy, target_url, timeout_secs);
                        probe.map(|p| ProxyGroupHostTest {
                            host: proxy.host.clone(),
                            port: proxy.port,
                            probe: p,
                        })
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                match h.join() {
                    Ok(Ok(item)) => out.push(item),
                    Ok(Err(err)) => {
                        return Err((400, err));
                    }
                    Err(_) => {
                        return Err((500, "Group proxy probe worker panicked".to_string()));
                    }
                }
            }
            Ok(out)
        })?;
        group_results.extend(chunk_res);
    }

    let (aggregate, healthy_count) = summarize_group_probe(group, target_url, &group_results);
    Ok((aggregate, healthy_count, group_results))
}

pub(super) fn summarize_group_probe(
    group: &UpstreamProxy,
    target_url: &str,
    group_results: &[ProxyGroupHostTest],
) -> (ProxyProbeResult, usize) {
    let total = group_results.len();
    let healthy_count = group_results.iter().filter(|r| r.probe.ok).count();
    let all_auth_error = healthy_count == 0 && group_results.iter().any(|r| r.probe.auth_error);
    let first_ok = group_results.iter().find(|r| r.probe.ok);
    let first_any = group_results.first();

    let avg_latency_ms = if healthy_count > 0 {
        group_results
            .iter()
            .filter(|r| r.probe.ok)
            .map(|r| r.probe.latency_ms)
            .sum::<u64>()
            / healthy_count as u64
    } else if total > 0 {
        group_results
            .iter()
            .map(|r| r.probe.latency_ms)
            .sum::<u64>()
            / total as u64
    } else {
        0
    };

    let mut failed_notes: Vec<String> = Vec::new();
    let mut total_failed = 0usize;
    for r in group_results.iter().filter(|r| !r.probe.ok) {
        total_failed += 1;
        if failed_notes.len() < 5 {
            let detail = r
                .probe
                .error
                .as_deref()
                .or_else(|| r.probe.http_status.map(|_| "non-2xx"))
                .unwrap_or("failed");
            failed_notes.push(format!("{} ({})", r.host, detail));
        }
    }
    if total_failed > 5 {
        failed_notes.push(format!("+{} more", total_failed - 5));
    }

    let summary_error = if healthy_count == total {
        None
    } else if healthy_count > 0 {
        Some(format!(
            "{healthy_count}/{total} hosts healthy; failed: {}",
            failed_notes.join(", ")
        ))
    } else {
        Some(format!(
            "0/{total} hosts healthy: {}",
            failed_notes.join(", ")
        ))
    };

    let aggregate = ProxyProbeResult {
        ok: healthy_count > 0,
        proxy_id: group.id.clone(),
        proxy_url_masked: group.to_masked().url,
        protocol: group.protocol.scheme().to_string(),
        target_url: target_url.to_string(),
        http_status: first_ok.or(first_any).and_then(|r| r.probe.http_status),
        auth_error: all_auth_error,
        exit_ip: first_ok.and_then(|r| r.probe.exit_ip.clone()),
        latency_ms: avg_latency_ms,
        body_preview: first_ok.and_then(|r| r.probe.body_preview.clone()),
        error: summary_error,
    };

    (aggregate, healthy_count)
}

fn failed_host_probe(
    parent: &UpstreamProxy,
    host: String,
    port: u16,
    target_url: &str,
    error: String,
) -> ProxyGroupHostTest {
    ProxyGroupHostTest {
        host,
        port,
        probe: ProxyProbeResult {
            ok: false,
            proxy_id: parent.id.clone(),
            proxy_url_masked: parent.to_masked().url,
            protocol: parent.protocol.scheme().to_string(),
            target_url: target_url.to_string(),
            http_status: None,
            auth_error: false,
            exit_ip: None,
            latency_ms: 0,
            body_preview: None,
            error: Some(error),
        },
    }
}

/// POST /proxies/test-all
/// Concurrently probes all enabled registered proxies (or concrete group hosts).
pub fn handle_test_all_proxies(body: &Value, service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let target_url = body
        .get("target_url")
        .or_else(|| body.get("test_url"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROBE_TARGET_URL);
    if let Err(e) = validate_probe_target_url(target_url) {
        return make_error_resp(400, &e);
    }
    let timeout_secs = body
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_PROBE_TIMEOUT_SECS);
    let record_health = body
        .get("record_health")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let enabled_proxies: Vec<UpstreamProxy> = service
        .list_proxies()
        .into_iter()
        .filter(|p| p.enabled)
        .collect();
    if enabled_proxies.is_empty() {
        return make_json_resp(
            200,
            json!({
                "status": "ok",
                "total_tested": 0,
                "healthy_count": 0,
                "results": []
            }),
        );
    }

    // Flatten all concrete probe targets across enabled proxies onto a single bounded pool
    // so group proxies do not nest a second parallel thread pool.
    let mut flat_targets: Vec<(usize, UpstreamProxy)> = Vec::new();
    for (idx, proxy) in enabled_proxies.iter().enumerate() {
        for host in representative_group_hosts(proxy) {
            flat_targets.push((idx, proxy.materialize_host(&host)));
        }
    }

    let mut host_probes: Vec<Vec<ProxyGroupHostTest>> = vec![Vec::new(); enabled_proxies.len()];
    let mut worker_errors: Vec<String> = Vec::new();
    let total_tasks = flat_targets.len();

    for chunk in flat_targets.chunks(GROUP_TEST_CONCURRENCY) {
        let chunk_outcomes = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|(idx, concrete)| {
                    let proxy_idx = *idx;
                    let proxy_ref = concrete;
                    scope.spawn(move || {
                        let res = probe_upstream_proxy(proxy_ref, target_url, timeout_secs);
                        (proxy_idx, proxy_ref.host.clone(), proxy_ref.port, res)
                    })
                })
                .collect();

            let mut out = Vec::with_capacity(handles.len());
            for (h_pos, h) in handles.into_iter().enumerate() {
                match h.join() {
                    Ok((proxy_idx, host, port, Ok(probe))) => {
                        out.push(Ok((proxy_idx, ProxyGroupHostTest { host, port, probe })));
                    }
                    Ok((proxy_idx, host, port, Err(err))) => {
                        let parent = &enabled_proxies[proxy_idx];
                        worker_errors.push(format!("{} ({}:{}): {err}", parent.id, host, port));
                        out.push(Ok((
                            proxy_idx,
                            failed_host_probe(parent, host, port, target_url, err),
                        )));
                    }
                    Err(_) => {
                        let (fallback_idx, fallback_proxy) = &chunk[h_pos];
                        let err = format!(
                            "Probe worker panicked for {} ({}:{})",
                            fallback_proxy.id, fallback_proxy.host, fallback_proxy.port
                        );
                        worker_errors.push(err.clone());
                        out.push(Err((*fallback_idx, err)));
                    }
                }
            }
            out
        });

        for outcome in chunk_outcomes {
            match outcome {
                Ok((proxy_idx, item)) => host_probes[proxy_idx].push(item),
                Err((proxy_idx, err)) => {
                    let parent = &enabled_proxies[proxy_idx];
                    host_probes[proxy_idx].push(failed_host_probe(
                        parent,
                        parent.host.clone(),
                        parent.port,
                        target_url,
                        err,
                    ));
                }
            }
        }
    }

    if total_tasks > 0 && worker_errors.len() == total_tasks {
        return make_error_resp(
            500,
            &format!(
                "All proxy probe workers failed: {}",
                worker_errors.join("; ")
            ),
        );
    }

    let mut results: Vec<ProxyProbeResult> = Vec::with_capacity(enabled_proxies.len());
    for (idx, proxy) in enabled_proxies.iter().enumerate() {
        let host_results = &host_probes[idx];
        let (res, group_counts) = if proxy.group_size() > 1 {
            let (agg, healthy) = summarize_group_probe(proxy, target_url, host_results);
            (agg, Some((healthy, host_results.len())))
        } else if let Some(single) = host_results.first() {
            (single.probe.clone(), None)
        } else {
            continue;
        };
        if record_health {
            if proxy.group_size() > 1 {
                let host_outcomes: Vec<(String, bool, u64)> = host_results
                    .iter()
                    .map(|r| {
                        let ttl = if r.probe.auth_error { 3600 } else { 900 };
                        (r.host.clone(), r.probe.ok, ttl)
                    })
                    .collect();
                service.record_group_host_health(&proxy.id, &host_outcomes);
            }
            record_test_health_and_log(service, proxy, None, target_url, &res, group_counts, body);
        }
        results.push(res);
    }

    let healthy_count = results.iter().filter(|r| r.ok).count();
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "total_tested": results.len(),
            "healthy_count": healthy_count,
            "worker_errors": worker_errors,
            "results": results
        }),
    )
}
