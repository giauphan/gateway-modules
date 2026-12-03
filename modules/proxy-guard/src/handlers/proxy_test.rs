//! Live Upstream Proxy Test Request Handler.
//!
//! Clean Architecture: Interface Adapters Layer.
//! Handles `POST /proxies/test` (and `GET /proxies/test`) to verify live upstream proxy
//! connectivity, authentication (including HTTP 407), latency, and exit IP.

use crate::domain::{ProxyRotationStrategy, ProxySelectionQuery, RequestLogEntry, UpstreamProxy};
use crate::ports::{MetricsPort, ProxyPoolManagementPort};
use crate::proxy_server::probe::{
    probe_upstream_proxy, validate_probe_target_url, ProxyProbeResult, DEFAULT_PROBE_TARGET_URL,
    DEFAULT_PROBE_TIMEOUT_SECS,
};
use crate::rpc::{make_error_resp, make_json_resp};
use crate::service::{current_utc_time_str, ProxyGuardService};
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

#[derive(Debug, Clone)]
pub struct ProxyTestReport {
    pub result: ProxyProbeResult,
    pub group_test: bool,
    pub group_size: usize,
    pub healthy_count: usize,
    pub group_results: Vec<ProxyGroupHostTest>,
}

impl ProxyTestReport {
    pub fn to_json_payload(&self, ok_status_word: &str) -> Value {
        let status = if self.result.ok {
            ok_status_word
        } else {
            "error"
        };
        if self.group_test {
            json!({
                "status": status,
                "result": self.result,
                "group_test": true,
                "group_size": self.group_size,
                "healthy_count": self.healthy_count,
                "group_results": self.group_results
            })
        } else {
            json!({
                "status": status,
                "result": self.result
            })
        }
    }
}

fn probe_group_proxy_hosts(
    group: &UpstreamProxy,
    target_url: &str,
    timeout_secs: u64,
) -> Result<(ProxyProbeResult, usize, Vec<ProxyGroupHostTest>), (u16, String)> {
    validate_probe_target_url(target_url).map_err(|e| (400, e))?;
    let hosts = group.concrete_hosts();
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

    Ok((aggregate, healthy_count, group_results))
}

fn record_test_health_and_log(
    service: &ProxyGuardService,
    proxy: &UpstreamProxy,
    target_url: &str,
    result: &ProxyProbeResult,
    group_counts: Option<(usize, usize)>,
    body: &Value,
) {
    if result.ok {
        service.record_proxy_result(&proxy.id, true);
    } else if result.auth_error {
        service.record_proxy_auth_failure_with_reason(&proxy.id, result.error.as_deref());
    } else {
        service.record_proxy_failure_with_reason(&proxy.id, result.error.as_deref());
    }

    let action = match group_counts {
        Some((healthy, total)) if healthy == total => {
            format!("Group Test {healthy}/{total} OK ({}ms)", result.latency_ms)
        }
        Some((healthy, total)) if healthy > 0 => format!("Group Test Partial {healthy}/{total}"),
        Some((_, total)) if result.auth_error => format!("Group Test 407 (0/{total})"),
        Some((_, total)) => format!("Group Test Failed (0/{total})"),
        None => {
            if result.ok {
                format!("Test OK ({}ms)", result.latency_ms)
            } else if result.auth_error {
                "Test 407 (Quarantined)".to_string()
            } else {
                "Test Failed".to_string()
            }
        }
    };
    let reason = match (&result.exit_ip, &result.error) {
        (Some(ip), Some(err)) => format!(
            "exit_ip={ip} | {}",
            err.chars().take(100).collect::<String>()
        ),
        (Some(ip), None) => format!("exit_ip={ip} status={}", result.http_status.unwrap_or(0)),
        (None, Some(err)) => err.chars().take(120).collect(),
        (None, None) => format!("status={}", result.http_status.unwrap_or(0)),
    };
    let client_ip = body
        .get("client_ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    service.log_request(RequestLogEntry {
        id: format!("test_{}", proxy.host),
        timestamp: current_utc_time_str(),
        method: "TEST".to_string(),
        url: target_url.to_string(),
        host: format!("{}:{}", proxy.host, proxy.port),
        action,
        category: "ProxyTest".to_string(),
        reason,
        bytes_saved: 0,
        client_ip,
        upstream_proxy: Some(proxy.id.clone()),
    });
}

/// Executes a proxy probe against an explicit `id` (probing all concrete hosts if it is a Group Proxy),
/// an ad-hoc `url`, or the next selected pool proxy.
pub fn execute_proxy_test_report(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<ProxyTestReport, (u16, String)> {
    service.reload_live_state();

    let target_url = body
        .get("target_url")
        .or_else(|| body.get("test_url"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROBE_TARGET_URL);

    let timeout_secs = body
        .get("timeout_secs")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(DEFAULT_PROBE_TIMEOUT_SECS);

    let record_health = body
        .get("record_health")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let (proxy, is_registered) = if let Some(raw_url) = body
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed = UpstreamProxy::parse(raw_url, None, None, None)
            .map_err(|e| (400, format!("Invalid proxy URL: {e}")))?;
        (parsed, false)
    } else if let Some(id) = body
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let found = service
            .list_proxies()
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| (404, format!("Proxy with ID '{id}' not found in pool")))?;
        let group_size = found.group_size();
        if group_size > 1 {
            let (result, healthy_count, group_results) =
                probe_group_proxy_hosts(&found, target_url, timeout_secs)?;
            if record_health {
                record_test_health_and_log(
                    service,
                    &found,
                    target_url,
                    &result,
                    Some((healthy_count, group_results.len())),
                    body,
                );
            }
            return Ok(ProxyTestReport {
                result,
                group_test: true,
                group_size,
                healthy_count,
                group_results,
            });
        }
        (found, true)
    } else {
        let strategy = body
            .get("strategy")
            .and_then(|v| v.as_str())
            .and_then(ProxyRotationStrategy::parse);
        let query = ProxySelectionQuery {
            country: body
                .get("country")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            pool: body
                .get("pool")
                .or_else(|| body.get("pool_name"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            tag: body
                .get("tag")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            session_id: body
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            strategy,
            ..Default::default()
        };
        let selected = service.select_proxy(&query).ok_or_else(|| {
            (
                404,
                "No healthy upstream proxy available in pool".to_string(),
            )
        })?;
        (selected, true)
    };

    let result = probe_upstream_proxy(&proxy, target_url, timeout_secs).map_err(|e| (400, e))?;
    if is_registered && record_health {
        record_test_health_and_log(service, &proxy, target_url, &result, None, body);
    }

    Ok(ProxyTestReport {
        healthy_count: usize::from(result.ok),
        result,
        group_test: false,
        group_size: 1,
        group_results: Vec::new(),
    })
}

/// Executes a proxy probe against an explicit `id`, ad-hoc `url`, or next selected pool proxy.
pub fn execute_proxy_test(
    body: &Value,
    service: &ProxyGuardService,
) -> Result<ProxyProbeResult, (u16, String)> {
    execute_proxy_test_report(body, service).map(|report| report.result)
}

/// POST /proxies/test (and GET /proxies/test)
pub fn handle_test_proxy(body: &Value, service: &ProxyGuardService) -> Value {
    match execute_proxy_test_report(body, service) {
        Ok(report) => make_json_resp(200, report.to_json_payload("ok")),
        Err((code, msg)) => make_error_resp(code, &msg),
    }
}
