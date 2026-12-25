//! Multi-process SQLite `BEGIN IMMEDIATE` metrics delta merge & checkpoint stability tests (`v1.71.2`).

use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{MetricsPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::GatewaySqliteStorage;
use serde_json::{json, Value};
use std::sync::Arc;

fn build_sqlite_worker(db_path: &std::path::Path, base_dir: &std::path::Path) -> ProxyGuardService {
    let storage = Arc::new(GatewaySqliteStorage::open(db_path, base_dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    ProxyGuardService::new(Arc::clone(&storage) as Arc<_>, storage, pool, 3.5)
}

fn parse_resp(resp: &Value) -> (u64, Value) {
    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0);
    let raw = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    let body: Value = serde_json::from_str(raw).expect("valid json body");
    (status, body)
}

#[test]
fn test_multiprocess_daemon_flush_never_overwrites_http_worker_pre_interceptor_savings() {
    let dir = std::env::temp_dir().join(format!("pg_v1712_mp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("gateway.db");

    // Process A: long-lived :3128 interceptor daemon with batched flushes
    let daemon = build_sqlite_worker(&db_path, &dir);
    daemon.enable_daemon_batching();
    let mut resi_px = UpstreamProxy::parse(
        "http://resi_user:pw@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost US RESI"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi proxy");
    resi_px.pool_name = Some("residential".to_string());
    let resi_id = daemon.add_proxy(resi_px).expect("add resi");

    // Seed baseline traffic on Process A and flush to SQLite
    daemon.record_upstream_transfer("residential", 100_000, 900_000);
    daemon.record_resi_host_transfer("muse.ai:443", 100_000, 900_000);
    daemon.flush_metrics().expect("initial flush");

    // Process B: separate :20129 HTTP worker opened AFTER baseline
    let http_worker = build_sqlite_worker(&db_path, &dir);

    // Anchor a checkpoint on Process B
    let (cp_status, _) = parse_resp(&handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/metrics/checkpoint",
            "body": json!({ "label": "cutover-v1.71.2" }).to_string()
        }),
        &http_worker,
    ));
    assert_eq!(cp_status, 200);

    // Process B receives POST /proxies/report with +15 MiB pre_interceptor_savings
    let (rep_status, _) = parse_resp(&handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": json!({
                "id": resi_id,
                "success": true,
                "provider": "muse",
                "via_interceptor": true,
                "cumulative": false,
                "pre_interceptor_savings": true,
                "blocked_requests": 320,
                "direct_bypassed_requests": 25,
                "bytes_saved": 15_728_640
            }).to_string()
        }),
        &http_worker,
    ));
    assert_eq!(rep_status, 200);

    // Now Process A (:3128 daemon), whose in-memory `resi_bytes_saved` was still 0 when it started,
    // records 20 RESI wire transfers (crossing the 16-event daemon batch threshold) and flushes!
    for _ in 0..20 {
        daemon.record_upstream_transfer("residential", 10_000, 40_000);
        daemon.record_resi_host_transfer("api.muse.ai:443", 10_000, 40_000);
    }
    daemon.flush_metrics().expect("daemon flush");

    // Query GET /metrics on a fresh HTTP worker (simulating next stdio invocation):
    // BOTH Process B's +15 MiB savings AND Process A's +1 MB wire bytes must be preserved
    // with reanchored_after_reset == false!
    let reader = build_sqlite_worker(&db_path, &dir);
    let (get_status, body) = parse_resp(&handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/metrics"
        }),
        &reader,
    ));
    assert_eq!(get_status, 200);

    assert_eq!(body["resi_bytes_saved"], 15_728_640);
    assert_eq!(body["resi_blocked_requests"], 320);
    assert_eq!(body["resi_direct_bypassed_requests"], 25);
    assert_eq!(body["resi_upstream_bytes"], 2_000_000);

    let since = &body["since_checkpoint"];
    assert_eq!(since["reanchored_after_reset"], false);
    assert_eq!(since["resi_bytes_saved"], 15_728_640);
    assert_eq!(since["resi_blocked_requests"], 320);
    assert_eq!(since["resi_direct_bypassed_requests"], 25);
    assert_eq!(since["resi_upstream_bytes"], 1_000_000);
    assert!(since["resi_data_reduction_percentage"].as_f64().unwrap() > 93.0);

    // Next, HTTP worker resets metrics via POST /metrics/reset while Process A records 1 new transfer
    let (reset_status, _) = parse_resp(&handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/metrics/reset"
        }),
        &reader,
    ));
    assert_eq!(reset_status, 200);

    daemon.record_upstream_transfer("residential", 5_000, 15_000);
    daemon.flush_metrics().expect("post-reset daemon flush");

    reader.reload_live_state();
    let post_reset = reader.get_metrics();
    // Process A must NOT resurrect pre-reset 2,000,000 B or 15,728,640 B; only the +20,000 B delta remains!
    assert_eq!(post_reset.residential_upstream_bytes(), 20_000);
    assert_eq!(post_reset.effective_resi_bytes_saved(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}
