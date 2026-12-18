//! Integration tests for Proxy Guard v1.70.2:
//! - Preserves pre-`:3128` client-side RESI savings (`pre_intercept_savings: true` or zero-wire `via_interceptor` reports)
//!   while suppressing wire/forwarded double-counting against `:3128`.
//! - Honors `cumulative: false` / `pre_intercept_savings: true` across rotating `-session-<hex>` sticky leases
//!   so independent browser sessions with `blocked_requests >= 500` and `bytes_saved >= 10 MiB` are never
//!   subtracted against prior sessions in `family_report_watermarks`, while deduplicating same-session retries.
//! - Splits `static_upstream_bytes` / `static_requests` cleanly from legacy `"default"` pool bytes in `/metrics` and `/ui`.

use proxy_guard::domain::ProxyRotationStrategy;
use proxy_guard::handlers::{handle_get_metrics, handle_report_proxy};
use proxy_guard::ports::MetricsPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use proxy_guard::ui::render_dashboard_html;
use serde_json::{json, Value};
use std::sync::Arc;

fn make_service(tag: &str) -> (Arc<ProxyGuardService>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("pg_v1702_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::CostBandit,
    ));
    let svc = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        storage,
        pool,
        3.5,
    ));
    (svc, dir)
}

fn parse_resp_body(resp: &Value) -> Value {
    let raw = resp["body"].as_str().expect("response body string");
    serde_json::from_str(raw).expect("valid json body")
}

#[test]
fn test_pre_intercept_savings_recorded_across_independent_sticky_sessions_without_wire_double_count(
) {
    let (svc, dir) = make_service("pre_intercept");

    // Simulate :3128 recording actual wire RESI transfer first (1.5 MiB RESI used, 12 requests)
    for _ in 0..12 {
        svc.record_upstream_transfer("residential", 24 * 1024, 104 * 1024);
    }

    // Session 1 reports pre-:3128 client-side savings (LocalSocks5Router + RouteOptimizer)
    // with >500 blocked requests and >10 MiB saved, plus accidental wire counters that MUST be zeroed.
    let s1_id = "gw-us.bifrostnetwork.cc:9521:resi.eco-country-us-session-a11111111111-ttl-900";
    let r1 = handle_report_proxy(
        &json!({
            "id": s1_id,
            "success": true,
            "provider": "muse",
            "via_interceptor": true,
            "pre_intercept_savings": true,
            "cumulative": false,
            "blocked_requests": 540,
            "direct_bypassed_requests": 38,
            "bytes_saved": 18 * 1024 * 1024,
            "forwarded_requests": 99,
            "bytes_tx": 500_000,
            "bytes_rx": 1_200_000
        }),
        &svc,
    );
    assert_eq!(r1["status"], 200);
    let b1 = parse_resp_body(&r1);
    assert_eq!(b1["upstream_bytes_used"], 0);

    // Session 2 is an independent browser flow with monotonically larger numbers (610 blocked, 22 MiB saved).
    // With cumulative=false / pre_intercept_savings=true, it MUST add full 22 MiB (total 40 MiB), NOT 4 MiB delta!
    let s2_id = "gw-us.bifrostnetwork.cc:9521:resi.eco-country-us-session-b22222222222-ttl-900";
    let r2 = handle_report_proxy(
        &json!({
            "id": s2_id,
            "success": true,
            "provider": "muse",
            "mode": "intercept",
            "pre_intercept_savings": true,
            "cumulative": false,
            "blocked_requests": 610,
            "direct_bypassed_requests": 42,
            "bytes_saved": 22 * 1024 * 1024
        }),
        &svc,
    );
    assert_eq!(r2["status"], 200);

    // Exact retry of Session 2 (same proxy_id) MUST be deduplicated to delta 0.
    let r2_retry = handle_report_proxy(
        &json!({
            "id": s2_id,
            "success": true,
            "provider": "muse",
            "mode": "intercept",
            "pre_intercept_savings": true,
            "cumulative": false,
            "blocked_requests": 610,
            "direct_bypassed_requests": 42,
            "bytes_saved": 22 * 1024 * 1024
        }),
        &svc,
    );
    let b2_retry = parse_resp_body(&r2_retry);
    assert_eq!(b2_retry["delta_applied"], true);

    // Session 3 uses zero-wire via_interceptor report without explicit pre_intercept_savings flag
    let s3_id = "gw-us.bifrostnetwork.cc:9521:resi.eco-country-ca-session-c33333333333-ttl-900";
    let r3 = handle_report_proxy(
        &json!({
            "id": s3_id,
            "success": true,
            "provider": "muse",
            "via_interceptor": true,
            "cumulative": false,
            "blocked_requests": 100,
            "direct_bypassed_requests": 10,
            "bytes_saved": 5 * 1024 * 1024
        }),
        &svc,
    );
    assert_eq!(r3["status"], 200);

    let m = parse_resp_body(&handle_get_metrics(&svc));
    assert_eq!(m["resi_bytes_saved"], (18 + 22 + 5) * 1024 * 1024);
    assert_eq!(m["resi_blocked_requests"], 540 + 610 + 100);
    assert_eq!(m["resi_direct_bypassed_requests"], 38 + 42 + 10);
    // RESI wire counters remain strictly equal to :3128's 12 transfers (no client wire inflation!)
    assert_eq!(m["resi_requests"], 12);
    assert_eq!(m["resi_upstream_bytes"], 12 * (24 + 104) * 1024);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_static_unmetered_metrics_and_ui_separate_static_ip_from_default_pool() {
    let (svc, dir) = make_service("static_split");

    svc.record_upstream_transfer("residential", 10 * 1024 * 1024, 40 * 1024 * 1024);
    svc.record_upstream_transfer("static_ip", 6 * 1024 * 1024, 64 * 1024 * 1024);
    svc.record_upstream_transfer("default", 1024 * 1024, 9 * 1024 * 1024);

    let m = parse_resp_body(&handle_get_metrics(&svc));
    assert_eq!(m["resi_upstream_bytes"], 50 * 1024 * 1024);
    assert_eq!(m["static_upstream_bytes"], 70 * 1024 * 1024);
    assert_eq!(m["static_requests"], 1);
    assert_eq!(m["metered_upstream_bytes"], 130 * 1024 * 1024);

    let html = render_dashboard_html(&svc);
    assert!(html.contains("70.00 MB"));
    assert!(html.contains("1 reqs &middot; logs skipped"));
    assert!(html.contains("+10.00 MB default pool"));

    let _ = std::fs::remove_dir_all(&dir);
}
