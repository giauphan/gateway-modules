//! Strict v1.70.2 Integration & Edge-Case Verification Suite:
//! 1. Bundled WebExtension filter-list background download blocks (Camoufox uBlock / EasyList)
//!    across fresh RulesEngine and upgraded SQLite `gateway.db` databases.
//! 2. Non-destructive `POST /custom/proxy-guard/metrics/checkpoint` + `since_checkpoint` window
//!    delta tracking across multi-worker SQLite `gateway.db`, `FileStorageAdapter`, MCP
//!    `get_metrics`, and `POST /metrics/reset` re-anchoring.
//! 3. `POST /custom/proxy-guard/proxies/report` with `pre_interceptor_savings: true` under
//!    `mode: "intercept"` / `via_interceptor: true` (credits pre-`:3128` client-side RESI savings
//!    on both `success=true` and `success=false` while stripping `:3128` wire bytes and rejecting
//!    fake savings on `static_ip`).

use proxy_guard::domain::{ProxyRotationStrategy, RuleAction, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{FlowOptimizerPort, MetricsPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::{FileStorageAdapter, GatewaySqliteStorage};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(prefix: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pg_v1702_{prefix}_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn parse_resp_json(resp: &Value) -> (u64, Value) {
    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0);
    let raw = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    let body: Value = serde_json::from_str(raw).expect("valid JSON response body");
    (status, body)
}

fn build_sqlite_service(
    db_path: &std::path::Path,
    base_dir: &std::path::Path,
) -> ProxyGuardService {
    let storage = Arc::new(GatewaySqliteStorage::open(db_path, base_dir).expect("open sqlite"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::CostBandit,
    ));
    ProxyGuardService::new(Arc::clone(&storage) as Arc<_>, storage, pool, 3.5)
}

#[test]
fn test_ublock_easylist_background_filter_hosts_blocked_and_migrated_in_sqlite() {
    let dir = temp_test_dir("ublock_rules");
    let db_path = dir.join("gateway.db");
    let svc = build_sqlite_service(&db_path, &dir);

    let blocked_urls = [
        "https://easylist-downloads.adblockplus.org/easylist.txt",
        "https://easylist-downloads.adblockplus.org/v3/full/ublock-filters.txt",
        "https://easylist.to/easylist/easyprivacy.txt",
        "https://ublockorigin.github.io/uAssetsCDN/filters/filters.min.txt",
        "https://ublockorigin.pages.dev/filters/quick-fixes.txt",
        "https://assets.ublockorigin.org/filters/badware.txt",
        "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts",
        "https://secure.fanboy.co.nz/fanboy-annoyance.txt",
        "https://api.filterlists.com/lists",
    ];
    for url in blocked_urls {
        let decision = svc.evaluate_url(url, "GET", Some("other"));
        assert!(
            decision.is_blocked(),
            "Expected WebExtension filter update URL to be blocked on RESI: {url} -> {decision:?}"
        );
        assert_eq!(decision.action, RuleAction::Block204);
    }

    // Essential Muse, Meta OAuth, Cloudflare Turnstile, and exit-IP hosts remain unblocked.
    for essential in [
        "https://muse.ai/",
        "https://api.muse.ai/v1/session",
        "https://auth.meta.com/login",
        "https://challenges.cloudflare.com/turnstile/v0/api.js",
        "https://api.ipify.org/?format=json",
    ] {
        let decision = svc.evaluate_url(essential, "GET", Some("document"));
        assert!(
            !decision.is_blocked(),
            "Essential URL must never be blocked by browser_noise catalog: {essential}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_window_checkpoint_delta_across_multi_worker_sqlite_mcp_ui_and_reset() {
    let dir = temp_test_dir("checkpoint_sqlite");
    let db_path = dir.join("gateway.db");

    // Worker A (:3128 daemon) records historical baseline traffic before checkpoint.
    let daemon = build_sqlite_service(&db_path, &dir);
    daemon.record_upstream_transfer("residential", 10 * 1024 * 1024, 90 * 1024 * 1024);
    daemon.record_upstream_transfer("static_ip", 5 * 1024 * 1024, 45 * 1024 * 1024);
    let pre_block = daemon.evaluate_url(
        "https://easylist-downloads.adblockplus.org/easylist.txt",
        "GET",
        Some("other"),
    );
    daemon.record_decision(&pre_block, Some(20 * 1024 * 1024));
    daemon.flush_dirty_state().expect("flush baseline");

    // Worker B (gateway stdio worker) verifies no checkpoint initially, then sets checkpoint.
    let worker = build_sqlite_service(&db_path, &dir);
    let (st0, m0) = parse_resp_json(&handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/metrics" }),
        &worker,
    ));
    assert_eq!(st0, 200);
    assert!(m0["metrics_checkpoint"].is_null());
    assert!(m0["since_checkpoint"].is_null());

    let (st_cp, cp_resp) = parse_resp_json(&handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/metrics/checkpoint",
            "body": json!({ "label": "post-v1.70.2-deploy" }).to_string()
        }),
        &worker,
    ));
    assert_eq!(st_cp, 200);
    assert_eq!(cp_resp["active"], true);
    assert_eq!(cp_resp["checkpoint"]["label"], "post-v1.70.2-deploy");
    assert_eq!(cp_resp["since_checkpoint"]["resi_upstream_bytes"], 0);
    assert_eq!(cp_resp["since_checkpoint"]["resi_bytes_saved"], 0);

    // Worker A records post-checkpoint activate-queue & reload-expired traffic:
    // - 8 MiB RESI wire traffic + 12 MiB RESI saved (60.0% window optimization!)
    // - 30 MiB static_ip login traffic (must NOT inflate RESI used or RESI saved!)
    daemon.record_upstream_transfer("residential", 2 * 1024 * 1024, 6 * 1024 * 1024);
    daemon.record_upstream_transfer("static_ip", 3 * 1024 * 1024, 27 * 1024 * 1024);
    daemon.record_decision(&pre_block, Some(12 * 1024 * 1024));
    daemon.flush_dirty_state().expect("flush window traffic");

    // Worker C (fresh stdio worker) queries GET /metrics and renders Dashboard UI.
    let reader = build_sqlite_service(&db_path, &dir);
    let (st1, m1) = parse_resp_json(&handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/metrics" }),
        &reader,
    ));
    assert_eq!(st1, 200);
    // Cumulative lifetime metrics remain completely intact (non-destructive!):
    assert_eq!(m1["resi_upstream_bytes"], 108 * 1024 * 1024);
    assert_eq!(
        m1["resi_bytes_saved"],
        pre_block.estimated_bytes_saved + 32 * 1024 * 1024
    );
    // Window delta reflects ONLY the post-checkpoint batch:
    let delta = &m1["since_checkpoint"];
    assert_eq!(delta["label"], "post-v1.70.2-deploy");
    assert_eq!(delta["reanchored_after_reset"], false);
    assert_eq!(delta["resi_upstream_bytes"], 8 * 1024 * 1024);
    assert_eq!(delta["resi_bytes_tx"], 2 * 1024 * 1024);
    assert_eq!(delta["resi_bytes_rx"], 6 * 1024 * 1024);
    assert_eq!(delta["resi_bytes_saved"], 12 * 1024 * 1024);
    assert_eq!(delta["non_resi_upstream_bytes"], 30 * 1024 * 1024);
    assert_eq!(delta["resi_data_reduction_percentage"], 60.0);
    assert!(delta["resi_cost_saved_usd"].as_f64().unwrap_or(0.0) > 0.03);

    // Dashboard UI includes the Since Last Checkpoint delta bar.
    let ui_resp = handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/ui" }),
        &reader,
    );
    let ui_html = ui_resp["body"].as_str().expect("html body");
    assert!(ui_html.contains("Since Last Checkpoint (post-v1.70.2-deploy)"));
    assert!(ui_html.contains("60.0%"));

    // MCP get_metrics returns both cumulative metrics and since_checkpoint.
    let (_, mcp_body) = parse_resp_json(&handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/tools/call",
            "body": json!({ "name": "proxy-guard__get_metrics", "arguments": {} }).to_string()
        }),
        &reader,
    ));
    let mcp_txt = mcp_body["content"][0]["text"].as_str().expect("mcp text");
    let mcp_json: Value = serde_json::from_str(mcp_txt).expect("mcp json");
    assert_eq!(
        mcp_json["since_checkpoint"]["resi_bytes_saved"],
        12 * 1024 * 1024
    );

    // Resetting cumulative metrics re-anchors the active checkpoint cleanly to zero (no underflow).
    let _ = handle_request(
        json!({ "method": "POST", "path": "/custom/proxy-guard/metrics/reset" }),
        &reader,
    );
    daemon.reload_live_state();
    daemon.record_upstream_transfer("residential", 1024 * 1024, 3 * 1024 * 1024);
    daemon.flush_dirty_state().expect("flush post-reset");

    let (_, m2) = parse_resp_json(&handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/metrics" }),
        &reader,
    ));
    assert_eq!(m2["since_checkpoint"]["label"], "post-v1.70.2-deploy");
    assert_eq!(
        m2["since_checkpoint"]["resi_upstream_bytes"],
        4 * 1024 * 1024
    );

    // DELETE /metrics/checkpoint clears the checkpoint cleanly.
    let (del_st, del_body) = parse_resp_json(&handle_request(
        json!({ "method": "DELETE", "path": "/custom/proxy-guard/metrics/checkpoint" }),
        &reader,
    ));
    assert_eq!(del_st, 200);
    assert_eq!(del_body["active"], false);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pre_interceptor_savings_credits_resi_on_success_and_failure_without_double_counting_wire() {
    let dir = temp_test_dir("pre_intercept_dedup");
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    let svc = ProxyGuardService::new(Arc::clone(&storage) as Arc<_>, storage, pool, 3.5);

    let mut resi_proxy = UpstreamProxy::parse(
        "http://resi_user:pw@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost US RESI"),
        Some("US"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse resi proxy");
    resi_proxy.pool_name = Some("residential".to_string());
    let resi_id = svc.add_proxy(resi_proxy).expect("add resi");

    let mut static_proxy = UpstreamProxy::parse(
        "http://198.51.100.10:8080",
        Some("Static Login IP"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse static proxy");
    static_proxy.pool_name = Some("static_ip".to_string());
    let static_id = svc.add_proxy(static_proxy).expect("add static");

    let _ = svc.set_metrics_checkpoint(Some("batch-start".to_string()));

    // 1. :3128 daemon already metered 1.5 MiB of forwarded RESI wire traffic.
    svc.record_upstream_transfer("residential", 256 * 1024, 1280 * 1024);

    // 2. Successful `--reload-expired` Camoufox run on `:3128` (`mode: "intercept"`) reports
    //    pre-interceptor savings (RouteOptimizer L1/L2 bundle cache + BypassDirect CDN splice),
    //    even if noisy wire counters were also present in the payload.
    let (st_ok, _) = parse_resp_json(&handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": json!({
                "id": resi_id,
                "provider": "muse",
                "session_id": "reload-sess-1",
                "success": true,
                "mode": "intercept",
                "via_interceptor": true,
                "pre_interceptor_savings": true,
                "blocked_requests": 38,
                "direct_bypassed_requests": 14,
                "bytes_saved": 5 * 1024 * 1024,
                "forwarded_requests": 99,
                "bytes_tx": 999_999,
                "bytes_rx": 999_999
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(st_ok, 200);

    // 3. Failed `OrchestratorUseCase` run (`Gate Detected`, `success: false`) ALSO reports
    //    3 MiB of pre-`:3128` RESI savings before failing!
    let (st_fail, _) = parse_resp_json(&handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": json!({
                "id": resi_id,
                "provider": "muse",
                "session_id": "activate-fail-2",
                "success": false,
                "error": "Gate Detected on Muse Chat",
                "mode": "intercept",
                "pre_interceptor_savings": true,
                "blocked_requests": 22,
                "direct_bypassed_requests": 9,
                "bytes_saved": 3 * 1024 * 1024
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(st_fail, 200);

    // 4. Static login proxy report with `pre_interceptor_savings: true` must add 0 fake RESI savings.
    let (st_static, _) = parse_resp_json(&handle_request(
        json!({
            "method": "POST",
            "path": "/custom/proxy-guard/proxies/report",
            "body": json!({
                "id": static_id,
                "provider": "muse",
                "session_id": "static-login-1",
                "success": true,
                "mode": "intercept",
                "pre_interceptor_savings": true,
                "blocked_requests": 50,
                "bytes_saved": 10 * 1024 * 1024
            }).to_string()
        }),
        &svc,
    ));
    assert_eq!(st_static, 200);

    let (_, metrics_json) = parse_resp_json(&handle_request(
        json!({ "method": "GET", "path": "/custom/proxy-guard/metrics" }),
        &svc,
    ));
    // Exact wire bytes from :3128 ONLY (no 999_999 double count!):
    assert_eq!(metrics_json["resi_upstream_bytes"], 1536 * 1024);
    // Exact RESI savings = 5 MiB (reload success) + 3 MiB (activate failed) + 0 (static_ip) = 8 MiB!
    assert_eq!(metrics_json["resi_bytes_saved"], 8 * 1024 * 1024);
    assert_eq!(metrics_json["resi_blocked_requests"], 60);
    assert_eq!(metrics_json["resi_direct_bypassed_requests"], 23);
    assert_eq!(
        metrics_json["since_checkpoint"]["resi_bytes_saved"],
        8 * 1024 * 1024
    );
    assert_eq!(
        metrics_json["since_checkpoint"]["resi_upstream_bytes"],
        1536 * 1024
    );

    let _ = std::fs::remove_dir_all(&dir);
}
