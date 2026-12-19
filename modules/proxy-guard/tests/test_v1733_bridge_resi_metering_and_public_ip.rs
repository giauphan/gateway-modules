use proxy_guard::domain::{
    is_bridge_resi_pool, is_metered_residential_pool_or_tag, is_residential_pool_or_tag,
    ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
};
use proxy_guard::handlers::proxy_pool::handle_get_next_proxy;
use proxy_guard::ports::{MetricsPort, ProxyPoolManagementPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::{FileStorageAdapter, GatewaySqliteStorage};
use proxy_guard::ui::render_dashboard_html;
use serde_json::{json, Value};
use std::sync::Arc;

fn make_temp_dir(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

#[test]
fn test_v1733_bridge_resi_separates_mihomo_from_metered_bifrost_bytes_and_ui() {
    assert!(is_bridge_resi_pool("bridge_resi"));
    assert!(is_residential_pool_or_tag("bridge_resi"));
    assert!(!is_metered_residential_pool_or_tag("bridge_resi"));
    assert!(is_metered_residential_pool_or_tag("residential"));

    let mihomo_resi = UpstreamProxy::parse(
        "socks5://127.0.0.1:27909",
        Some("mihomo:美国高速家宽-01 [3x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "resi".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
            "mihomo".to_string(),
            "rate:3x".to_string(),
        ]),
    )
    .expect("mihomo resi")
    .with_pool_and_sticky(Some("residential".to_string()), None);

    let bifrost_resi = UpstreamProxy::parse(
        "http://resi.eco_user-country-us-session-abc-ttl-300:pw@gw-us.bifrostnetwork.cc:9521",
        Some("bifrost-us"),
        Some("US"),
        Some(vec![
            "bifrostnetwork".to_string(),
            "residential".to_string(),
        ]),
    )
    .expect("bifrost resi")
    .with_pool_and_sticky(Some("residential".to_string()), None);

    assert!(mihomo_resi.is_subscription_bridge_resi());
    assert!(!bifrost_resi.is_subscription_bridge_resi());
    assert_eq!(mihomo_resi.effective_pool_label(None), "bridge_resi");
    assert_eq!(
        mihomo_resi.effective_pool_label(Some("residential")),
        "bridge_resi"
    );
    assert_eq!(
        bifrost_resi.effective_pool_label(Some("residential")),
        "residential"
    );

    let dir = make_temp_dir("pg_v1733_metrics");
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::LowestFailures,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let _ = service.set_metrics_checkpoint(Some("v1.73.3-base".to_string()));
    service.record_upstream_transfer("bridge_resi", 50 * 1024 * 1024, 450 * 1024 * 1024);
    service.record_upstream_transfer("residential", 2 * 1024 * 1024, 8 * 1024 * 1024);

    let m = service.get_metrics();
    assert_eq!(m.residential_upstream_bytes(), 10 * 1024 * 1024);
    assert_eq!(m.bridge_resi_upstream_bytes(), 500 * 1024 * 1024);

    let payload = proxy_guard::handlers::stats::build_enriched_metrics_payload(&service);
    assert_eq!(
        payload["resi_upstream_bytes"].as_u64(),
        Some(10 * 1024 * 1024)
    );
    assert_eq!(
        payload["bridge_resi_upstream_bytes"].as_u64(),
        Some(500 * 1024 * 1024)
    );
    assert_eq!(
        payload["since_checkpoint"]["mb_resi_upstream_used"].as_f64(),
        Some(10.0)
    );
    assert_eq!(
        payload["since_checkpoint"]["mb_bridge_resi_upstream_used"].as_f64(),
        Some(500.0)
    );

    let html = render_dashboard_html(&service);
    assert!(html.contains("Bridge RESI (Sub / Unmetered)"));
    assert!(html.contains("500.00 MB"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v1733_pool_prefers_mihomo_bridge_resi_over_bifrost_and_bridge_resi_fails_closed() {
    let dir = make_temp_dir("pg_v1733_pool");
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    let mihomo_us = UpstreamProxy::parse(
        "socks5://127.0.0.1:27909",
        Some("mihomo:美国高速家宽-01 [3x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "resi".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
            "mihomo".to_string(),
        ]),
    )
    .expect("mihomo")
    .with_pool_and_sticky(Some("residential".to_string()), None);

    let bifrost_us = UpstreamProxy::parse(
        "http://resi.eco_4a51-country-us-session-7577-ttl-300:pw@gw-us.bifrostnetwork.cc:9521",
        Some("bifrost"),
        Some("US"),
        Some(vec![
            "bifrostnetwork".to_string(),
            "residential".to_string(),
        ]),
    )
    .expect("bifrost")
    .with_pool_and_sticky(Some("residential".to_string()), None);

    service.add_proxy(bifrost_us).expect("add bifrost");
    service.add_proxy(mihomo_us).expect("add mihomo");

    // Generic pool=residential + country=US must strictly prefer healthy Mihomo bridge_resi over paid Bifrost
    for i in 0..4 {
        let picked = service
            .select_proxy(&ProxySelectionQuery {
                country: Some("US".to_string()),
                session_id: Some(format!("sess_{i}")),
                pool: Some("residential".to_string()),
                provider: Some("muse".to_string()),
                ..Default::default()
            })
            .expect("selected");
        assert_eq!(picked.id, "127.0.0.1:27909");
    }

    // CA has no Mihomo bridge_resi node, so pool=residential + country=CA still adapts/selects Bifrost
    let picked_ca = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("CA".to_string()),
            session_id: Some("sess_ca".to_string()),
            pool: Some("residential".to_string()),
            provider: Some("muse".to_string()),
            ..Default::default()
        })
        .expect("ca fallback");
    assert!(picked_ca.host.contains("bifrostnetwork.cc"));

    // Strict pool=bridge_resi NEVER falls back to paid Bifrost even when Mihomo node is removed/offline
    service
        .remove_proxy("127.0.0.1:27909")
        .expect("remove mihomo");
    let q_strict = ProxySelectionQuery {
        country: Some("US".to_string()),
        session_id: Some("museacc1".to_string()),
        pool: Some("bridge_resi".to_string()),
        provider: Some("muse".to_string()),
        ..Default::default()
    };
    assert!(
        service.select_proxy(&q_strict).is_none(),
        "pool=bridge_resi must fail closed instead of leaking onto paid Bifrost"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v1733_sqlite_persists_detected_public_ip_across_daemon_and_stdio_worker() {
    let dir = make_temp_dir("pg_v1733_pubip");
    let db_path = dir.join("gateway.db");

    let daemon_storage =
        Arc::new(GatewaySqliteStorage::open(&db_path, &dir).expect("open sqlite 1"));
    let daemon_pool = Arc::new(ProxyPool::new(
        Arc::clone(&daemon_storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let daemon_svc = ProxyGuardService::new(
        Arc::clone(&daemon_storage) as Arc<_>,
        Arc::clone(&daemon_storage) as Arc<_>,
        daemon_pool,
        3.5,
    );

    let mihomo_us = UpstreamProxy::parse(
        "socks5://127.0.0.1:27909",
        Some("mihomo:美国高速家宽-01 [3x]"),
        Some("US"),
        Some(vec![
            "residential".to_string(),
            "bridge_resi".to_string(),
            "bridge:mihomo".to_string(),
        ]),
    )
    .expect("mihomo")
    .with_pool_and_sticky(Some("residential".to_string()), None);
    daemon_svc.add_proxy(mihomo_us).expect("add");
    daemon_svc.set_detected_public_ip("132.226.92.23".to_string());

    // Simulate separate stdio-stream worker spawned by toolcase-gateway without --proxy-port
    let worker_storage =
        Arc::new(GatewaySqliteStorage::open(&db_path, &dir).expect("open sqlite 2"));
    let worker_pool = Arc::new(ProxyPool::new(
        Arc::clone(&worker_storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let worker_svc = ProxyGuardService::new(
        Arc::clone(&worker_storage) as Arc<_>,
        Arc::clone(&worker_storage) as Arc<_>,
        worker_pool,
        3.5,
    );
    assert_eq!(
        worker_svc.get_detected_public_ip().as_deref(),
        Some("132.226.92.23")
    );

    let resp = handle_get_next_proxy(
        &json!({
            "pool": "residential",
            "country": "US",
            "provider": "muse",
            "session_id": "wl:phone:test",
            "client_ip": "140.245.103.185",
            "request_host": "gateway.genrostore.com",
            "behind_cloudflare": true
        }),
        &worker_svc,
    );
    assert_eq!(resp["status"], 200);
    let body: Value =
        serde_json::from_str(resp["body"].as_str().expect("body str")).expect("valid json");
    assert_eq!(body["interceptor_server"], "http://132.226.92.23:3128");
    assert_eq!(
        body["playwright_config"]["server"],
        "http://132.226.92.23:3128"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
