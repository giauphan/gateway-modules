use proxy_guard::domain::{ProxyRotationStrategy, RuleAction, UpstreamProxy};
use proxy_guard::ports::MetricsPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::rules_engine::RulesEngine;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use proxy_guard::ui::render_dashboard_html;
use std::sync::Arc;

#[test]
fn effective_pool_label_attributes_unspecified_pool_queries_to_selected_proxy_tier() {
    let mut resi =
        UpstreamProxy::parse("http://198.51.100.11:823", None, Some("US"), None).expect("resi");
    resi.pool_name = Some("residential".to_string());

    let mut sticky_resi =
        UpstreamProxy::parse("http://198.51.100.13:823", None, Some("US"), None).expect("sticky");
    sticky_resi.sticky_session = Some(proxy_guard::domain::StickySessionConfig {
        enabled: true,
        username_template: Some("user-sess-{session}".to_string()),
        ttl_secs: 900,
    });

    let mut static_ip =
        UpstreamProxy::parse("https://198.51.100.12:443", None, Some("US"), None).expect("static");
    static_ip.pool_name = Some("static_ip".to_string());

    let generic =
        UpstreamProxy::parse("http://198.51.100.10:8080", None, Some("US"), None).expect("generic");

    assert_eq!(resi.effective_pool_label(None), "residential");
    assert_eq!(sticky_resi.effective_pool_label(None), "residential");
    assert_eq!(static_ip.effective_pool_label(None), "static_ip");
    assert_eq!(generic.effective_pool_label(None), "default");
    assert_eq!(
        static_ip.effective_pool_label(Some("custom_isp")),
        "custom_isp"
    );
}

#[test]
fn expanded_pre_connect_catalog_bypasses_stateless_cdns_and_blocks_font_video_cdns() {
    let engine = RulesEngine::with_builtin_rules();

    for direct_host in [
        "https://s.ytimg.com/",
        "https://static.cdninstagram.com/",
        "https://pbs.twimg.com/",
        "https://www.redditstatic.com/",
        "https://static.licdn.com/",
        "https://sf16-website-login.neutral.ttwstatic.com/",
        "https://files.pythonhosted.org/",
        "https://objects.githubusercontent.com/",
        "https://registry.npmjs.org/",
        "https://static.crates.io/",
    ] {
        let dec = engine.evaluate(direct_host, "CONNECT", None);
        assert_eq!(
            dec.action,
            RuleAction::BypassDirect,
            "expected BypassDirect for {direct_host}, got {:?}",
            dec.action
        );
    }

    for blocked_host in [
        "https://video.xx.fbcdn.net/",
        "https://v.redd.it/",
        "https://use.typekit.net/",
        "https://fonts.shopifycdn.com/",
        "https://cdn.fontshare.com/",
    ] {
        let dec = engine.evaluate(blocked_host, "CONNECT", None);
        assert!(
            dec.is_blocked(),
            "expected Blocked at CONNECT stage for {blocked_host}, got {:?}",
            dec.action
        );
    }
}

#[test]
fn raw_ip_resi_block_increments_blocked_without_inflating_forwarded_and_ui_shows_non_resi() {
    let dir = std::env::temp_dir().join(format!(
        "pg_v165_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    service.record_raw_ip_resi_block("https://198.51.100.77:443/", Some("127.0.0.1"));
    service.record_upstream_transfer("residential", 10 * 1024 * 1024, 90 * 1024 * 1024);
    service.record_upstream_transfer("static_ip", 5 * 1024 * 1024, 45 * 1024 * 1024);

    let m = service.get_metrics();
    assert_eq!(m.blocked_requests, 1);
    assert_eq!(m.forwarded_requests, 0);

    let html = render_dashboard_html(&service);
    assert!(html.contains("RESI 100.00 MB"));
    assert!(html.contains("Non-RESI 50.00 MB"));
    assert!(html.contains("SI 0.157 GB"));

    let _ = std::fs::remove_dir_all(&dir);
}
