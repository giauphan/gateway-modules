use super::*;
use proxy_guard::storage::FileStorageAdapter;

fn make_test_service(dir: &std::path::Path, strategy: ProxyRotationStrategy) -> ProxyGuardService {
    let storage = Arc::new(FileStorageAdapter::new(dir));
    let pool = Arc::new(ProxyPool::new(Arc::clone(&storage) as Arc<_>, strategy));
    ProxyGuardService::new(Arc::clone(&storage) as Arc<_>, storage, pool, 3.5)
}

#[test]
fn test_cli_round_robin_flag_forces_round_robin_over_config() {
    let args = vec![
        "proxy-guard".to_string(),
        "--strategy".to_string(),
        "sticky_session".to_string(),
        "--round-robin".to_string(),
    ];
    let cfg = parse_cli_and_env(&args)
        .expect("parse args")
        .expect("config");
    assert!(cfg.round_robin);
    assert_eq!(cfg.configured_strategy.as_deref(), Some("round_robin"));

    let args_alias = vec!["proxy-guard".to_string(), "--round-robin-proxy".to_string()];
    let cfg_alias = parse_cli_and_env(&args_alias)
        .expect("parse alias")
        .expect("cfg");
    assert!(cfg_alias.round_robin);
    assert_eq!(
        cfg_alias.configured_strategy.as_deref(),
        Some("round_robin")
    );

    let temp_dir = std::env::temp_dir().join(format!("pg_cli_rr_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    std::fs::write(
        temp_dir.join("config.json"),
        r#"{"rotation_strategy":"sticky_session"}"#,
    )
    .expect("write config.json");

    let svc = make_test_service(&temp_dir, ProxyRotationStrategy::StickySession);
    let _ = init_proxies(
        &svc,
        Vec::new(),
        cfg.configured_strategy,
        cfg.round_robin,
        None,
        None,
        &temp_dir,
    );
    assert_eq!(svc.get_strategy(), ProxyRotationStrategy::RoundRobin);
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_and_config_resi_allowed_providers_override() {
    let args = vec![
        "proxy-guard".to_string(),
        "--resi-allowed-providers".to_string(),
        " Meta, domain ,META ".to_string(),
    ];
    let cfg = parse_cli_and_env(&args)
        .expect("parse args")
        .expect("config");
    assert_eq!(
        cfg.resi_allowed_providers,
        Some(vec!["meta".to_string(), "domain".to_string()])
    );

    let temp_dir = std::env::temp_dir().join(format!("pg_cli_resi_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    std::fs::write(
        temp_dir.join("config.json"),
        r#"{"resi_allowed_providers":["Muse","domain"]}"#,
    )
    .expect("write config.json");

    let svc = make_test_service(&temp_dir, ProxyRotationStrategy::RoundRobin);
    let _ = init_proxies(&svc, Vec::new(), None, false, None, None, &temp_dir);
    assert_eq!(
        svc.get_resi_allowed_providers(),
        vec!["muse".to_string(), "domain".to_string()]
    );
    let _ = init_proxies(
        &svc,
        Vec::new(),
        None,
        false,
        None,
        cfg.resi_allowed_providers,
        &temp_dir,
    );
    assert_eq!(
        svc.get_resi_allowed_providers(),
        vec!["meta".to_string(), "domain".to_string()]
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_init_proxies_preserves_dashboard_default_route_until_config_changes() {
    let temp_dir = std::env::temp_dir().join(format!("pg_cfg_route_sync_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    std::fs::write(
        temp_dir.join("config.json"),
        r#"{"default_route":"direct"}"#,
    )
    .expect("cfg");
    let svc1 = make_test_service(&temp_dir, ProxyRotationStrategy::RoundRobin);
    let _ = init_proxies(&svc1, Vec::new(), None, false, None, None, &temp_dir);
    assert_eq!(svc1.get_default_route(), DefaultRoute::Direct);
    svc1.set_default_route(DefaultRoute::ForwardUpstream)
        .expect("dashboard update");
    let svc2 = make_test_service(&temp_dir, ProxyRotationStrategy::RoundRobin);
    let _ = init_proxies(&svc2, Vec::new(), None, false, None, None, &temp_dir);
    assert_eq!(svc2.get_default_route(), DefaultRoute::ForwardUpstream);
    std::fs::write(
        temp_dir.join("config.json"),
        r#"{"default_route":"pool:residential"}"#,
    )
    .expect("cfg2");
    let svc3 = make_test_service(&temp_dir, ProxyRotationStrategy::RoundRobin);
    let _ = init_proxies(&svc3, Vec::new(), None, false, None, None, &temp_dir);
    assert_eq!(
        svc3.get_default_route(),
        DefaultRoute::Pool("residential".to_string())
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_init_proxies_does_not_resurrect_removed_proxies_when_config_unchanged() {
    use proxy_guard::ports::ProxyPoolManagementPort;

    let temp_dir =
        std::env::temp_dir().join(format!("pg_cfg_proxy_del_sync_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    std::fs::write(
        temp_dir.join("config.json"),
        r#"{"upstream_proxies":[{"url":"socks5://resi.eco_4a51f9c944-country-us-session-init-ttl-300:secret@gw-us.bifrostnetwork.cc:9521","pool_name":"residential"}]}"#,
    )
    .expect("cfg");

    let svc1 = make_test_service(&temp_dir, ProxyRotationStrategy::LowestFailures);
    let _ = init_proxies(&svc1, Vec::new(), None, false, None, None, &temp_dir);
    let list1 = svc1.list_proxies();
    assert_eq!(list1.len(), 1);

    // User removes the RESI proxy completely
    svc1.remove_proxy(&list1[0].id).expect("remove proxy");
    assert!(svc1.list_proxies().is_empty());

    // Restarting with the exact same config.json must NOT resurrect the deleted RESI proxy
    let svc2 = make_test_service(&temp_dir, ProxyRotationStrategy::LowestFailures);
    let _ = init_proxies(&svc2, Vec::new(), None, false, None, None, &temp_dir);
    assert!(
        svc2.list_proxies().is_empty(),
        "Deleted proxy must stay deleted across restarts unless config.json changed"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_v1_68_1_resolve_listener_bind_port_isolates_stdio_workers_from_daemon() {
    assert_eq!(
        resolve_listener_bind_port(None, Some(3128), false),
        (None, false)
    );
    assert_eq!(
        resolve_listener_bind_port(None, Some(3128), true),
        (Some(3128), false)
    );
    assert_eq!(
        resolve_listener_bind_port(Some(3128), Some(3128), false),
        (Some(3128), true)
    );
    assert_eq!(
        resolve_listener_bind_port(Some(0), Some(3128), true),
        (None, false)
    );
}

#[test]
fn test_v1_68_2_sticky_template_preview_and_table_badge_rendered() {
    use proxy_guard::domain::{StickySessionConfig, UpstreamProxy};
    use proxy_guard::ports::ProxyPoolManagementPort;

    let temp_dir =
        std::env::temp_dir().join(format!("pg_ui_sticky_tmpl_v1682_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("mkdir");
    let svc = make_test_service(&temp_dir, ProxyRotationStrategy::CostBandit);
    let sticky = StickySessionConfig {
        enabled: true,
        ttl_secs: 600,
        username_template: Some("{base_user}-country-{country}-session-{session_id}".to_string()),
    };
    let proxy = UpstreamProxy::parse(
        "socks5://user1:secret@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost US"),
        Some("US"),
        None,
    )
    .expect("parse upstream proxy")
    .with_pool_and_sticky(Some("residential".to_string()), Some(sticky));
    svc.add_proxy(proxy).expect("add sticky proxy");

    let html = proxy_guard::ui::render_dashboard_html(&svc);
    for marker in [
        "id=\"proxyStickyTemplatePreview\"",
        "id=\"editProxyStickyTemplatePreview\"",
        "syncStickyTemplatePreview(",
        "select.tmpl-select-active",
        "Sticky &middot; 600s",
    ] {
        assert!(html.contains(marker), "missing v1.68.2 UI marker: {marker}");
    }
    let _ = std::fs::remove_dir_all(&temp_dir);
}
