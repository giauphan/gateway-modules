use proxy_guard::domain::ProxyRotationStrategy;
use proxy_guard::ports::FlowOptimizerPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use std::sync::Arc;

#[test]
fn test_script_generation_targets() {
    let temp_dir = std::env::temp_dir().join(format!("pg_script_test_{}", std::process::id()));
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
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

    let pw_ts = service.generate_client_script("playwright_ts").unwrap();
    assert!(pw_ts.contains("launchPersistentContext"));
    assert!(pw_ts.contains("enablePageRouteBlocking = false"));
    assert!(pw_ts.contains("disable_non_proxied_udp"));
    assert!(pw_ts.contains("timezoneId"));
    assert!(pw_ts.contains("locale"));
    assert!(pw_ts.contains("userDataDir"));
    assert!(pw_ts.contains("sessionId"));
    assert!(pw_ts.contains("cache/browser_assets"));
    assert!(pw_ts.contains("hatch.metaaivm.com"));
    assert!(pw_ts.contains("FIREFOX_CAMOUFOX_PREFS"));
    assert!(pw_ts.contains("aus5.mozilla.org"));
    assert!(pw_ts.contains("fonts.googleapis.com"));
    assert!(pw_ts.contains("online-metrix.net"));
    assert!(pw_ts.contains("content.sheerid.com"));
    assert!(pw_ts.contains("assets-resources.sheerid.com"));
    assert!(pw_ts.contains("orgsearch.sheerid.net"));
    assert!(pw_ts.contains("SPA_STATIC_BUNDLE_HOSTS"));
    assert!(pw_ts.contains("accounts.google.com"));
    assert!(pw_ts.contains("ipinfo.io"));
    assert!(pw_ts.contains("ip-api.com"));

    let pw_py = service.generate_client_script("playwright_py").unwrap();
    assert!(pw_py.contains("def launch_with_proxy_guard"));
    assert!(pw_py.contains("launch_persistent_context"));
    assert!(pw_py.contains("enable_page_route_blocking: bool = False"));
    assert!(pw_py.contains("disable_non_proxied_udp"));
    assert!(pw_py.contains("timezone_id"));
    assert!(pw_py.contains("user_data_dir"));
    assert!(pw_py.contains("session_id"));
    assert!(pw_py.contains("cache/browser_assets"));
    assert!(pw_py.contains("ciscobinary.openh264.org"));
    assert!(pw_py.contains("FIREFOX_CAMOUFOX_PREFS"));
    assert!(pw_py.contains("aus5.mozilla.org"));
    assert!(pw_py.contains("fonts.googleapis.com"));
    assert!(pw_py.contains("online-metrix.net"));
    assert!(pw_py.contains("content.sheerid.com"));
    assert!(pw_py.contains("assets-resources.sheerid.com"));
    assert!(pw_py.contains("orgsearch.sheerid.net"));
    assert!(pw_py.contains("SPA_STATIC_BUNDLE_HOSTS"));
    assert!(pw_py.contains("safelinks.protection.outlook.com"));
    assert!(pw_py.contains("dt.sheerid.com"));
    assert!(pw_py.contains("services.sheerid.com"));
    assert!(pw_py.contains("no-store"));
    assert!(pw_py.contains("set-cookie"));

    let puppeteer = service.generate_client_script("puppeteer_ts").unwrap();
    assert!(puppeteer.contains("setRequestInterception(true)"));
    assert!(puppeteer.contains("mediavine.com"));
    assert!(puppeteer.contains("aus5.mozilla.org"));
    assert!(puppeteer.contains("fonts.googleapis.com"));
    assert!(puppeteer.contains("online-metrix.net"));
    assert!(puppeteer.contains("clientstream.launchdarkly.com"));

    let mitm = service.generate_client_script("mitmproxy_py").unwrap();
    assert!(mitm.contains("class ProxyGuard"));
    assert!(mitm.contains("http.Response.make"));
    assert!(mitm.contains("204"));
    assert!(mitm.contains("--ignore-hosts"));
    assert!(mitm.contains("services\\.domain\\.example"));
    assert!(mitm.contains("hatch.metaaivm.com"));
    assert!(mitm.contains("aus5.mozilla.org"));
    assert!(mitm.contains("fonts.googleapis.com"));
    assert!(mitm.contains("online-metrix.net"));
    assert!(mitm.contains("clientstream.launchdarkly.com"));

    assert!(service.generate_client_script("invalid_target").is_err());
}
