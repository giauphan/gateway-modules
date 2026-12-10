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
    assert!(pw_ts.contains("JSON_API_CACHE_HOSTS"));
    assert!(pw_ts.contains(".meta.json"));
    assert!(pw_ts.contains("no-cache"));
    assert!(pw_ts.contains("authorization"));
    let ts_never_idx = pw_ts
        .find("if (NEVER_CACHE_DOMAINS")
        .expect("ts NEVER_CACHE check");
    let ts_bloat_idx = pw_ts
        .find("if (cfg.blockBloat)")
        .expect("ts blockBloat check");
    assert!(
        ts_never_idx < ts_bloat_idx,
        "NEVER_CACHE_DOMAINS bypass must precede blockBloat"
    );
    assert!(pw_ts.contains("fonts.net"));
    assert!(pw_ts.contains("activity.windows.com"));
    assert!(pw_ts.contains("events.data.microsoft.com"));
    assert!(pw_ts.contains("radar.cedexis.com"));
    assert!(pw_ts.contains("analytics.google.com"));
    assert!(pw_ts.contains("dlcdnimgs.asus.com"));
    assert!(!pw_ts.contains("'app.example'"));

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
    assert!(pw_py.contains("JSON_API_CACHE_HOSTS"));
    assert!(pw_py.contains(".meta.json"));
    assert!(pw_py.contains("no-cache"));
    assert!(pw_py.contains("authorization"));
    let py_never_idx = pw_py
        .find("if any(host == d or host.endswith(\".\" + d) for d in NEVER_CACHE_DOMAINS):")
        .expect("py NEVER_CACHE check");
    let py_bloat_idx = pw_py.find("if block_bloat:").expect("py block_bloat check");
    assert!(
        py_never_idx < py_bloat_idx,
        "Python NEVER_CACHE_DOMAINS bypass must precede block_bloat"
    );
    assert!(pw_py.contains("fonts.net"));
    assert!(pw_py.contains("activity.windows.com"));
    assert!(pw_py.contains("events.data.microsoft.com"));
    assert!(pw_py.contains("radar.cedexis.com"));
    assert!(pw_py.contains("analytics.google.com"));
    assert!(pw_py.contains("dlcdnimgs.asus.com"));
    assert!(!pw_py.contains("\"app.example\""));

    let puppeteer = service.generate_client_script("puppeteer_ts").unwrap();
    assert!(puppeteer.contains("setRequestInterception(true)"));
    assert!(puppeteer.contains("mediavine.com"));
    assert!(puppeteer.contains("aus5.mozilla.org"));
    assert!(puppeteer.contains("fonts.googleapis.com"));
    assert!(puppeteer.contains("online-metrix.net"));
    assert!(puppeteer.contains("fonts.net"));
    assert!(puppeteer.contains("activity.windows.com"));
    assert!(puppeteer.contains("events.data.microsoft.com"));
    assert!(puppeteer.contains("radar.cedexis.com"));
    assert!(puppeteer.contains("analytics.google.com"));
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
    assert!(mitm.contains("fonts.net"));
    assert!(mitm.contains("activity.windows.com"));
    assert!(mitm.contains("events.data.microsoft.com"));
    assert!(mitm.contains("radar.cedexis.com"));
    assert!(mitm.contains("analytics.google.com"));

    assert!(service.generate_client_script("invalid_target").is_err());
}
