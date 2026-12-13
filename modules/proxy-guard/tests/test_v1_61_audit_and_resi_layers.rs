//! Regression tests for v1.61.0 Deep Audit Fixes (BUG-1..BUG-7) and 5-Layer RESI Optimization.

use proxy_guard::domain::{
    PatternType, ProxyRotationStrategy, Rule, RuleAction, RuleCategory, StickySessionConfig,
    UpstreamProxy,
};
use proxy_guard::ports::{FlowOptimizerPort, RuleManagementPort, RuleRepositoryPort};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::upstream_stream::{
    bidirectional_splice_with_budget, TunnelBudgetPolicy,
};
use proxy_guard::rules_engine::RulesEngine;
use proxy_guard::service::{ProxyGuardService, SlidingQuotaBucket};
use proxy_guard::storage::{FileStorageAdapter, GatewaySqliteStorage};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("pg_v161_{label}_{}_{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn bug1_and_layers_1_2_radio_silence_and_sso_cdn_split_routing() {
    let engine = RulesEngine::with_builtin_rules();

    // BUG-1: ThreatMetrix & LaunchDarkly app flag init must NOT be blocked at :3128 CONNECT
    for url in [
        "https://h64.online-metrix.net/fp/tags.js",
        "https://aa.online-metrix.net/fp/clear.png",
        "https://app.launchdarkly.com/sdk/evalx/abc/contexts/xyz",
        // IP-bound SSO, verification & CAPTCHA endpoints stay ForwardUpstream
        "https://services.sheerid.com/rest/v2/verification/abc",
        "https://my.sheerid.com/verify/abc",
        "https://challenges.cloudflare.com/turnstile/v0/api.js",
        "https://hcaptcha.com/1/api.js",
        "https://recaptcha.net/recaptcha/api.js",
        "https://client-api.arkoselabs.com/v2/api.js",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "https://university.okta.com/api/v1/authn",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(
            d.action,
            RuleAction::ForwardUpstream,
            "IP-bound/anti-fraud endpoint must stay ForwardUpstream: {url}"
        );
    }

    // Layer 1: Firefox Remote Settings / CRLite bypass direct (0 RESI bytes, preserves TLS cert checks)
    for url in [
        "https://firefox.settings.services.mozilla.com/v1/buckets/monitor/collections/changes/changeset",
        "https://content-signature-2.cdn.mozilla.net/chains/remote-settings.content-signature.mozilla.org.chain",
        "https://firefox-settings-attachments.cdn.mozilla.net/security-state/cert-revocations/crlite",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(
            d.action,
            RuleAction::BypassDirect,
            "Firefox Remote Settings must route BypassDirect: {url}"
        );
    }

    // Layer 1 + Layer 2 blocks: Firefox telemetry, SafeBrowsing, OneTrust CMP
    for url in [
        "https://incoming.telemetry.mozilla.org/submit/firefox-desktop/main/1/abc",
        "https://telemetry.mozilla.org/ping",
        "https://contile.services.mozilla.com/v1/tiles",
        "https://merino.services.mozilla.com/api/v1/suggest",
        "https://push.services.mozilla.com/",
        "https://shavar.services.mozilla.com/downloads",
        "https://spocs.getpocket.com/spocs",
        "https://detectportal.firefox.com/canonical.html",
        "https://safebrowsing.googleapis.com/v4/threatListUpdates:fetch",
        "https://optimizationguide-pa.googleapis.com/v1:GetModels",
        "https://content-autofill.googleapis.com/v1/pages:get",
        "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js",
        "https://geolocation.onetrust.com/cookieconsentpub/v1/geo/location",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert!(
            d.is_blocked(),
            "Expected Layer 1/2 noise domain blocked: {url}"
        );
    }

    // Layer 2: Stateless SSO & Library CDNs route BypassDirect (0 RESI bytes)
    for url in [
        "https://aadcdn.msftauth.net/shared/1.0/content/js/ConvergedLogin.js",
        "https://aadcdn.msauth.net/ests/2.1/content/cdnbundles/ux.converged.bundle.js",
        "https://logincdn.msftauth.net/shared/1.0/content/css/login.css",
        "https://ok1static.oktacdn.com/assets/js/mvc/loginpage/initLoginPage.pack.js",
        "https://ajax.aspnetcdn.com/ajax/jQuery/jquery-3.7.1.min.js",
        "https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/js/bootstrap.min.js",
        "https://maxcdn.bootstrapcdn.com/bootstrap/3.4.1/css/bootstrap.min.css",
        "https://use.fontawesome.com/releases/v6.5.0/css/all.css",
        "https://ka-f.fontawesome.com/releases/v6.5.0/css/free.min.css",
        "https://esm.sh/react@18.3.1",
        "https://cdn.shopify.com/s/files/1/app.js",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(
            d.action,
            RuleAction::BypassDirect,
            "Expected stateless SSO/library CDN to route BypassDirect: {url}"
        );
    }
}

#[test]
fn bug3_sqlite_and_file_tombstone_deleted_builtin_and_inherit_disabled_category() {
    let dir = TempDirGuard::new("bug3_tombstone");

    // 1. SQLite backend: deleting a built-in rule must NOT resurrect on reload
    let db_path = dir.path.join("gateway.db");
    let sqlite =
        Arc::new(GatewaySqliteStorage::open(&db_path, &dir.path).expect("open sqlite storage"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&sqlite) as Arc<_>,
        Arc::clone(&sqlite) as Arc<_>,
        pool,
        3.5,
    );

    assert!(
        svc.get_rules().iter().any(|r| r.id == "criteo"),
        "criteo built-in rule must exist initially"
    );
    assert!(
        svc.remove_rule("criteo").expect("remove built-in rule"),
        "remove_rule should return true"
    );
    assert!(
        !sqlite.load_rules().iter().any(|r| r.id == "criteo"),
        "deleted built-in rule must NOT resurrect in SQLite load_rules()"
    );
    svc.reload_live_state();
    assert!(
        !svc.get_rules().iter().any(|r| r.id == "criteo"),
        "deleted built-in rule must stay absent after reload_live_state()"
    );

    // SQLite category-disabled inheritance: disable all Telemetry rules, remove one from raw DB,
    // verify when it re-migrates (not tombstoned) it inherits enabled = false!
    svc.toggle_category(RuleCategory::Telemetry, false)
        .expect("disable telemetry category");
    let mut partial_rules = sqlite.load_rules();
    partial_rules.retain(|r| r.id != "sentry");
    sqlite
        .save_rules(&partial_rules)
        .expect("save partial rules");
    let reloaded = sqlite.load_rules();
    let sentry = reloaded
        .iter()
        .find(|r| r.id == "sentry")
        .expect("non-tombstoned missing builtin should migrate");
    assert!(
        !sentry.enabled,
        "migrated builtin in SQLite must inherit disabled category state"
    );

    // 2. FileStorageAdapter: deleted built-in rule must NOT resurrect after process restart
    let file_dir = dir.path.join("file_backend");
    let file_storage = Arc::new(FileStorageAdapter::new(&file_dir));
    let file_pool = Arc::new(ProxyPool::new(
        Arc::clone(&file_storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let file_svc = ProxyGuardService::new(
        Arc::clone(&file_storage) as Arc<_>,
        Arc::clone(&file_storage) as Arc<_>,
        file_pool,
        3.5,
    );
    assert!(file_svc
        .remove_rule("taboola")
        .expect("remove taboola on file backend"));
    drop(file_svc);
    drop(file_storage);

    let reopened = FileStorageAdapter::new(&file_dir);
    assert!(
        !reopened.load_rules().iter().any(|r| r.id == "taboola"),
        "deleted built-in rule must NOT resurrect after FileStorageAdapter restart"
    );

    // Unverified #U13: FileStorageAdapter upgrades from legacy rules.json retire conflicting rules
    let upgrade_dir = dir.path.join("file_upgrade");
    std::fs::create_dir_all(upgrade_dir.join(".state")).expect("mkdir .state");
    let legacy_rules = vec![
        Rule::new(
            "threatmetrix-profiling",
            "Legacy ThreatMetrix",
            RuleCategory::Telemetry,
            PatternType::DomainSuffix,
            "online-metrix.net",
            RuleAction::Block204,
            75,
            "legacy",
        ),
        Rule::new(
            "launchdarkly-app-flags",
            "Legacy LD",
            RuleCategory::Telemetry,
            PatternType::DomainSuffix,
            "app.launchdarkly.com",
            RuleAction::BlockEmptyJson,
            75,
            "legacy",
        ),
    ];
    std::fs::write(
        upgrade_dir.join(".state").join("rules.json"),
        serde_json::to_string(&legacy_rules).expect("serialize legacy"),
    )
    .expect("write legacy rules.json");
    let upgraded = FileStorageAdapter::new(&upgrade_dir);
    let upgraded_rules = upgraded.load_rules();
    assert!(!upgraded_rules
        .iter()
        .any(|r| r.id == "threatmetrix-profiling"));
    assert!(!upgraded_rules
        .iter()
        .any(|r| r.id == "launchdarkly-app-flags"));
}

#[test]
fn bug6_url_contains_pool_rule_honors_direct_and_block_domain_overrides() {
    let mut rules = RulesEngine::builtin_rules();
    rules.push(Rule::new(
        "user-url-contains-sheerid",
        "Route SheerID URLs to residential",
        RuleCategory::Custom,
        PatternType::UrlContains,
        "sheerid",
        RuleAction::RoutePool("residential".to_string()),
        130,
        "User UrlContains pool rule",
    ));
    rules.push(Rule::new(
        "user-url-contains-all-https",
        "Catch-all https residential",
        RuleCategory::Custom,
        PatternType::UrlContains,
        "https://",
        RuleAction::RoutePool("residential".to_string()),
        125,
        "Broad UrlContains pool rule",
    ));
    let engine = RulesEngine::new(rules, Vec::new());

    // Static CDNs MUST still BypassDirect even under UrlContains RoutePool
    let direct_sheerid = engine.evaluate("https://content.sheerid.com/assets/app.js", "GET", None);
    assert_eq!(direct_sheerid.action, RuleAction::BypassDirect);

    let direct_gstatic = engine.evaluate("https://www.gstatic.com/ui/v1.js", "GET", None);
    assert_eq!(direct_gstatic.action, RuleAction::BypassDirect);

    // Blocked telemetry/ads MUST still Block even under UrlContains RoutePool
    let blocked_ad = engine.evaluate("https://doubleclick.net/pixel?ref=sheerid", "GET", None);
    assert!(blocked_ad.is_blocked());

    let blocked_onetrust = engine.evaluate("https://cdn.cookielaw.org/consent.js", "GET", None);
    assert!(blocked_onetrust.is_blocked());

    // Core IP-bound API still routes to residential pool!
    let api_sheerid = engine.evaluate(
        "https://services.sheerid.com/rest/v2/verification/123",
        "POST",
        None,
    );
    assert_eq!(
        api_sheerid.action,
        RuleAction::RoutePool("residential".to_string())
    );

    // CodeRabbit Finding #10: Explicit UrlContains targeting a CDN host WITH explicit :port + subpath
    // must keep its explicit RoutePool instead of being overridden by lower-priority BypassDirect.
    let mut port_rules = RulesEngine::builtin_rules();
    port_rules.push(Rule::new(
        "user-port-subpath-pool",
        "Explicit port+subpath pool route",
        RuleCategory::Custom,
        PatternType::UrlContains,
        "https://content.sheerid.com:443/private/",
        RuleAction::RoutePool("residential".to_string()),
        120,
        "Explicit host:port/subpath pool rule",
    ));
    let port_engine = RulesEngine::new(port_rules, Vec::new());
    let private_dec = port_engine.evaluate(
        "https://content.sheerid.com:443/private/token.js",
        "GET",
        None,
    );
    assert_eq!(
        private_dec.action,
        RuleAction::RoutePool("residential".to_string())
    );
}

#[test]
fn bug7_single_thread_bidirectional_splice_transfers_data_and_enforces_budget() {
    let listener_a = TcpListener::bind("127.0.0.1:0").expect("bind listener_a");
    let addr_a = listener_a.local_addr().expect("addr_a");
    let listener_b = TcpListener::bind("127.0.0.1:0").expect("bind listener_b");
    let addr_b = listener_b.local_addr().expect("addr_b");

    // Echo server on B side
    let server_b = thread::spawn(move || {
        let (mut sock, _) = listener_b.accept().expect("accept b");
        let mut buf = Vec::new();
        let _ = sock.read_to_end(&mut buf);
        let _ = sock.write_all(&buf);
        let _ = sock.shutdown(std::net::Shutdown::Write);
    });

    // Client on A side
    let payload = vec![b'X'; 64 * 1024];
    let payload_clone = payload.clone();
    let client_a = thread::spawn(move || {
        let mut sock = TcpStream::connect(addr_a).expect("connect a");
        sock.write_all(&payload_clone).expect("write payload");
        sock.shutdown(std::net::Shutdown::Write)
            .expect("half-close a");
        let mut echoed = Vec::new();
        sock.read_to_end(&mut echoed).expect("read echoed");
        echoed
    });

    let (mut proxy_a, _) = listener_a.accept().expect("accept a");
    let mut proxy_b = TcpStream::connect(addr_b).expect("connect b");
    let quota = Arc::new(SlidingQuotaBucket::new(10 * 1024 * 1024));
    let policy = TunnelBudgetPolicy::residential_default(Some(quota));

    let (tx, rx, abort) =
        bidirectional_splice_with_budget(&mut proxy_a, &mut proxy_b, Some(&policy));
    assert!(
        abort.is_none(),
        "64 KiB roundtrip must not abort: {abort:?}"
    );
    assert_eq!(tx, 64 * 1024);
    assert_eq!(rx, 64 * 1024);

    let echoed = client_a.join().expect("join client");
    server_b.join().expect("join server");
    assert_eq!(echoed, payload);
}

#[test]
fn layers_3_4_5_camoufox_cache_generator_and_sticky_ttl_900() {
    let dir = TempDirGuard::new("layers_345");
    let storage = Arc::new(FileStorageAdapter::new(&dir.path));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );

    // Layer 3 & 4: camoufox_py script target exposed cleanly
    let camoufox = svc
        .generate_client_script("camoufox_py")
        .expect("camoufox_py script");
    assert!(camoufox.contains("CAMOUFOX_RADIO_SILENCE_PREFS"));
    assert!(camoufox.contains("attach_shared_cache_sync"));
    assert!(camoufox.contains("attach_shared_cache_async"));
    assert!(camoufox.contains("PROTECTED_ANTI_BOT_AND_CAPTCHA_DOMAINS"));
    assert!(camoufox.contains("TRANSPARENT_1X1_PNG"));
    assert!(camoufox.contains("online-metrix.net"));
    assert!(
        !camoufox.lines().any(|line| {
            let t = line.trim_start();
            t.starts_with("context.route(\"**/*\"") || t.starts_with("await context.route(\"**/*\"")
        }),
        "camoufox_py must never register a global context.route(\"**/*\")"
    );

    // Layer 5: Default sticky session TTL is 900s (15 min) and upgrades inline -ttl-300 when enabled
    let default_sticky = StickySessionConfig::default();
    assert_eq!(default_sticky.ttl_secs, 900);

    let mut proxy = UpstreamProxy::parse(
        "socks5://resi_user-country-us-session-abc123-ttl-300:pw@gw-us.bifrostnetwork.cc:9521",
        Some("Bifrost"),
        Some("US"),
        None,
    )
    .expect("parse bifrost");
    proxy.sticky_session = Some(StickySessionConfig {
        enabled: true,
        ttl_secs: 900,
        username_template: None,
    });
    let pinned = proxy.with_sticky_session("worker-01");
    let user = pinned.auth.expect("auth").username;
    assert!(
        user.ends_with("-ttl-900"),
        "enabled sticky_session(900) must upgrade inline -ttl-300 -> -ttl-900, got: {user}"
    );
}
