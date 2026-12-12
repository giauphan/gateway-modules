use proxy_guard::domain::{
    DefaultRoute, PatternType, ResourceType, Rule, RuleAction, RuleCategory,
};
use proxy_guard::rules_engine::RulesEngine;

#[test]
fn test_builtin_rules_intercept_analytics() {
    let engine = RulesEngine::with_builtin_rules();

    let d1 = engine.evaluate(
        "https://www.googletagmanager.com/gtm.js?id=GTM-XXXX",
        "GET",
        Some("script"),
    );
    assert!(d1.is_blocked());
    assert_eq!(d1.action, RuleAction::MockScript);
    assert!(d1.mock.is_some());
    assert!(d1.mock.unwrap().body.contains("dataLayer"));

    let d2 = engine.evaluate(
        "https://www.google-analytics.com/g/collect?v=2",
        "POST",
        Some("beacon"),
    );
    assert!(d2.is_blocked());
    assert_eq!(d2.action, RuleAction::Block204);

    let d3 = engine.evaluate(
        "https://connect.facebook.net/en_US/fbevents.js",
        "GET",
        Some("script"),
    );
    assert!(d3.is_blocked());
    assert_eq!(d3.action, RuleAction::MockScript);
    assert!(d3.mock.unwrap().body.contains("fbq"));

    let d4 = engine.evaluate(
        "https://static.hotjar.com/c/hotjar-12345.js",
        "GET",
        Some("script"),
    );
    assert!(d4.is_blocked());

    let d5 = engine.evaluate(
        "https://o12345.ingest.sentry.io/api/12345/envelope/",
        "POST",
        Some("xhr"),
    );
    assert!(d5.is_blocked());
}

#[test]
fn test_builtin_rules_intercept_heavy_media_and_fonts() {
    let engine = RulesEngine::with_builtin_rules();

    let d_video = engine.evaluate(
        "https://cdn.example.com/videos/promo_4k.mp4",
        "GET",
        Some("media"),
    );
    assert!(d_video.is_blocked());
    assert_eq!(d_video.action, RuleAction::Block204);
    assert_eq!(d_video.resource_type, ResourceType::MediaVideo);
    assert!(d_video.estimated_bytes_saved >= 5_000_000);

    let d_font = engine.evaluate(
        "https://cdn.example.com/fonts/inter-bold.woff2",
        "GET",
        Some("font"),
    );
    assert!(d_font.is_blocked());
    assert_eq!(d_font.action, RuleAction::Block204);
}

#[test]
fn test_whitelist_bypasses_blocking_rules() {
    let engine = RulesEngine::new(
        RulesEngine::builtin_rules(),
        vec!["google-analytics.com".to_string()],
    );

    let d = engine.evaluate(
        "https://www.google-analytics.com/analytics.js",
        "GET",
        Some("script"),
    );
    assert!(!d.is_blocked());
    assert_eq!(d.action, RuleAction::ForwardUpstream);
    assert!(d.reason.contains("whitelisted"));
}

#[test]
fn test_custom_rule_matching() {
    let mut rules = RulesEngine::builtin_rules();
    rules.push(Rule::new(
        "custom-tracker",
        "Custom Tracker",
        RuleCategory::Custom,
        PatternType::DomainSuffix,
        "badtracker.xyz",
        RuleAction::Block403,
        150,
        "Custom rule",
    ));

    let engine = RulesEngine::new(rules, Vec::new());
    let d = engine.evaluate("https://api.badtracker.xyz/ping", "GET", None);
    assert!(d.is_blocked());
    assert_eq!(d.action, RuleAction::Block403);
}

#[test]
fn test_builtin_rules_intercept_browser_noise() {
    let engine = RulesEngine::with_builtin_rules();

    // 1. Chrome Widevine / Component updater
    let d1 = engine.evaluate(
        "https://edgedl.me.gvt1.com/edgedl/widevine/cdm.crx",
        "GET",
        None,
    );
    assert!(d1.is_blocked());
    assert_eq!(d1.action, RuleAction::Block204);

    // 2. Firefox OpenH264 binary codec download
    let d2 = engine.evaluate(
        "https://ciscobinary.openh264.org/openh264-win64-2.3.1.zip",
        "GET",
        None,
    );
    assert!(d2.is_blocked());
    assert_eq!(d2.action, RuleAction::Block204);

    // 3. Chrome update check
    let d3 = engine.evaluate(
        "https://update.googleapis.com/service/update2/json",
        "POST",
        None,
    );
    assert!(d3.is_blocked());

    // 4. Firefox AUS update check
    let d4 = engine.evaluate(
        "https://aus5.mozilla.org/update/6/Firefox/120.0.xml",
        "GET",
        None,
    );
    assert!(d4.is_blocked());

    // 5. ThreatMetrix profiling
    let d5 = engine.evaluate("https://h64.online-metrix.net/fp/tags.js", "GET", None);
    assert!(d5.is_blocked());

    // 6. LaunchDarkly telemetry
    let d6 = engine.evaluate(
        "https://events.launchdarkly.com/events/diagnostic",
        "POST",
        None,
    );
    assert!(d6.is_blocked());
}

#[test]
fn test_all_pattern_types_matching() {
    let exact = Rule::new(
        "exact-1",
        "Exact Match",
        RuleCategory::Custom,
        PatternType::ExactDomain,
        "api.example.com",
        RuleAction::Block403,
        100,
        "Exact domain only",
    );
    assert!(exact.matches("api.example.com", "https://api.example.com/data"));
    assert!(exact.matches("api.example.com:443", "https://api.example.com/data"));
    assert!(!exact.matches("sub.api.example.com", "https://sub.api.example.com/data"));

    let suffix = Rule::new(
        "suffix-1",
        "Suffix Match",
        RuleCategory::Custom,
        PatternType::DomainSuffix,
        "example.com",
        RuleAction::Block403,
        100,
        "Domain suffix match",
    );
    assert!(suffix.matches("example.com", "https://example.com/"));
    assert!(suffix.matches("api.example.com", "https://api.example.com/"));
    assert!(!suffix.matches("badexample.com", "https://badexample.com/"));

    let url_contains = Rule::new(
        "url-1",
        "URL Contains",
        RuleCategory::Custom,
        PatternType::UrlContains,
        "/telemetry/v2",
        RuleAction::Block204,
        100,
        "Path snippet",
    );
    assert!(url_contains.matches("any.com", "https://any.com/api/telemetry/v2?id=1"));
    assert!(!url_contains.matches("any.com", "https://any.com/api/telemetry/v1?id=1"));

    let ext = Rule::new(
        "ext-1",
        "Extension Match",
        RuleCategory::Custom,
        PatternType::Extension,
        ".webm",
        RuleAction::Block204,
        100,
        "Video extension",
    );
    assert!(ext.matches("cdn.net", "https://cdn.net/video/sample.webm"));
    assert!(ext.matches("cdn.net", "https://cdn.net/video/sample.webm?token=abc"));
    assert!(!ext.matches("cdn.net", "https://cdn.net/video/sample.mp4"));
}

#[test]
fn test_disabled_rule_and_priority_order() {
    let mut disabled = Rule::new(
        "dis-1",
        "Disabled Rule",
        RuleCategory::Custom,
        PatternType::ExactDomain,
        "tracker.com",
        RuleAction::Block403,
        100,
        "Should not match",
    );
    disabled.enabled = false;
    assert!(!disabled.matches("tracker.com", "https://tracker.com/"));

    let r_low = Rule::new(
        "low",
        "Low Priority",
        RuleCategory::Custom,
        PatternType::DomainSuffix,
        "priority-test.com",
        RuleAction::Block403,
        10,
        "Low priority",
    );
    let r_high = Rule::new(
        "high",
        "High Priority",
        RuleCategory::Custom,
        PatternType::DomainSuffix,
        "priority-test.com",
        RuleAction::BypassDirect,
        100,
        "High priority",
    );

    let engine = RulesEngine::new(vec![r_low, r_high], Vec::new());
    let decision = engine.evaluate("https://api.priority-test.com/data", "GET", None);
    assert_eq!(decision.matched_rule_id.as_deref(), Some("high"));
    assert_eq!(decision.action, RuleAction::BypassDirect);
}

#[test]
fn test_resource_type_inference_and_sizes() {
    assert_eq!(
        ResourceType::infer("https://a.com/script.mjs", None),
        ResourceType::Script
    );
    assert_eq!(
        ResourceType::infer("https://a.com/style.css", None),
        ResourceType::Stylesheet
    );
    assert_eq!(
        ResourceType::infer("https://a.com/pic.webp", None),
        ResourceType::Image
    );
    assert_eq!(
        ResourceType::infer("https://a.com/font.ttf", None),
        ResourceType::Font
    );
    assert_eq!(
        ResourceType::infer("https://a.com/clip.mp3", None),
        ResourceType::MediaVideo
    );
    assert_eq!(
        ResourceType::infer("https://a.com/unknown", None),
        ResourceType::Other
    );

    // Explicit hints override extensions
    assert_eq!(
        ResourceType::infer("https://a.com/asset", Some("script")),
        ResourceType::Script
    );
    assert_eq!(
        ResourceType::infer("https://a.com/asset", Some("beacon")),
        ResourceType::Beacon
    );
    assert_eq!(
        ResourceType::infer("https://a.com/asset", Some("document")),
        ResourceType::Document
    );

    assert_eq!(ResourceType::MediaVideo.typical_byte_size(), 8_000_000);
    assert_eq!(ResourceType::Image.typical_byte_size(), 250_000);
    assert_eq!(ResourceType::Font.typical_byte_size(), 120_000);
    assert_eq!(ResourceType::Script.typical_byte_size(), 85_000);
    assert_eq!(ResourceType::Stylesheet.typical_byte_size(), 45_000);
    assert_eq!(ResourceType::Beacon.typical_byte_size(), 500);
}

#[test]
fn test_fbcdn_scontent_blocked_while_static_preserved() {
    let engine = RulesEngine::with_builtin_rules();

    // Heavy user media on scontent.*.fbcdn.net is blocked
    let scontent = engine.evaluate(
        "https://scontent.xx.fbcdn.net/v/t39.30808-6/banner.jpg",
        "GET",
        Some("image"),
    );
    assert!(scontent.is_blocked());

    // Core Meta JS/CSS on static.xx.fbcdn.net must NOT be blocked and uses BypassDirect split routing
    let static_js = engine.evaluate(
        "https://static.xx.fbcdn.net/rsrc.php/v3/core.js",
        "GET",
        Some("script"),
    );
    assert!(!static_js.is_blocked());
    assert_eq!(static_js.action, RuleAction::BypassDirect);

    // Stripe public JS SDK uses BypassDirect split routing while m.stripe.com stays ForwardUpstream
    let stripe_js = engine.evaluate("https://js.stripe.com/v3/", "GET", Some("script"));
    assert!(!stripe_js.is_blocked());
    assert_eq!(stripe_js.action, RuleAction::BypassDirect);

    let stripe_telemetry = engine.evaluate("https://m.stripe.com/6", "POST", Some("xhr"));
    assert_eq!(stripe_telemetry.action, RuleAction::ForwardUpstream);
}

#[test]
fn test_split_routing_precedence_reject_direct_and_named_pools() {
    let mut rules = RulesEngine::builtin_rules();
    // Wildcard suffix -> residential
    rules.push(Rule::new(
        "pool:suffix:domain",
        "Domain Example Suffix",
        RuleCategory::Custom,
        PatternType::DomainSuffix,
        "domain.example",
        RuleAction::RoutePool("residential".to_string()),
        130,
        "Domain Example wildcard pool",
    ));
    // Exact domain -> higher priority (overrides suffix if different pool)
    rules.push(Rule::new(
        "pool:exact:services.domain.example",
        "Domain Example Exact",
        RuleCategory::Custom,
        PatternType::ExactDomain,
        "services.domain.example",
        RuleAction::RoutePool("residential".to_string()),
        140,
        "Domain Example exact pool",
    ));
    // App Example -> static_isp_us
    rules.push(Rule::new(
        "pool:suffix:app.example",
        "App Example Pool",
        RuleCategory::Custom,
        PatternType::DomainSuffix,
        "app.example",
        RuleAction::RoutePool("static_isp_us".to_string()),
        130,
        "App Example static US ISP",
    ));

    let engine = RulesEngine::with_default_route(rules, Vec::new(), DefaultRoute::Direct);

    // 1. Sensitive Domain Example -> Pool("residential")
    let d_domain = engine.evaluate(
        "https://services.domain.example/rest/v2/verification",
        "POST",
        None,
    );
    assert_eq!(
        d_domain.action,
        RuleAction::RoutePool("residential".to_string())
    );
    assert_eq!(d_domain.target_pool(), Some("residential"));
    assert!(!d_domain.is_blocked());

    let d_domain_sub = engine.evaluate("https://my.domain.example/verify", "GET", None);
    assert_eq!(
        d_domain_sub.action,
        RuleAction::RoutePool("residential".to_string())
    );

    // 2. App Example & auth subdomain -> Pool("static_isp_us")
    let d_muse = engine.evaluate("https://auth.app.example/oauth/login", "POST", None);
    assert_eq!(
        d_muse.action,
        RuleAction::RoutePool("static_isp_us".to_string())
    );

    // 3. Built-in tracker/font -> Reject
    let d_gtm = engine.evaluate(
        "https://www.googletagmanager.com/gtm.js",
        "GET",
        Some("script"),
    );
    assert!(d_gtm.is_blocked());

    // 4. Unmatched public domain -> DefaultRoute::Direct
    let d_other = engine.evaluate(
        "https://cdn.example-static.org/app.js",
        "GET",
        Some("script"),
    );
    assert_eq!(d_other.action, RuleAction::BypassDirect);
}

#[test]
fn test_v1_16_4_safe_bloat_rules_and_activation_domains_preserved() {
    let engine = RulesEngine::with_builtin_rules();

    // 1. Safe-to-block high-waste domains must be blocked (0 upstream bytes)
    let blocked_targets = [
        "https://hatch.metaaivm.com/assets/model.bin",
        "https://x-marketing.fbthirdpartypixel.com/tr",
        "https://app-measurement.com/a",
        "https://android-safebrowsing.google.com/safebrowsing/downloads",
        "https://filters.adtidy.org/android/filters/2.txt",
        "https://mumu-global.fp.ps.easebar.com/fp",
        "https://gplay-assets.mumu.easebar.com/banner.bin",
    ];
    for url in blocked_targets {
        let d = engine.evaluate(url, "CONNECT", None);
        assert!(d.is_blocked(), "Expected bloat domain to be blocked: {url}");
    }

    // 2. Critical auth, activation, billing, emulator boot, and connectivity domains MUST NOT be blocked
    let safe_activation_targets = [
        "https://auth.meta.com/login",
        "https://accountscenter.meta.com/profiles",
        "https://gateway.accountscenter.meta.com/graphql",
        "https://facebook.com/",
        "https://instagram.com/",
        "https://app.example/",
        "https://api.app.example/api/files/list",
        "https://auth.app.example/oauth/token",
        "https://m.stripe.com/6",
        "https://m.stripe.network/out-4.5.43.js",
        "https://api.stripe.com/v1/tokens",
        "https://api.mumuglobal.com/v1/check",
        "https://connectivitycheck.gstatic.com/generate_204",
        "https://playstore-pa.googleapis.com/v1/apps",
        "https://payments-pa.googleapis.com/v1/checkout",
        "https://subscriptionsmanagement-pa.googleapis.com/v1/subs",
    ];
    for url in safe_activation_targets {
        let d = engine.evaluate(url, "CONNECT", None);
        assert!(
            !d.is_blocked(),
            "Critical activation/auth domain must NOT be blocked: {url} (matched {:?})",
            d.matched_rule_id
        );
    }
}

#[test]
fn test_v1_17_0_normalized_zero_alloc_rule_matching_and_mixed_case_whitelist() {
    use proxy_guard::domain::{DefaultRoute, PatternType, Rule, RuleCategory};

    let custom_pool = Rule::new(
        "pool-domain",
        "Domain Example Mixed Case",
        RuleCategory::Custom,
        PatternType::ExactDomain,
        "services.domain.example",
        RuleAction::RoutePool("residential".to_string()),
        130,
        "Mixed case domain test",
    );
    let custom_wl = vec!["  API.Trusted.Example.COM  ".to_string()];
    let mut rules = RulesEngine::builtin_rules();
    rules.push(custom_pool);

    let engine = RulesEngine::with_default_route(rules, custom_wl, DefaultRoute::Direct);

    let d_pool = engine.evaluate(
        "HTTPS://SERVICES.DOMAIN.EXAMPLE:443/verify",
        "connect",
        None,
    );
    assert_eq!(d_pool.target_pool(), Some("residential"));
    assert_eq!(d_pool.method, "CONNECT");

    let d_wl = engine.evaluate("https://sub.api.trusted.example.com/pixel.png", "GET", None);
    // P0-2: Whitelist skips blocking rules while still respecting DefaultRoute::Direct (0 GB paid proxy)
    assert_eq!(d_wl.action, RuleAction::BypassDirect);

    let d_block = engine.evaluate("https://WWW.GOOGLE-ANALYTICS.COM/Analytics.JS", "GET", None);
    assert!(d_block.is_blocked());
}

#[test]
fn test_p0_2_bypass_direct_beats_wildcard_route_pool_and_survives_whitelist() {
    use proxy_guard::domain::{DefaultRoute, PatternType, Rule, RuleCategory};

    let wildcard_resi = Rule::new(
        "pool-sheerid-wildcard",
        "SheerID Wildcard RESI",
        RuleCategory::Custom,
        PatternType::DomainSuffix,
        "sheerid.com",
        RuleAction::RoutePool("residential".to_string()),
        130,
        "Route SheerID wildcard to residential",
    );
    let mut rules = RulesEngine::builtin_rules();
    rules.push(wildcard_resi);

    // Whitelist sheerid.com too — more-specific BypassDirect CDN subdomains must STILL go Direct
    let engine = RulesEngine::with_default_route(
        rules,
        vec!["sheerid.com".to_string()],
        DefaultRoute::ForwardUpstream,
    );

    let static_cdn = engine.evaluate("https://content.sheerid.com/static/app.js", "GET", None);
    assert_eq!(
        static_cdn.action,
        RuleAction::BypassDirect,
        "More-specific BypassDirect (content.sheerid.com) must override wildcard RoutePool (sheerid.com)"
    );

    let api_call = engine.evaluate("https://services.sheerid.com/rest/v2/verify", "POST", None);
    assert_eq!(api_call.target_pool(), Some("residential"));

    // Newly added public static CDNs go Direct
    for url in [
        "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
        "https://code.jquery.com/jquery-3.7.1.min.js",
        "https://avatars.githubusercontent.com/u/1?v=4",
        "https://abs.twimg.com/responsive-web/client-web/main.js",
        "https://i.ytimg.com/vi/abc/hqdefault.jpg",
    ] {
        let dec = engine.evaluate(url, "GET", None);
        assert_eq!(
            dec.action,
            RuleAction::BypassDirect,
            "Expected BypassDirect for public static CDN {url}"
        );
    }
}

#[test]
fn test_v1_19_0_december_telemetry_and_cdn_split_routing() {
    let engine = RulesEngine::with_builtin_rules();

    // 1. Newly covered bloat & ad domains from Nov 2 - Dec 1 report must be blocked
    for url in [
        "https://scripts.mediavine.com/tags/wrapper.js",
        "https://eu-us-cdn.consentmanager.net/delivery/cmp.js",
        "https://usync.ingage.tech/?p=123",
        "https://app.launchdarkly.com/sdk/evalx/abc/contexts/xyz",
        "https://clientstream.launchdarkly.com/eval/abc",
        "https://bam.nr-data.net/1/abc",
        "https://fonts.gstatic.com/s/inter/v18/font.woff2",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert!(d.is_blocked(), "Expected bloat domain to be blocked: {url}");
    }

    // 2. Public static CDNs & connectivity checks must route DIRECT (0 GB paid proxy)
    for url in [
        "https://cdn.jsdelivr.net/npm/lucide@latest/dist/umd/lucide.min.js",
        "https://gstatic.com/firebasejs/10.0.0/firebase-app.js",
        "https://ssl.gstatic.com/accounts/ui/logo_2x.png",
        "https://connectivitycheck.gstatic.com/generate_204",
        "https://static.xx.fbcdn.net/rsrc.php/v3/yA/r/bundle.js",
        "https://js.stripe.com/v3/",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(
            d.action,
            RuleAction::BypassDirect,
            "Expected CDN/connectivity host to bypass paid proxy directly: {url}"
        );
    }

    // 3. Payment, Auth, Captcha, Activation & IP check endpoints must stay forwarded (non-blocked)
    for url in [
        "https://services.domain.example/verify/123",
        "https://my.domain.example/org/abc",
        "https://challenges.cloudflare.com/turnstile/v0/api.js",
        "https://api.ipify.org/?format=json",
        "https://auth.meta.com/login",
        "https://auth.app.example/token",
        "https://api.app.example/v1/projects",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(d.action, RuleAction::ForwardUpstream, "Must preserve {url}");
    }
}

#[test]
fn test_v1_49_0_reported_domains_cache_and_split_routing() {
    let engine = RulesEngine::with_builtin_rules();

    // 1. Static asset CDNs route DIRECT (0 GB paid proxy)
    for url in [
        "https://content.sheerid.com/assets/bundle.js",
        "https://assets-resources.sheerid.com/static/logo.svg",
        "https://cdn.jsdelivr.net/npm/axios/dist/axios.min.js",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(
            d.action,
            RuleAction::BypassDirect,
            "Expected static CDN to bypass paid proxy: {url}"
        );
    }

    // 2. Browser noise, telemetry, fonts & ThreatMetrix domains are blocked/mocked
    for url in [
        "https://edgedl.me.gvt1.com/edgedl/release2/chrome_component/widevine.crx3",
        "https://ciscobinary.openh264.org/openh264-linux64-2.1.1.zip",
        "https://aus5.mozilla.org/update/6/Firefox/130.0/update.xml",
        "https://update.googleapis.com/service/update2/json",
        "https://bam.nr-data.net/1/abc",
        "https://js-agent.newrelic.com/nr-spa-1216.min.js",
        "https://www.googletagmanager.com/gtm.js?id=GTM-123",
        "https://www.google-analytics.com/analytics.js",
        "https://events.launchdarkly.com/events/bulk/abc",
        "https://app.launchdarkly.com/sdk/evalx/abc/users/xyz",
        "https://fonts.gstatic.com/s/roboto/v30/font.woff2",
        "https://fonts.googleapis.com/css2?family=Roboto",
        "https://h64.online-metrix.net/fp/tags.js",
        "https://aa.online-metrix.net/fp/clear.png",
        "https://6s33lpneirftnh6sfiw7twi75ldrnj657coutgcc2f07ac6347dafe2dsac.d.aa.online-metrix.net/fp/ls.html",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert!(d.is_blocked(), "Expected waste domain to be blocked: {url}");
    }

    // 3. Sensitive auth, Turnstile subdomains, verification APIs, safelinks & IP checks stay forwarded
    for url in [
        "https://services.sheerid.com/rest/v2/verification/abc",
        "https://my.sheerid.com/verify/abc",
        "https://orgsearch.sheerid.net/rest/v2/organization?name=MIT",
        "https://dt.sheerid.com/fp/check",
        "https://fn.us.dt.sheerid.com/fp/check",
        "https://challenges.cloudflare.com/turnstile/v0/api.js",
        "https://brunhild.challenges.cloudflare.com/cdn-cgi/challenge-platform/h/g/orchestrate",
        "https://accounts.google.com/o/oauth2/v2/auth",
        "https://one.google.com/status",
        "https://apac01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com",
        "https://muse.ai/",
        "https://api.muse.ai/v1/projects",
        "https://api.ipify.org/?format=json",
        "https://ipinfo.io/json",
        "https://ip-api.com/json",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(d.action, RuleAction::ForwardUpstream, "Must preserve {url}");
    }
}

#[test]
fn test_v1_51_0_asus_windows_fonts_telemetry_and_sheerid_preservation() {
    let engine = RulesEngine::with_builtin_rules();

    // 1. Static CDNs that should bypass proxy directly
    for url in [
        "https://dlcdnimgs.asus.com/banner.webp",
        "https://www.gstatic.com/ui.js",
        "https://cdn.jsdelivr.net/npm/lib.js",
        "https://content.sheerid.com/app.js",
        "https://assets-resources.sheerid.com/logo.svg",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(
            d.action,
            RuleAction::BypassDirect,
            "Expected BypassDirect for {url}"
        );
    }

    // 2. Telemetry, browser updates, fonts, and bloat domains that must be blocked
    for url in [
        "https://cdn.fonts.net/kit/abc.woff2",
        "https://activity.windows.com/api",
        "https://v10.events.data.microsoft.com/OneCollector/1.0/",
        "https://radar.cedexis.com/1/123/radar.js",
        "https://analytics.google.com/g/collect?v=2",
        "https://edgedl.me.gvt1.com/x.crx",
        "https://hatch.metaaivm.com/a",
        "https://ciscobinary.openh264.org/a",
        "https://bam.nr-data.net/1/a",
        "https://js-agent.newrelic.com/a.js",
        "https://events.launchdarkly.com/a",
        "https://app.launchdarkly.com/a",
        "https://www.googletagmanager.com/gtm.js",
        "https://www.google-analytics.com/analytics.js",
        "https://fonts.gstatic.com/a.woff2",
        "https://fonts.googleapis.com/css2",
        "https://aus5.mozilla.org/a",
        "https://update.googleapis.com/a",
        "https://aa.online-metrix.net/a",
        "https://h64.online-metrix.net/a",
        "https://6s33lpnewiyu4mu5ag3o2w47sdemqcphwd2sc6y49ee0e8ed42bd619falp.g.aa.online-metrix.net/fp/tags.js",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert!(d.is_blocked(), "Expected waste domain to be blocked: {url}");
    }

    // 3. Auth, ASUS APIs, challenges, SheerID, and IP-check domains stay ForwardUpstream
    for url in [
        "https://account.asus.com/login",
        "https://www.asus.com/",
        "https://odinapi.asus.com/api",
        "https://mwservice.asus.com/api",
        "https://nomos.asus.com/api",
        "https://asc-appservice-03.asus.com/api",
        "https://geo.asus.com/api",
        "https://login.live.com/",
        "https://substrate.office.com/",
        "https://www.instagram.com/",
        "https://www.facebook.com/",
        "https://www.google.com/",
        "https://www.youtube.com/",
        "https://auth.meta.com/",
        "https://auth.muse.ai/",
        "https://api.muse.ai/",
        "https://challenges.cloudflare.com/",
        "https://brunhild.challenges.cloudflare.com/",
        "https://my.sheerid.com/",
        "https://services.sheerid.com/",
        "https://dt.sheerid.com/",
        "https://fn.us.dt.sheerid.com/",
        "https://orgsearch.sheerid.net/",
        "https://api.ipify.org/",
        "https://ipinfo.io/",
        "https://ip-api.com/",
    ] {
        let d = engine.evaluate(url, "GET", None);
        assert_eq!(d.action, RuleAction::ForwardUpstream, "Must preserve {url}");
    }
}
