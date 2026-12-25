//! Built-in rules for Advertising, DSPs, Ad Exchanges, and Error Telemetry.
//!
//! Clean Architecture: Domain Layer (Static Catalog).

use crate::domain::Rule;

pub fn advertising_rules() -> Vec<Rule> {
    vec![
        // ── Telemetry & Error Tracking ───────────────────────────────────────
        catalog_rule!("sentry", "Sentry Error Telemetry", Telemetry, DomainSuffix, "sentry.io", MockScript, 85, "Mocks Sentry SDK to drop error beacon reports"),
        catalog_rule!("sentry-cdn", "Sentry Browser CDN", Telemetry, DomainSuffix, "browser.sentry-cdn.com", MockScript, 85, "Mocks Sentry browser SDK bundle"),
        catalog_rule!("datadog-rum", "Datadog RUM Telemetry", Telemetry, DomainSuffix, "browser-intake-datadoghq.com", Block204, 85, "Blocks Datadog Real User Monitoring beacons"),
        catalog_rule!("datadog-rum-eu", "Datadog RUM Telemetry (EU)", Telemetry, DomainSuffix, "browser-intake-datadoghq.eu", Block204, 85, "Blocks Datadog EU Real User Monitoring beacons"),
        catalog_rule!("datadog-rum-us3", "Datadog RUM Telemetry (US3)", Telemetry, DomainSuffix, "browser-intake-us3-datadoghq.com", Block204, 85, "Blocks Datadog US3 Real User Monitoring beacons"),
        catalog_rule!("datadog-rum-us5", "Datadog RUM Telemetry (US5)", Telemetry, DomainSuffix, "browser-intake-us5-datadoghq.com", Block204, 85, "Blocks Datadog US5 Real User Monitoring beacons"),
        catalog_rule!("datadog-rum-ap1", "Datadog RUM Telemetry (AP1)", Telemetry, DomainSuffix, "browser-intake-ap1-datadoghq.com", Block204, 85, "Blocks Datadog AP1 Real User Monitoring beacons"),
        catalog_rule!("datadog-browser-agent", "Datadog Browser RUM Agent CDN", Telemetry, DomainSuffix, "datadoghq-browser-agent.com", MockScript, 85, "Mocks Datadog RUM browser agent bundle to drop telemetry/session replay"),
        catalog_rule!("newrelic", "New Relic Browser Agent", Telemetry, DomainSuffix, "newrelic.com", MockScript, 84, "Mocks New Relic browser agent to suppress telemetry uploads"),
        catalog_rule!("newrelic-bam", "New Relic BAM Beacon", Telemetry, DomainSuffix, "bam.nr-data.net", Block204, 84, "Blocks New Relic browser-application monitoring beacons"),
        catalog_rule!("segment-telemetry", "Segment Customer Data Platform", Telemetry, DomainSuffix, "segment.io", BlockEmptyJson, 85, "Returns empty JSON for Segment analytics pings"),
        catalog_rule!("segment-cdn", "Segment Analytics CDN", Telemetry, DomainSuffix, "cdn.segment.com", Block204, 85, "Blocks Segment analytics.js download"),
        catalog_rule!("amplitude", "Amplitude Product Analytics", Telemetry, DomainSuffix, "amplitude.com", BlockEmptyJson, 85, "Blocks Amplitude telemetry events"),
        catalog_rule!("mixpanel", "Mixpanel Analytics", Telemetry, DomainSuffix, "mixpanel.com", BlockEmptyJson, 85, "Blocks Mixpanel product analytics events"),
        catalog_rule!("heap-analytics", "Heap.io Analytics", Telemetry, DomainSuffix, "heapanalytics.com", Block204, 84, "Blocks Heap auto-capture analytics"),
        catalog_rule!("posthog", "PostHog Product Analytics & Session Replay", Telemetry, DomainSuffix, "posthog.com", BlockEmptyJson, 84, "Blocks PostHog analytics & session replay across app/us.i/eu.i.posthog.com"),
        catalog_rule!("logrocket", "LogRocket Session Replay", Telemetry, DomainSuffix, "logrocket.io", Block204, 85, "Blocks LogRocket session replay and telemetry"),
        catalog_rule!("intercom", "Intercom Widget", Telemetry, DomainSuffix, "intercom.io", Block204, 82, "Blocks Intercom live chat widget and analytics"),
        catalog_rule!("zendesk-widget", "Zendesk Chat Widget", Telemetry, DomainSuffix, "static.zdassets.com", Block204, 80, "Blocks Zendesk customer chat widget scripts"),
        // ── Ad Exchanges & Content Recommendation ────────────────────────────
        catalog_rule!("criteo", "Criteo Retargeting", Advertising, DomainSuffix, "criteo.com", Block204, 80, "Blocks Criteo retargeting ads and tracking"),
        catalog_rule!("taboola", "Taboola Sponsored Content", Advertising, DomainSuffix, "taboola.com", Block204, 80, "Blocks Taboola content recommendation widgets"),
        catalog_rule!("outbrain", "Outbrain Sponsored Content", Advertising, DomainSuffix, "outbrain.com", Block204, 80, "Blocks Outbrain content widgets"),
        catalog_rule!("adroll", "AdRoll Retargeting", Advertising, DomainSuffix, "adroll.com", Block204, 78, "Blocks AdRoll retargeting pixel and scripts"),
        catalog_rule!("pubmatic", "PubMatic Ad Exchange", Advertising, DomainSuffix, "pubmatic.com", Block204, 78, "Blocks PubMatic programmatic ad exchange"),
        catalog_rule!("rubiconproject", "Rubicon Project (Magnite) DSP", Advertising, DomainSuffix, "rubiconproject.com", Block204, 78, "Blocks Magnite (Rubicon) demand-side platform"),
        catalog_rule!("fbthirdpartypixel", "Facebook 3rd Party Tracking Pixel", Advertising, DomainSuffix, "fbthirdpartypixel.com", Block204, 82, "Blocks Facebook third-party tracking pixels (saves 48+ requests per flow)"),
        catalog_rule!("snapchat-pixel", "Snapchat Tracking Pixel", Advertising, DomainSuffix, "tr.snapchat.com", Block204, 80, "Blocks Snapchat conversion tracking pixels"),
        catalog_rule!("tapad-pixel", "Tapad Cross-Device Tracking Pixel", Advertising, DomainSuffix, "pixel.tapad.com", Block204, 80, "Blocks Tapad cross-device tracking pixel"),
        catalog_rule!("mediavine-ads", "Mediavine Ad Wrapper Scripts", Advertising, DomainSuffix, "mediavine.com", MockScript, 80, "Mocks scripts.mediavine.com ad wrapper bundles (~486KB saved per load)"),
        catalog_rule!("consentmanager-cmp", "ConsentManager CMP Scripts", Advertising, DomainSuffix, "consentmanager.net", MockScript, 78, "Mocks eu-us-cdn.consentmanager.net consent management scripts"),
        catalog_rule!("ingage-usersync", "Ingage User-Sync Ad Pixel", Advertising, DomainSuffix, "ingage.tech", Block204, 78, "Blocks usync.ingage.tech programmatic ad user-sync beacons"),
        catalog_rule!("onetrust-cookielaw", "OneTrust Cookie Consent Banner CDN", Advertising, DomainSuffix, "cdn.cookielaw.org", Block204, 82, "Blocks heavy OneTrust CMP cookie banner bundles (0.5-1.5MB localized JSON/JS per page)"),
        catalog_rule!("onetrust-geolocation", "OneTrust CMP Geolocation Probe", Advertising, DomainSuffix, "geolocation.onetrust.com", Block204, 82, "Blocks OneTrust CMP geolocation probes over paid proxies"),
    ]
}
