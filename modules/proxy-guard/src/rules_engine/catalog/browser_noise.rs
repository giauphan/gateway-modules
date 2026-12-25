//! Built-in rules for Browser Background Noise, Component Updaters, and Telemetry.
//!
//! Intercepts Google Chrome Widevine/component delivery (gvt1/gvt2/gvt3), Firefox OpenH264 codec,
//! WebExtension adblock filter-list updaters, Meta background chat/MQTT sockets, Android/Xiaomi
//! OS background noise, and PKI OCSP/CRL checks.
//! Clean Architecture: Domain Layer (Static Catalog).

use crate::domain::Rule;

#[allow(clippy::too_many_lines)]
pub fn browser_noise_rules() -> Vec<Rule> {
    vec![
        // ── Chromium / Google Background Noise ────────────────────────────────
        catalog_rule!("chrome-gvt1-components", "Google Component Delivery (Widevine/CRX)", HeavyMedia, DomainSuffix, "gvt1.com", Block204, 85, "Blocks Chrome component updater (Widevine, CRLSet) saving 9-20MB per browser profile"),
        catalog_rule!("chrome-gvt2-beacons", "Google Component & Beacon Delivery (gvt2.com)", Telemetry, DomainSuffix, "gvt2.com", Block204, 85, "Blocks Chromium/Android gvt2.com background beacons and component checks"),
        catalog_rule!("chrome-gvt3-beacons", "Google Background Delivery (gvt3.com)", Telemetry, DomainSuffix, "gvt3.com", Block204, 85, "Blocks Chromium/Android gvt3.com background traffic over paid proxies"),
        catalog_rule!("chrome-update-api", "Google Chrome Update API", Telemetry, DomainSuffix, "update.googleapis.com", BlockEmptyJson, 80, "Blocks Chrome background update check beacons"),
        catalog_rule!("google-dl-updater", "Google Download Updater", Telemetry, DomainSuffix, "dl.google.com", Block204, 80, "Blocks Google background updater downloads"),
        // ── Firefox / Camoufox "Radio Silence" (Layer 1 RESI Savings) ─────────
        catalog_rule!("firefox-openh264", "Cisco OpenH264 Codec Binary", HeavyMedia, DomainSuffix, "ciscobinary.openh264.org", Block204, 85, "Blocks Firefox OpenH264 binary codec download saving ~500KB per profile"),
        catalog_rule!("firefox-aus-update", "Mozilla Firefox Update Service (AUS)", Telemetry, DomainSuffix, "aus5.mozilla.org", BlockEmptyJson, 80, "Blocks Firefox application update service requests"),
        catalog_rule!("firefox-remote-settings", "Mozilla Remote Settings (Direct Bypass)", Telemetry, DomainSuffix, "firefox.settings.services.mozilla.com", BypassDirect, 82, "Routes Firefox Remote Settings (CRLite/TLS cert lists) direct at 0 RESI bytes"),
        catalog_rule!("firefox-content-signature", "Mozilla Content Signature CDN (Direct Bypass)", Telemetry, DomainSuffix, "content-signature-2.cdn.mozilla.net", BypassDirect, 82, "Routes Firefox content-signature certificate verification direct at 0 RESI bytes"),
        catalog_rule!("firefox-settings-attachments", "Mozilla Remote Settings Attachments CDN (Direct Bypass)", Telemetry, DomainSuffix, "firefox-settings-attachments.cdn.mozilla.net", BypassDirect, 82, "Routes Firefox Remote Settings attachments direct at 0 RESI bytes"),
        catalog_rule!("firefox-incoming-telemetry", "Mozilla Incoming Telemetry", Telemetry, DomainSuffix, "incoming.telemetry.mozilla.org", Block204, 82, "Blocks Firefox background incoming telemetry uploads on new profiles"),
        catalog_rule!("firefox-telemetry", "Mozilla Telemetry Endpoint", Telemetry, DomainSuffix, "telemetry.mozilla.org", Block204, 82, "Blocks Firefox background telemetry beacons"),
        catalog_rule!("firefox-contile", "Mozilla Contile Sponsored Tiles", Telemetry, DomainSuffix, "contile.services.mozilla.com", Block204, 82, "Blocks Firefox Contile sponsored tile fetches on fresh profiles"),
        catalog_rule!("firefox-merino", "Mozilla Merino Suggest Service", Telemetry, DomainSuffix, "merino.services.mozilla.com", Block204, 82, "Blocks Firefox Merino address-bar suggestion fetches"),
        catalog_rule!("firefox-push", "Mozilla Push Notifications Service", Telemetry, DomainSuffix, "push.services.mozilla.com", Block204, 82, "Blocks Firefox WebPush background connections over paid proxies"),
        catalog_rule!("firefox-shavar", "Mozilla Shavar Tracking List Sync", Telemetry, DomainSuffix, "shavar.services.mozilla.com", Block204, 82, "Blocks Firefox Shavar tracking-protection list downloads on fresh profiles"),
        catalog_rule!("firefox-pocket-spocs", "Mozilla Pocket Sponsored Stories", Telemetry, DomainSuffix, "spocs.getpocket.com", Block204, 82, "Blocks Firefox New Tab Pocket sponsored content fetches"),
        catalog_rule!("firefox-detectportal", "Mozilla Captive Portal Detection", Telemetry, DomainSuffix, "detectportal.firefox.com", Block204, 82, "Blocks Firefox captive portal probe requests over paid proxies"),
        catalog_rule!("firefox-classify-client", "Mozilla Classify-Client Geo/Region Probe", Telemetry, DomainSuffix, "classify-client.services.mozilla.com", Block204, 82, "Blocks Firefox background region classification pings over paid RESI proxies"),
        catalog_rule!("firefox-location-mls", "Mozilla Location Service Probe", Telemetry, DomainSuffix, "location.services.mozilla.com", Block204, 82, "Blocks Firefox MLS geolocation background probes over paid RESI proxies"),
        catalog_rule!("firefox-normandy-cdn", "Mozilla Normandy Experiment Shield CDN", Telemetry, DomainSuffix, "normandy.cdn.mozilla.net", Block204, 82, "Blocks Firefox Normandy study/experiment bundle fetches over paid RESI proxies"),
        catalog_rule!("firefox-addons-services", "Mozilla Add-ons Background Metadata Sync", Telemetry, DomainSuffix, "services.addons.mozilla.org", Block204, 82, "Blocks Firefox background add-on metadata sync over paid RESI proxies"),
        // ── Bundled WebExtension Filter-List Updaters (Camoufox uBlock / EasyList) ──
        catalog_rule!("ext-adblockplus-easylist", "Adblock Plus / EasyList Filter Downloads", Telemetry, DomainSuffix, "adblockplus.org", Block204, 84, "Blocks Camoufox bundled uBlock/Adblock background EasyList filter downloads (15-25MB/profile) over RESI while keeping pre-bundled offline rules active"),
        catalog_rule!("ext-easylist-to", "EasyList Official Filter Mirrors", Telemetry, DomainSuffix, "easylist.to", Block204, 84, "Blocks background EasyList/EasyPrivacy subscription downloads over paid RESI proxies"),
        catalog_rule!("ext-ublockorigin-gh", "uBlock Origin GitHub Asset Lists", Telemetry, DomainSuffix, "ublockorigin.github.io", Block204, 84, "Blocks uBlock Origin background filter asset refreshes over paid RESI proxies"),
        catalog_rule!("ext-ublockorigin-pages", "uBlock Origin Cloudflare Pages Mirrors", Telemetry, DomainSuffix, "ublockorigin.pages.dev", Block204, 84, "Blocks uBlock Origin background mirror refreshes over paid RESI proxies"),
        catalog_rule!("ext-ublockorigin-org", "uBlock Origin Filter Update Mirrors", Telemetry, DomainSuffix, "ublockorigin.org", Block204, 84, "Blocks uBlock Origin background filter list updates over paid RESI proxies"),
        catalog_rule!("ext-pgl-yoyo", "Peter Lowe AdServer Filter List", Telemetry, DomainSuffix, "pgl.yoyo.org", Block204, 84, "Blocks uBlock background pgl.yoyo.org filter list updates over paid RESI proxies"),
        catalog_rule!("ext-fanboy-lists", "Fanboy Annoyance Filter Lists", Telemetry, DomainSuffix, "fanboy.co.nz", Block204, 84, "Blocks background Fanboy filter list updates over paid RESI proxies"),
        catalog_rule!("ext-filterlists-com", "FilterLists Directory Updates", Telemetry, DomainSuffix, "filterlists.com", Block204, 84, "Blocks background filterlist directory downloads over paid RESI proxies"),
        catalog_rule!("google-safebrowsing", "Google SafeBrowsing List Sync", Telemetry, DomainSuffix, "safebrowsing.googleapis.com", Block204, 82, "Blocks browser background SafeBrowsing list downloads over paid proxies"),
        catalog_rule!("chrome-optimization-guide", "Chrome Optimization Guide Models", Telemetry, DomainSuffix, "optimizationguide-pa.googleapis.com", Block204, 82, "Blocks Chrome background optimization guide model downloads"),
        catalog_rule!("chrome-content-autofill", "Chrome Content Autofill Service", Telemetry, DomainSuffix, "content-autofill.googleapis.com", Block204, 82, "Blocks Chrome background autofill schema downloads"),
        // ── Feature Flag Telemetry (Zero-MITM Safe: ThreatMetrix & app.launchdarkly.com preserved) ──
        catalog_rule!("launchdarkly-events", "LaunchDarkly Feature Flag Telemetry", Telemetry, DomainSuffix, "events.launchdarkly.com", Block204, 75, "Blocks LaunchDarkly analytics event beacons"),
        catalog_rule!("launchdarkly-clientstream", "LaunchDarkly EventStream", Telemetry, DomainSuffix, "clientstream.launchdarkly.com", Block204, 75, "Blocks persistent LaunchDarkly SSE flag streams over paid proxies"),
        // ── Meta AI VM, Background Chat/MQTT Sockets & Marketing Pixels ──────
        catalog_rule!("meta-hatch-ai-assets", "Meta AI VM Asset Downloads (hatch.metaaivm.com)", HeavyMedia, DomainSuffix, "hatch.metaaivm.com", Block204, 85, "Blocks heavy Meta AI VM asset downloads (100MB+) without affecting Meta/Accounts Center auth"),
        catalog_rule!("meta-third-party-pixel", "Meta Third-Party Marketing Pixel", Advertising, DomainSuffix, "fbthirdpartypixel.com", Block204, 85, "Blocks x-marketing.fbthirdpartypixel.com tracking beacons"),
        catalog_rule!("meta-error-beacons", "Facebook Client Error & Crash Beacons", Telemetry, DomainSuffix, "error.facebook.com", Block204, 84, "Blocks error.facebook.com client crash report uploads over paid RESI proxies"),
        catalog_rule!("meta-edge-chat", "Facebook Edge Chat Background Socket", Telemetry, DomainSuffix, "edge-chat.facebook.com", Block204, 84, "Blocks persistent edge-chat.facebook.com messaging WebSocket noise during SSO/OAuth"),
        catalog_rule!("meta-web-chat-e2ee", "Facebook Web E2EE Chat Background Socket", Telemetry, DomainSuffix, "web-chat-e2ee.facebook.com", Block204, 84, "Blocks web-chat-e2ee.facebook.com background messaging sockets over paid proxies"),
        catalog_rule!("meta-mqtt-mini", "Facebook MQTT Background Push Socket", Telemetry, DomainSuffix, "mqtt-mini.facebook.com", Block204, 84, "Blocks persistent mqtt-mini.facebook.com background push sockets over paid proxies"),
        catalog_rule!("meta-gateway-fb", "Facebook Realtime Gateway Socket", Telemetry, DomainSuffix, "gateway.facebook.com", Block204, 84, "Blocks gateway.facebook.com realtime telemetry/presence streams during OAuth"),
        catalog_rule!("meta-logging-fb", "Facebook Client Logging Endpoint", Telemetry, DomainSuffix, "logging.facebook.com", Block204, 84, "Blocks logging.facebook.com background telemetry beacons"),
        catalog_rule!("meta-b-graph-fb", "Facebook Mobile SDK Telemetry Graph", Telemetry, DomainSuffix, "b-graph.facebook.com", Block204, 84, "Blocks mobile Facebook SDK b-graph.facebook.com background telemetry calls"),
        catalog_rule!("meta-star-c10r-fb", "Facebook Background Connection Prober", Telemetry, DomainSuffix, "star.c10r.facebook.com", Block204, 84, "Blocks star.c10r.facebook.com background latency/probing beacons"),
        // ── Android / Mobile Telemetry, Play Sync & MIUI/Xiaomi Noise ────────
        catalog_rule!("android-connectivity-check", "Android Connectivity Check (Direct Bypass)", Telemetry, DomainSuffix, "connectivitycheck.android.com", BypassDirect, 84, "Routes Android generate_204 Wi-Fi portal checks direct at 0 RESI bytes so Android keeps Wi-Fi active"),
        catalog_rule!("firebase-app-measurement", "Firebase App Measurement Analytics", Analytics, DomainSuffix, "app-measurement.com", Block204, 80, "Blocks mobile Firebase analytics collection beacons"),
        catalog_rule!("firebase-app-analytics", "Google App Analytics Services", Analytics, DomainSuffix, "app-analytics-services.com", Block204, 80, "Blocks mobile Google/Firebase app-analytics-services.com beacons"),
        catalog_rule!("firebase-logging-pa", "Firebase Background Logging API", Telemetry, DomainSuffix, "firebaselogging-pa.googleapis.com", Block204, 82, "Blocks mobile Firebase SDK diagnostic log uploads over paid proxies"),
        catalog_rule!("firebase-logging", "Firebase Legacy Logging API", Telemetry, DomainSuffix, "firebaselogging.googleapis.com", Block204, 82, "Blocks mobile firebaselogging.googleapis.com telemetry uploads"),
        catalog_rule!("firebase-crashlytics", "Firebase Crashlytics Report Uploads", Telemetry, DomainSuffix, "crashlyticsreports-pa.googleapis.com", Block204, 82, "Blocks mobile Crashlytics report uploads over paid RESI proxies"),
        catalog_rule!("android-mtalk-fcm", "Android FCM Background Push Socket (mtalk.google.com)", Telemetry, DomainSuffix, "mtalk.google.com", Block204, 82, "Blocks persistent Android FCM mtalk.google.com background sockets while global proxy is active"),
        catalog_rule!("android-fcm-api", "Android FCM Push Registration API", Telemetry, DomainSuffix, "fcm.googleapis.com", Block204, 82, "Blocks background Android FCM push registration syncs over paid proxies"),
        catalog_rule!("android-fcm-reg", "Android FCM Token Registrations API", Telemetry, DomainSuffix, "fcmregistrations.googleapis.com", Block204, 82, "Blocks background Android FCM token refreshes over paid proxies"),
        catalog_rule!("android-play-fe", "Google Play Store Background Feed Sync", HeavyMedia, DomainSuffix, "play-fe.googleapis.com", Block204, 82, "Blocks background Google Play Store metadata/APK feed syncs during Android global proxy sessions"),
        catalog_rule!("android-safebrowsing-bg", "Android SafeBrowsing Background Updates", Telemetry, DomainSuffix, "android-safebrowsing.google.com", Block204, 80, "Blocks background SafeBrowsing list syncs"),
        catalog_rule!("xiaomi-miui-tracking", "Xiaomi MIUI/HyperOS Background Tracking", Telemetry, DomainSuffix, "tracking.miui.com", Block204, 84, "Blocks Xiaomi/Redmi background OS tracking beacons over paid RESI proxies"),
        catalog_rule!("xiaomi-mistat", "Xiaomi MiStat Analytics Telemetry", Telemetry, DomainSuffix, "data.mistat.xiaomi.com", Block204, 84, "Blocks Xiaomi MiStat device analytics uploads over paid RESI proxies"),
        catalog_rule!("xiaomi-ad-sdkconfig", "Xiaomi System Ad SDK Config", Advertising, DomainSuffix, "sdkconfig.ad.xiaomi.com", Block204, 84, "Blocks Xiaomi system ad SDK background polling over paid RESI proxies"),
        catalog_rule!("adguard-filter-updates", "AdGuard Filter List Updates", Telemetry, DomainSuffix, "filters.adtidy.org", Block204, 75, "Blocks background AdGuard filter list downloads over paid proxies"),
        catalog_rule!("mumu-emulator-telemetry", "MuMu Emulator Fingerprinting Telemetry", Telemetry, ExactDomain, "mumu-global.fp.ps.easebar.com", Block204, 75, "Blocks MuMu emulator telemetry while preserving api.mumuglobal.com for safe boot/activation"),
        catalog_rule!("mumu-emulator-gplay-banners", "MuMu Emulator Store Banner Assets", HeavyMedia, ExactDomain, "gplay-assets.mumu.easebar.com", Block204, 75, "Blocks MuMu store promotional banner assets without affecting emulator startup"),
        // ── OS / Browser / RUM Telemetry ─────────────────────────────────────
        catalog_rule!("microsoft-activity-telemetry", "Microsoft Windows Activity Telemetry", Telemetry, DomainSuffix, "activity.windows.com", Block204, 80, "Blocks Windows/Edge background activity feed telemetry beacons"),
        catalog_rule!("microsoft-events-telemetry", "Microsoft Diagnostic Events Telemetry", Telemetry, DomainSuffix, "events.data.microsoft.com", Block204, 80, "Blocks v10.events.data.microsoft.com telemetry beacons over paid proxies"),
        catalog_rule!("cedexis-radar-rum", "Cedexis / Citrix Radar RUM", Telemetry, DomainSuffix, "radar.cedexis.com", Block204, 80, "Blocks Cedexis real-user monitoring probe requests"),
        // ── TLS Certificate OCSP / CRL / AIA Responders (Direct Bypass — 0 RESI bytes) ──
        catalog_rule!("ocsp-lencr", "Let's Encrypt OCSP/CRL Responder (Direct Bypass)", Telemetry, DomainSuffix, "lencr.org", BypassDirect, 82, "Routes Let's Encrypt OCSP/CRL certificate checks direct at 0 RESI bytes"),
        catalog_rule!("ocsp-digicert", "DigiCert OCSP Responder (Direct Bypass)", Telemetry, DomainSuffix, "ocsp.digicert.com", BypassDirect, 82, "Routes DigiCert OCSP certificate checks direct at 0 RESI bytes"),
        catalog_rule!("crl3-digicert", "DigiCert CRL3 Distribution Point (Direct Bypass)", Telemetry, DomainSuffix, "crl3.digicert.com", BypassDirect, 82, "Routes DigiCert CRL3 certificate revocation checks direct at 0 RESI bytes"),
        catalog_rule!("crl4-digicert", "DigiCert CRL4 Distribution Point (Direct Bypass)", Telemetry, DomainSuffix, "crl4.digicert.com", BypassDirect, 82, "Routes DigiCert CRL4 certificate revocation checks direct at 0 RESI bytes"),
        catalog_rule!("cacerts-digicert", "DigiCert AIA CA Certificates (Direct Bypass)", Telemetry, DomainSuffix, "cacerts.digicert.com", BypassDirect, 82, "Routes DigiCert intermediate CA certificate fetches direct at 0 RESI bytes"),
        catalog_rule!("ocsp-sectigo", "Sectigo OCSP Responder (Direct Bypass)", Telemetry, DomainSuffix, "ocsp.sectigo.com", BypassDirect, 82, "Routes Sectigo OCSP certificate checks direct at 0 RESI bytes"),
        catalog_rule!("crl-sectigo", "Sectigo CRL Responder (Direct Bypass)", Telemetry, DomainSuffix, "crl.sectigo.com", BypassDirect, 82, "Routes Sectigo CRL checks direct at 0 RESI bytes"),
        catalog_rule!("ocsp-pki-goog", "Google Trust Services OCSP Responder (Direct Bypass)", Telemetry, DomainSuffix, "ocsp.pki.goog", BypassDirect, 82, "Routes Google PKI OCSP certificate checks direct at 0 RESI bytes"),
        catalog_rule!("pki-goog", "Google Trust Services CRL/AIA (Direct Bypass)", Telemetry, DomainSuffix, "pki.goog", BypassDirect, 82, "Routes Google Trust Services CRL/CA checks direct at 0 RESI bytes"),
        catalog_rule!("ocsp-entrust", "Entrust OCSP Responder (Direct Bypass)", Telemetry, DomainSuffix, "ocsp.entrust.net", BypassDirect, 82, "Routes Entrust OCSP certificate checks direct at 0 RESI bytes"),
        catalog_rule!("pki-amazontrust", "Amazon Trust Services OCSP/CRL (Direct Bypass)", Telemetry, DomainSuffix, "amazontrust.com", BypassDirect, 82, "Routes Amazon Trust Services OCSP/CRL checks direct at 0 RESI bytes"),
        catalog_rule!("ocsp-godaddy", "GoDaddy OCSP Responder (Direct Bypass)", Telemetry, DomainSuffix, "ocsp.godaddy.com", BypassDirect, 82, "Routes GoDaddy OCSP certificate checks direct at 0 RESI bytes"),
        catalog_rule!("ocsp-globalsign", "GlobalSign OCSP Responder (Direct Bypass)", Telemetry, DomainSuffix, "ocsp.globalsign.com", BypassDirect, 82, "Routes GlobalSign OCSP certificate checks direct at 0 RESI bytes"),
        catalog_rule!("ocsp-comodoca", "Comodo CA OCSP Responder (Direct Bypass)", Telemetry, DomainSuffix, "ocsp.comodoca.com", BypassDirect, 82, "Routes Comodo CA OCSP certificate checks direct at 0 RESI bytes"),
        catalog_rule!("ocsp-usertrust", "USERTrust OCSP Responder (Direct Bypass)", Telemetry, DomainSuffix, "ocsp.usertrust.com", BypassDirect, 82, "Routes USERTrust OCSP certificate checks direct at 0 RESI bytes"),
        // ── Third-Party Customer Chat & Push Notification Widgets (Zero Auth/WAF Impact) ──
        catalog_rule!("widget-intercom-io", "Intercom Messenger Widget", Telemetry, DomainSuffix, "intercom.io", Block204, 78, "Blocks Intercom live-chat widget & WebSocket pings over paid RESI proxies"),
        catalog_rule!("widget-intercom-cdn", "Intercom Static Widget Bundles", Telemetry, DomainSuffix, "intercomcdn.com", Block204, 78, "Blocks heavy Intercom JS/iframe bundles (400KB-1.2MB) over paid RESI proxies"),
        catalog_rule!("widget-crisp-chat", "Crisp Live Chat Widget", Telemetry, DomainSuffix, "client.crisp.chat", Block204, 78, "Blocks Crisp chat widget bundles and background socket connections while preserving app.crisp.chat sign-in"),
        catalog_rule!("widget-zendesk-assets", "Zendesk Web Widget Assets", Telemetry, DomainSuffix, "zdassets.com", Block204, 78, "Blocks heavy Zendesk support widget JS bundles over paid RESI proxies"),
        catalog_rule!("widget-drift-chat", "Drift Conversational Marketing Widget", Telemetry, DomainSuffix, "driftt.com", Block204, 78, "Blocks Drift chat widget scripts and polling beacons"),
        catalog_rule!("widget-livechat", "LiveChat Inc Widget CDN", Telemetry, DomainSuffix, "livechatinc.com", Block204, 78, "Blocks LiveChat widget bundles over paid RESI proxies"),
        catalog_rule!("widget-tawk-to", "Tawk.to Live Chat Widget", Telemetry, DomainSuffix, "tawk.to", Block204, 78, "Blocks Tawk.to chat widget scripts and long-polling sockets"),
        catalog_rule!("widget-onesignal", "OneSignal Web Push SDK", Telemetry, DomainSuffix, "onesignal.com", Block204, 78, "Blocks OneSignal web push SDK and prompt bundles"),
    ]
}
