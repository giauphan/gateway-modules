//! Built-in rules for Heavy Media, Streaming Video CDNs, Web Fonts, and Dev Waste Assets.
//!
//! Clean Architecture: Domain Layer (Static Catalog).

use crate::domain::{PatternType, Rule, RuleAction, RuleCategory};

macro_rules! rule {
    ($id:expr, $name:expr, $category:ident, $pattern_type:ident, $pattern:expr, $action:ident, $priority:expr, $description:expr) => {
        Rule::new(
            $id,
            $name,
            RuleCategory::$category,
            PatternType::$pattern_type,
            $pattern,
            RuleAction::$action,
            $priority,
            $description,
        )
    };
}

#[allow(clippy::too_many_lines)]
pub fn media_and_font_rules() -> Vec<Rule> {
    vec![
        // ── Heavy Media (Video Extensions & Adaptive Streaming Segments) ──────
        rule!("media-mp4", "MP4 Video Files", HeavyMedia, Extension, ".mp4", Block204, 78, "Blocks MP4 video downloads saving 5-50MB per video"),
        rule!("media-webm", "WebM Video Files", HeavyMedia, Extension, ".webm", Block204, 78, "Blocks WebM video streaming assets"),
        rule!("media-m3u8", "HLS Playlist Files", HeavyMedia, Extension, ".m3u8", Block204, 78, "Blocks HLS video playlist files"),
        rule!("media-mpd", "MPEG-DASH Manifest Files", HeavyMedia, Extension, ".mpd", Block204, 78, "Blocks MPEG-DASH adaptive video streaming manifests"),
        rule!("media-m4s", "CMAF / fMP4 Streaming Video Segments", HeavyMedia, Extension, ".m4s", Block204, 78, "Blocks fragmented MP4 (DASH/HLS) video chunks"),
        rule!("media-m4v", "M4V Video Files", HeavyMedia, Extension, ".m4v", Block204, 75, "Blocks M4V video streams"),
        rule!("media-mkv", "Matroska MKV Video Files", HeavyMedia, Extension, ".mkv", Block204, 75, "Blocks heavy MKV video downloads"),
        rule!("media-ts-segment", "HLS Video Segments", HeavyMedia, UrlContains, "/segment/", Block204, 75, "Blocks HLS transport stream video segment files"),
        rule!("media-videoplayback", "Direct Video Playback Endpoints", HeavyMedia, UrlContains, "/videoplayback", Block204, 78, "Blocks streaming /videoplayback binary endpoints"),
        rule!("media-mov", "QuickTime Video Files", HeavyMedia, Extension, ".mov", Block204, 75, "Blocks QuickTime video downloads"),
        rule!("media-avi", "AVI Video Files", HeavyMedia, Extension, ".avi", Block204, 75, "Blocks AVI video files"),
        rule!("media-flv", "FLV Video Streams", HeavyMedia, Extension, ".flv", Block204, 75, "Blocks Flash/FLV video streams"),
        // ── Layer 1 Pre-CONNECT Zero-Byte Video Streaming CDN Blocks ─────────
        rule!("media-cdn-googlevideo", "YouTube / Google Video Streaming CDN", HeavyMedia, DomainSuffix, "googlevideo.com", Block204, 88, "Blocks googlevideo.com HTTPS CONNECT tunnels at 0 upstream bytes"),
        rule!("media-cdn-twimg-video", "X / Twitter Video Streaming CDN", HeavyMedia, DomainSuffix, "video.twimg.com", Block204, 88, "Blocks X/Twitter video.twimg.com streaming tunnels at 0 upstream bytes"),
        rule!("media-cdn-tiktok", "TikTok Video Streaming CDN", HeavyMedia, DomainSuffix, "tiktokcdn.com", Block204, 88, "Blocks TikTok video CDN streaming tunnels at 0 upstream bytes"),
        rule!("media-cdn-tiktok-us", "TikTok US Video Streaming CDN", HeavyMedia, DomainSuffix, "tiktokcdn-us.com", Block204, 88, "Blocks TikTok US video CDN tunnels at 0 upstream bytes"),
        rule!("media-cdn-byteoversea", "ByteDance Overseas Video CDN", HeavyMedia, DomainSuffix, "byteoversea.com", Block204, 88, "Blocks ByteDance overseas video streaming CDN at 0 upstream bytes"),
        rule!("media-cdn-twitch", "Twitch Video Streaming CDN", HeavyMedia, DomainSuffix, "ttvnw.net", Block204, 88, "Blocks Twitch ttvnw.net live video segments at 0 upstream bytes"),
        rule!("media-cdn-vimeo", "Vimeo Video Streaming CDN", HeavyMedia, DomainSuffix, "vimeocdn.com", Block204, 88, "Blocks Vimeo background/embedded video streams at 0 upstream bytes"),
        rule!("media-cdn-jwplayer", "JWPlayer Video CDN", HeavyMedia, DomainSuffix, "jwpcdn.com", Block204, 88, "Blocks JWPlayer embedded video streams at 0 upstream bytes"),
        rule!("media-cdn-mux", "Mux Video Streaming CDN", HeavyMedia, DomainSuffix, "mux.com", Block204, 88, "Blocks stream.mux.com adaptive video streams at 0 upstream bytes"),
        rule!("media-cdn-wistia", "Wistia Embedded Marketing Video CDN", HeavyMedia, DomainSuffix, "wistia.net", Block204, 88, "Blocks Wistia embedded marketing videos at 0 upstream bytes"),
        rule!("media-fbcdn", "Facebook CDN Heavy Media & Video (scontent)", HeavyMedia, UrlContains, "scontent", Block204, 78, "Blocks Facebook scontent CDN images and video streaming assets while preserving static.xx.fbcdn.net core JS/CSS"),
        rule!("media-metaaivm", "Meta AI VM Heavy Assets", HeavyMedia, DomainSuffix, "metaaivm.com", Block204, 75, "Blocks Meta AI VM heavy hatch assets"),
        // ── Split Routing (Bypass Paid Proxy → Direct for Public Static CDNs) ─
        rule!("split-fb-rupload", "Facebook Media Upload Endpoint (Direct Bypass)", HeavyMedia, DomainSuffix, "rupload.facebook.com", BypassDirect, 84, "Routes heavy Facebook binary media uploads direct (0 GB paid RESI proxy)"),
        rule!("split-fb-graph-video", "Facebook Graph Video Upload Endpoint (Direct Bypass)", HeavyMedia, DomainSuffix, "graph-video.facebook.com", BypassDirect, 84, "Routes heavy Facebook Graph video uploads direct (0 GB paid RESI proxy)"),
        rule!("split-static-fbcdn", "Meta Static Core JS/CSS CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "static.xx.fbcdn.net", BypassDirect, 82, "Routes public static.xx.fbcdn.net JS/CSS bundles direct (0 GB paid proxy, preserves TLS & browser cache)"),
        rule!("split-js-stripe", "Stripe Public JS SDK CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "js.stripe.com", BypassDirect, 82, "Routes public js.stripe.com SDK direct (0 GB paid proxy while m.stripe.com/m.stripe.network stay on proxy)"),
        rule!("split-cdn-jsdelivr", "jsDelivr Public Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "cdn.jsdelivr.net", BypassDirect, 82, "Routes public cdn.jsdelivr.net static libraries direct (0 GB paid proxy)"),
        rule!("split-cdnjs", "Cloudflare cdnjs Public JS/CSS CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "cdnjs.cloudflare.com", BypassDirect, 82, "Routes public cdnjs.cloudflare.com static libraries direct (0 GB paid proxy)"),
        rule!("split-unpkg", "UNPKG Public Static NPM CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "unpkg.com", BypassDirect, 82, "Routes public unpkg.com static libraries direct (0 GB paid proxy)"),
        rule!("split-ssl-gstatic", "Google SSL Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "ssl.gstatic.com", BypassDirect, 82, "Routes public ssl.gstatic.com static JS/CSS bundles direct (0 GB paid proxy)"),
        rule!("split-gstatic", "Google Static Assets CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "gstatic.com", BypassDirect, 82, "Routes public gstatic.com & connectivitycheck.gstatic.com direct (0 GB paid proxy while fonts.gstatic.com stays blocked at priority 85)"),
        rule!("split-content-sheerid", "SheerID Public Content CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "content.sheerid.com", BypassDirect, 82, "Routes public content.sheerid.com static JS/CSS/media assets direct (0 GB paid proxy)"),
        rule!("split-assets-resources-sheerid", "SheerID Static Asset Resources CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "assets-resources.sheerid.com", BypassDirect, 82, "Routes public assets-resources.sheerid.com static resource bundles direct (0 GB paid proxy)"),
        rule!("split-asus-dlcdnimgs", "ASUS Public Static Image CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "dlcdnimgs.asus.com", BypassDirect, 82, "Routes public dlcdnimgs.asus.com static image/media assets direct (0 GB paid proxy)"),
        rule!("split-ajax-googleapis", "Google Hosted Libraries CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "ajax.googleapis.com", BypassDirect, 82, "Routes public ajax.googleapis.com static JS libraries direct (0 GB paid proxy)"),
        rule!("split-code-jquery", "jQuery Public CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "code.jquery.com", BypassDirect, 82, "Routes public code.jquery.com static JS/CSS libraries direct (0 GB paid proxy)"),
        rule!("split-avatars-github", "GitHub Public Avatars CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "avatars.githubusercontent.com", BypassDirect, 82, "Routes public avatars.githubusercontent.com static avatar images direct (0 GB paid proxy)"),
        rule!("split-raw-github", "GitHub Raw Static Content CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "raw.githubusercontent.com", BypassDirect, 82, "Routes public raw.githubusercontent.com static files direct (0 GB paid proxy)"),
        rule!("split-abs-twimg", "X / Twitter Static Assets CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "abs.twimg.com", BypassDirect, 82, "Routes public abs.twimg.com static JS/CSS/icon bundles direct (0 GB paid proxy while video.twimg.com stays blocked at priority 88)"),
        rule!("split-i-ytimg", "YouTube Public Thumbnail Image CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "i.ytimg.com", BypassDirect, 82, "Routes public i.ytimg.com static thumbnail images direct (0 GB paid proxy while googlevideo.com stays blocked at priority 88)"),
        // ── Layer 2 SSO & Common Library Static CDNs (Stateless Direct Bypass) ─
        rule!("split-aadcdn-msftauth", "Microsoft Entra / Office 365 Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "aadcdn.msftauth.net", BypassDirect, 82, "Routes stateless Microsoft Entra SSO JS/CSS bundles direct (0 GB RESI while login.microsoftonline.com stays on RESI)"),
        rule!("split-aadcdn-msauth", "Microsoft Auth Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "aadcdn.msauth.net", BypassDirect, 82, "Routes stateless aadcdn.msauth.net SSO JS/CSS assets direct (0 GB RESI)"),
        rule!("split-logincdn-msftauth", "Microsoft Login Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "logincdn.msftauth.net", BypassDirect, 82, "Routes stateless logincdn.msftauth.net SSO JS/CSS assets direct (0 GB RESI)"),
        rule!("split-oktacdn", "Okta Static Asset CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "oktacdn.com", BypassDirect, 82, "Routes stateless ok1static..ok16static.oktacdn.com SSO bundles direct (0 GB RESI while *.okta.com stays on RESI)"),
        rule!("split-ajax-aspnetcdn", "Microsoft ASP.NET AJAX CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "ajax.aspnetcdn.com", BypassDirect, 82, "Routes public ajax.aspnetcdn.com JS/CSS libraries direct (0 GB RESI)"),
        rule!("split-stackpath-cdn", "StackPath Bootstrap CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "stackpath.bootstrapcdn.com", BypassDirect, 82, "Routes public stackpath.bootstrapcdn.com static libraries direct (0 GB RESI)"),
        rule!("split-maxcdn", "MaxCDN Bootstrap Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "maxcdn.bootstrapcdn.com", BypassDirect, 82, "Routes public maxcdn.bootstrapcdn.com static libraries direct (0 GB RESI)"),
        rule!("split-fontawesome", "FontAwesome Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "use.fontawesome.com", BypassDirect, 82, "Routes public use.fontawesome.com icon/CSS assets direct (0 GB RESI)"),
        rule!("split-fontawesome-kit", "FontAwesome Kit Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "ka-f.fontawesome.com", BypassDirect, 82, "Routes public ka-f.fontawesome.com static icon bundles direct (0 GB RESI)"),
        rule!("split-esm-sh", "esm.sh Public Module CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "esm.sh", BypassDirect, 82, "Routes public esm.sh ES module bundles direct (0 GB RESI)"),
        rule!("split-cdn-shopify", "Shopify Public Static CDN (Direct Bypass)", HeavyMedia, DomainSuffix, "cdn.shopify.com", BypassDirect, 82, "Routes public cdn.shopify.com static assets direct (0 GB RESI)"),
        // ── Heavy Web Fonts ───────────────────────────────────────────────────
        rule!("fonts-woff2", "WOFF2 Font Files", Font, Extension, ".woff2", Block204, 65, "Blocks custom WOFF2 font downloads"),
        rule!("fonts-woff", "WOFF Font Files", Font, Extension, ".woff", Block204, 65, "Blocks custom WOFF font downloads"),
        rule!("fonts-ttf", "TTF Font Files", Font, Extension, ".ttf", Block204, 65, "Blocks custom TTF font downloads"),
        rule!("fonts-eot", "EOT Font Files", Font, Extension, ".eot", Block204, 65, "Blocks legacy EOT font downloads"),
        rule!("fonts-otf", "OTF Font Files", Font, Extension, ".otf", Block204, 65, "Blocks OpenType OTF font downloads"),
        rule!("fonts-google", "Google Fonts CDN", Font, DomainSuffix, "fonts.googleapis.com", Block204, 85, "Blocks Google Fonts CSS stylesheet fetches"),
        rule!("fonts-gstatic", "Google Static Font Files", Font, DomainSuffix, "fonts.gstatic.com", Block204, 85, "Blocks Google Fonts binary file downloads"),
        rule!("fonts-net-cdn", "Fonts.com / Monotype Web Fonts CDN", Font, DomainSuffix, "fonts.net", Block204, 85, "Blocks cdn.fonts.net web font downloads"),
        // ── Waste Assets (contribute nothing to automation flows) ─────────────
        rule!("favicon", "Favicon ICO Files", HeavyMedia, UrlContains, "favicon.ico", Block204, 60, "Blocks favicon downloads that bots never render"),
        rule!("service-worker", "Service Worker Scripts (/sw.js)", Telemetry, UrlContains, "/sw.js", MockScript, 60, "Returns anti-bot-safe no-op Service Worker stub to prevent Workbox precaching"),
        rule!("service-worker-full", "Service Worker Scripts (/service-worker.js)", Telemetry, UrlContains, "/service-worker.js", MockScript, 60, "Returns anti-bot-safe no-op Service Worker stub for /service-worker.js"),
        rule!("service-worker-workbox", "Workbox Service Worker Scripts", Telemetry, UrlContains, "/workbox-", MockScript, 60, "Returns anti-bot-safe no-op Service Worker stub for Workbox precache workers"),
        rule!("service-worker-ngsw", "Angular Service Worker (/ngsw-worker.js)", Telemetry, UrlContains, "/ngsw-worker.js", MockScript, 60, "Returns anti-bot-safe no-op Service Worker stub for Angular PWA workers"),
        rule!("service-worker-firebase", "Firebase Messaging Service Worker", Telemetry, UrlContains, "/firebase-messaging-sw.js", MockScript, 60, "Returns anti-bot-safe no-op Service Worker stub for Firebase messaging workers"),
        rule!("web-manifest", "Web App Manifest", HeavyMedia, UrlContains, "/manifest.json", BlockEmptyJson, 58, "Returns minimal empty JSON for web app manifests"),
        rule!("web-manifest-webmanifest", "WebApp Manifest (.webmanifest)", HeavyMedia, Extension, ".webmanifest", BlockEmptyJson, 58, "Returns minimal empty JSON for .webmanifest files"),
        rule!("sourcemaps", "JavaScript Source Maps", HeavyMedia, Extension, ".js.map", Block204, 60, "Blocks JS source map downloads (dev-only, never needed for automation)"),
        rule!("css-sourcemaps", "CSS Source Maps", HeavyMedia, Extension, ".css.map", Block204, 58, "Blocks CSS source map downloads"),
    ]
}
