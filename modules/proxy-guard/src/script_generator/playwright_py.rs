//! Playwright Python Launcher Generator (CDP Media/Font Guard + HTTP Disk Cache Preservation).

#[allow(clippy::too_many_lines)]
pub(super) fn playwright_py() -> String {
    r#"# [Proxy Guard v2.0] Bandwidth-Optimized Playwright Launcher (Python)
# Preserves 100% of Chromium's native HTTP Disk Cache AND original JA3/JA4 TLS fingerprint!
#
# ARCHITECTURE (Solving the HTTP Cache Trap + Encrypted Video Streaming):
# - Enabling `context.route("**/*", ...)` disables Chromium's native HTTP disk cache.
# - By default (`enable_cdp_media_guard=True`, `enable_page_route_blocking=False`), this launcher
#   uses Chromium CDP (`Network.setBlockedURLs` + `Fetch.enable` scoped ONLY to `Media` & `Font`)
#   plus an `add_init_script` MediaSource/autoplay blocker so 100% of video/audio/font waste is
#   aborted at 0 bytes while HTML/JS/CSS keep full Chromium HTTP Disk Cache!

import email.utils
import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import Playwright, BrowserContext, Page

FIREFOX_CAMOUFOX_PREFS = {
    "media.gmp-provider.enabled": False,
    "media.gmp-gmpopenh264.enabled": False,
    "media.gmp-manager.url": "",
    "media.autoplay.default": 5,
    "media.autoplay.blocking_policy": 2,
    "media.mediasource.enabled": False,
    "media.preload.default": 1,
    "media.preload.auto": 1,
    "app.update.auto": False,
    "app.update.enabled": False,
    "app.normandy.enabled": False,
    "app.shield.optoutstudies.enabled": False,
    "browser.region.network.url": "",
    "network.http.http3.enable": False,
    "network.http.http2.coalesce-hostnames": False,
    "network.dns.echconfig.enabled": False,
    "network.dns.http3_echconfig.enabled": False,
    "network.dns.use_https_rr_as_altsvc": False,
    "security.tls.ech.grease_probability": 0,
    "network.trr.mode": 5,
    "network.prefetch-next": False,
    "network.dns.disablePrefetch": True,
    "network.dns.disablePrefetchFromHTTPS": True,
    "network.predictor.enabled": False,
    "network.predictor.enable-prefetch": False,
    "network.http.speculative-parallel-limit": 0,
    "browser.urlbar.speculativeConnect.enabled": False,
    "browser.places.speculativeConnect.enabled": False,
    "browser.safebrowsing.malware.enabled": False,
    "browser.safebrowsing.phishing.enabled": False,
    "browser.safebrowsing.downloads.enabled": False,
    "browser.safebrowsing.downloads.remote.enabled": False,
    "datareporting.healthreport.uploadEnabled": False,
    "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.enabled": False,
    "toolkit.telemetry.unified": False,
    "toolkit.telemetry.archive.enabled": False,
    "dom.push.enabled": False,
    "dom.push.connection.enabled": False,
    "extensions.getAddons.cache.enabled": False,
    "extensions.systemAddon.update.enabled": False,
    "browser.newtabpage.activity-stream.feeds.telemetry": False,
    "browser.newtabpage.activity-stream.telemetry": False,
    "browser.newtabpage.activity-stream.feeds.section.topstories": False,
    "browser.newtabpage.activity-stream.showSponsored": False,
    "browser.newtabpage.activity-stream.showSponsoredTopSites": False,
    "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False,
    "media.peerconnection.ice.proxy_only_if_behind_proxy": True,
    "media.peerconnection.ice.no_host": True,
    "widget.windows.window_occlusion_tracking.enabled": False,
}
CDP_BLOCKED_VIDEO_AND_FONT_URLS = [
    "*.mp4", "*.mp4?*", "*.webm", "*.webm?*", "*.m3u8", "*.m3u8?*",
    "*.mpd", "*.mpd?*", "*.m4s", "*.m4s?*", "*.m4v", "*.mkv", "*.mov", "*.avi", "*.flv",
    "*/videoplayback*", "*/segment/*.ts*",
    "*://*.googlevideo.com/*", "*://video.twimg.com/*", "*://*.tiktokcdn.com/*",
    "*://*.tiktokcdn-us.com/*", "*://*.byteoversea.com/*", "*://*.ttvnw.net/*",
    "*://*.vimeocdn.com/*", "*://*.jwpcdn.com/*", "*://*.mux.com/*", "*://*.wistia.net/*",
    "*.woff2", "*.woff2?*", "*.woff", "*.ttf", "*.otf", "*.eot",
    "*://fonts.gstatic.com/*", "*://fonts.googleapis.com/*", "*://*.fonts.net/*",
]
MEDIA_AUTOPLAY_KILL_INIT_SCRIPT = """
(() => {
  try {
    if (typeof HTMLMediaElement !== 'undefined') {
      HTMLMediaElement.prototype.play = function() {
        this.pause();
        this.removeAttribute('src');
        return Promise.reject(new DOMException('Blocked by Proxy Guard Media Saver', 'NotAllowedError'));
      };
    }
    if (typeof MediaSource !== 'undefined') {
      MediaSource.isTypeSupported = () => false;
    }
  } catch (_) {}
})();
"""
FALLBACK_BLOCKED_EXTENSIONS = (
    ".mp4", ".webm", ".m3u8", ".mpd", ".m4s", ".ts", ".ogg", ".flac", ".wav",
    ".woff2", ".woff", ".ttf", ".lottie", ".riv", ".map",
)
SERVICE_WORKER_NOOP_STUB = "self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));"
SERVICE_WORKER_PATH_RE = re.compile(r"/(?:sw|service-worker|workbox-(?!window\b)[^/?#]+|ngsw-worker|firebase-messaging-sw)\.js(?:\?|$)", re.IGNORECASE)
IMMUTABLE_BUNDLE_RE = re.compile(r"(?:/_next/static/|[.-][0-9a-f]{8,32}\.(?:js|mjs|css|wasm)$)", re.IGNORECASE)
FALLBACK_BLOCKED_DOMAINS = (
    "hatch.metaaivm.com", "gvt1.com", "ciscobinary.openh264.org", "scontent",
    "googlevideo.com", "video.twimg.com", "tiktokcdn.com", "ttvnw.net", "vimeocdn.com",
    "fbthirdpartypixel.com", "doubleclick.net", "bam.nr-data.net", "newrelic.com",
    "events.launchdarkly.com", "clientstream.launchdarkly.com", "mediavine.com",
    "consentmanager.net", "ingage.tech", "analytics.tiktok.com", "fonts.gstatic.com",
    "fonts.googleapis.com", "fonts.net", "update.googleapis.com", "aus5.mozilla.org",
    "incoming.telemetry.mozilla.org", "telemetry.mozilla.org", "contile.services.mozilla.com",
    "merino.services.mozilla.com", "push.services.mozilla.com", "shavar.services.mozilla.com",
    "spocs.getpocket.com", "detectportal.firefox.com", "safebrowsing.googleapis.com",
    "optimizationguide-pa.googleapis.com", "content-autofill.googleapis.com",
    "cdn.cookielaw.org", "geolocation.onetrust.com",
    "activity.windows.com", "events.data.microsoft.com", "radar.cedexis.com",
    "posthog.com", "browser-intake-datadoghq.eu", "browser-intake-us3-datadoghq.com",
    "browser-intake-us5-datadoghq.com", "browser-intake-ap1-datadoghq.com",
    "cloudflareinsights.com", "contentsquare.net", "mouseflow.com", "pendo.io",
)
FALLBACK_STUB_SCRIPTS = (
    "connect.facebook.net", "googletagmanager.com", "google-analytics.com",
    "analytics.google.com", "datadoghq-browser-agent.com",
)
CACHEABLE_CDN_HOSTS = (
    "static.xx.fbcdn.net", "js.stripe.com", "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com", "unpkg.com",
    "gstatic.com", "ssl.gstatic.com", "content.sheerid.com", "assets-resources.sheerid.com",
    "aadcdn.msftauth.net", "aadcdn.msauth.net", "logincdn.msftauth.net", "oktacdn.com",
    "ajax.aspnetcdn.com", "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com",
    "use.fontawesome.com", "ka-f.fontawesome.com", "esm.sh", "cdn.shopify.com",
    "dlcdnimgs.asus.com", "muse.ai", "content.domain.example",
)
JSON_API_CACHE_HOSTS = ("orgsearch.sheerid.net", "orgsearch.domain.example")
SPA_STATIC_BUNDLE_HOSTS = ("my.sheerid.com", "my.domain.example")
CACHEABLE_CDN_EXTENSIONS = (".js", ".mjs", ".css", ".wasm", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".ico")
SPA_STATIC_EXTENSIONS = (".js", ".mjs", ".css", ".wasm", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".ico")
SENSITIVE_CACHE_KEYWORDS = ("/api/", "login", "signin", "signup", "auth", "oauth", "token", "verify", "submit", "session", "manifest.json")
SAFE_REPLAY_HEADERS = (
    "content-type", "access-control-allow-origin", "access-control-allow-credentials",
    "access-control-allow-methods", "access-control-allow-headers", "access-control-expose-headers",
    "cache-control", "etag", "last-modified",
)
NEVER_CACHE_DOMAINS = (
    "auth.meta.com", "auth.muse.ai", "api.muse.ai", "auth.app.example", "api.app.example",
    "m.stripe.com", "m.stripe.network", "api.stripe.com", "challenges.cloudflare.com",
    "hcaptcha.com", "recaptcha.net", "arkoselabs.com", "funcaptcha.com",
    "online-metrix.net", "captcha-delivery.com", "datadome.co",
    "perimeterx.net", "px-cdn.net", "px-cloud.net", "px-client.net",
    "kasada.io", "fpjs.io", "fptls.com",
    "services.sheerid.com", "services.domain.example", "dt.sheerid.com",
    "accounts.google.com", "one.google.com", "duosecurity.com", "safelinks.protection.outlook.com",
    "api.ipify.org", "ipinfo.io", "ip-api.com",
)


def _guess_content_type(clean_url: str) -> str:
    if clean_url.endswith(".css"):
        return "text/css"
    if clean_url.endswith(".json"):
        return "application/json"
    if clean_url.endswith(".wasm"):
        return "application/wasm"
    if clean_url.endswith(".svg"):
        return "image/svg+xml"
    if clean_url.endswith(".png"):
        return "image/png"
    if clean_url.endswith((".jpg", ".jpeg")):
        return "image/jpeg"
    if clean_url.endswith(".webp"):
        return "image/webp"
    if clean_url.endswith(".ico"):
        return "image/x-icon"
    return "application/javascript"


def _is_cacheable_asset_url(host: str, clean_url: str) -> bool:
    if any(kw in clean_url for kw in SENSITIVE_CACHE_KEYWORDS):
        return False
    if any(host == d or host.endswith("." + d) for d in JSON_API_CACHE_HOSTS):
        return True
    if any(host == d or host.endswith("." + d) for d in CACHEABLE_CDN_HOSTS):
        return clean_url.endswith(CACHEABLE_CDN_EXTENSIONS)
    if any(host == d or host.endswith("." + d) for d in SPA_STATIC_BUNDLE_HOSTS):
        return clean_url.endswith(SPA_STATIC_EXTENSIONS)
    return False


def _parse_freshness_secs(hdrs: dict[str, str]) -> int:
    cc = hdrs.get("cache-control", "").lower()
    pragma = hdrs.get("pragma", "").lower()
    vary = hdrs.get("vary", "").lower()
    if (
        "set-cookie" in hdrs
        or "no-cache" in pragma
        or any(k in cc for k in ("no-store", "no-cache", "must-revalidate", "private"))
    ):
        return 0
    if vary:
        tokens = [t.strip() for t in vary.split(",") if t.strip()]
        if any(t != "accept-encoding" for t in tokens):
            return 0
    m = re.search(r"(?:^|,)\s*(?:s-maxage|max-age)=(\d+)", cc)
    if m:
        secs = int(m.group(1))
        return min(secs, 86_400) if secs > 0 else 0
    if "expires" in hdrs:
        try:
            exp_dt = email.utils.parsedate_to_datetime(hdrs["expires"])
            ttl = int(exp_dt.timestamp() - time.time())
            return min(ttl, 86_400) if ttl > 0 else 0
        except Exception:
            return 0
    return 3_600


def _build_proxy_username(pool: str, session_id: str, country: str | None, clean_tier: str) -> str:
    tier_low = (clean_tier or "standard").strip().lower()
    suffix = "~clean_strict" if tier_low == "clean_strict" else ("~clean" if tier_low in ("clean", "clean_prefer") else "")
    if country or suffix:
        cc = (country or "").strip().upper()
        return f"{pool}~{cc}~{session_id}{suffix}"
    return f"{pool}:{session_id}" if pool else f"session-{session_id}"


def _attach_cdp_media_guard(page: Page) -> None:
    try:
        cdp = page.context.new_cdp_session(page)
        cdp.send("Network.enable")
        cdp.send("Network.setBlockedURLs", {"urls": CDP_BLOCKED_VIDEO_AND_FONT_URLS})
        cdp.send(
            "Fetch.enable",
            {
                "patterns": [
                    {"urlPattern": "*", "resourceType": "Media", "requestStage": "Request"},
                    {"urlPattern": "*", "resourceType": "Font", "requestStage": "Request"},
                ]
            },
        )

        def _on_paused(event: dict) -> None:
            try:
                cdp.send(
                    "Fetch.failRequest",
                    {"requestId": event["requestId"], "errorReason": "BlockedByClient"},
                )
            except Exception:
                pass

        cdp.on("Fetch.requestPaused", _on_paused)
    except Exception:
        pass


def launch_with_proxy_guard(
    playwright: Playwright,
    proxy_server: str = "http://127.0.0.1:3128",
    proxy_password: str = "x",
    user_data_dir: str = "./cache/pw-profile",
    asset_cache_dir: str = "./cache/browser_assets",
    session_id: str = "domain-session-01",
    pool: str = "residential",
    country: str | None = None,
    clean_tier: str = "standard",
    timezone_id: str = "America/New_York",
    locale: str = "en-US",
    headless: bool = True,
    enable_cdp_media_guard: bool = True,
    enable_page_route_blocking: bool = False,
    enable_local_asset_cache: bool = False,
) -> BrowserContext:
    proxy_username = _build_proxy_username(pool, session_id, country, clean_tier)

    context = playwright.chromium.launch_persistent_context(
        user_data_dir=user_data_dir,
        headless=headless,
        timezone_id=timezone_id,
        locale=locale,
        proxy={"server": proxy_server, "username": proxy_username, "password": proxy_password},
        args=[
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-default-apps",
            "--no-default-browser-check",
            "--disable-sync",
            "--autoplay-policy=document-user-activation-required",
            "--disable-features=SpeculationRulesPrefetchProxy,Prerender2",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--enforce-webrtc-ip-permission-check",
        ],
    )

    if enable_cdp_media_guard:
        context.add_init_script(MEDIA_AUTOPLAY_KILL_INIT_SCRIPT)
        for p in context.pages:
            _attach_cdp_media_guard(p)
        context.on("page", _attach_cdp_media_guard)

    if enable_page_route_blocking or enable_local_asset_cache:
        _attach_fallback_route_blocker(
            context,
            block_bloat=enable_page_route_blocking,
            asset_cache_dir=asset_cache_dir if enable_local_asset_cache else None,
        )
    return context


def _attach_fallback_route_blocker(
    context: BrowserContext, block_bloat: bool = True, asset_cache_dir: str | None = None
) -> None:
    cache_root = Path(asset_cache_dir) if asset_cache_dir else None
    if cache_root:
        cache_root.mkdir(parents=True, exist_ok=True)
    fulfilled_ids: set[int] = set()

    def handle_route(route):
        req = route.request
        lower_url = req.url.lower()
        clean_url = lower_url.split("?")[0]
        host = (urlparse(req.url).hostname or "").lower()

        if any(host == d or host.endswith("." + d) for d in NEVER_CACHE_DOMAINS):
            route.continue_()
            return
        if block_bloat:
            if SERVICE_WORKER_PATH_RE.search(lower_url):
                fulfilled_ids.add(id(req))
                route.fulfill(
                    status=200,
                    headers={
                        "content-type": "application/javascript",
                        "service-worker-allowed": "/",
                        "cache-control": "no-store",
                    },
                    body=SERVICE_WORKER_NOOP_STUB,
                )
                return
            if any(host == d or host.endswith("." + d) for d in FALLBACK_STUB_SCRIPTS):
                fulfilled_ids.add(id(req))
                route.fulfill(status=200, content_type="application/javascript", body="window.dataLayer=window.dataLayer||[];window.gtag=function(){};")
                return
            if (
                req.resource_type in ("media", "font")
                or clean_url.endswith(FALLBACK_BLOCKED_EXTENSIONS)
                or any(("scontent" in host) if d == "scontent" else (host == d or host.endswith("." + d)) for d in FALLBACK_BLOCKED_DOMAINS)
            ):
                route.abort("blockedbyclient")
                return
        if cache_root and req.method == "GET" and _is_cacheable_asset_url(host, clean_url):
            raw_req_hdrs = req.all_headers() if hasattr(req, "all_headers") else req.headers
            has_auth = any(k.lower() == "authorization" and v for k, v in raw_req_hdrs.items())
            has_cookie = any(k.lower() == "cookie" and v for k, v in raw_req_hdrs.items())
            if has_auth or (has_cookie and not IMMUTABLE_BUNDLE_RE.search(clean_url)):
                route.continue_()
                return
            key = hashlib.sha256(req.url.encode("utf-8")).hexdigest()
            cache_file = cache_root / f"{key}.bin"
            meta_file = cache_root / f"{key}.meta.json"
            ctype = _guess_content_type(clean_url)
            try:
                if meta_file.exists() and cache_file.exists():
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    if float(meta.get("expiresAtMs", 0)) > time.time() * 1000:
                        raw = cache_file.read_bytes()
                        if raw:
                            fulfilled_ids.add(id(req))
                            route.fulfill(status=200, headers=meta.get("headers") or {"content-type": ctype}, body=raw)
                            return
            except Exception:
                pass
        route.continue_()

    def _capture_native_response(resp):
        if not cache_root or resp.status != 200:
            return
        try:
            req = resp.request
            if id(req) in fulfilled_ids:
                fulfilled_ids.discard(id(req))
                return
            if req.method != "GET":
                return
            clean_url = resp.url.lower().split("?")[0]
            host = (urlparse(resp.url).hostname or "").lower()
            if any(host == d or host.endswith("." + d) for d in NEVER_CACHE_DOMAINS):
                return
            if not _is_cacheable_asset_url(host, clean_url):
                return
            raw_req_hdrs = req.all_headers() if hasattr(req, "all_headers") else req.headers
            has_auth = any(k.lower() == "authorization" and v for k, v in raw_req_hdrs.items())
            has_cookie = any(k.lower() == "cookie" and v for k, v in raw_req_hdrs.items())
            if has_auth or (has_cookie and not IMMUTABLE_BUNDLE_RE.search(clean_url)):
                return
            raw_resp_hdrs = resp.all_headers() if hasattr(resp, "all_headers") else resp.headers
            hdrs = {k.lower(): v for k, v in raw_resp_hdrs.items()}
            ttl_secs = _parse_freshness_secs(hdrs)
            if ttl_secs <= 0:
                return
            raw = resp.body()
            if not (0 < len(raw) <= 4 * 1024 * 1024):
                return
            key = hashlib.sha256(resp.url.encode("utf-8")).hexdigest()
            cache_file = cache_root / f"{key}.bin"
            meta_file = cache_root / f"{key}.meta.json"
            safe_hdrs = {h: hdrs[h] for h in SAFE_REPLAY_HEADERS if h in hdrs}
            safe_hdrs.setdefault("content-type", _guess_content_type(clean_url))
            suffix = f".{os.getpid()}.{int(time.time() * 1000)}.tmp"
            tmp_bin = cache_root / f"{key}.bin{suffix}"
            tmp_meta = cache_root / f"{key}.meta.json{suffix}"
            tmp_bin.write_bytes(raw)
            os.replace(tmp_bin, cache_file)
            tmp_meta.write_text(json.dumps({"expiresAtMs": (time.time() + ttl_secs) * 1000, "headers": safe_hdrs}), encoding="utf-8")
            os.replace(tmp_meta, meta_file)
        except Exception:
            pass

    if block_bloat:
        blocked_hosts_re = "|".join(re.escape(d) for d in (*FALLBACK_BLOCKED_DOMAINS, *FALLBACK_STUB_SCRIPTS))
        route_pattern = re.compile(
            rf"^https?://(?:[^/?#]*(?:{blocked_hosts_re})[^/?#]*|[^/?#]+/[^?#]*(?:\.(?:js|mjs|css|wasm|svg|png|jpe?g|webp|ico|mp4|webm|m3u8|mpd|m4s|ts|ogg|flac|wav|woff2?|ttf|lottie|riv|map)|/(?:sw|service-worker|workbox-(?!window\b)[^/?#]+|ngsw-worker|firebase-messaging-sw)\.js))(?:\?[^#]*)?$",
            re.IGNORECASE,
        )
    else:
        route_pattern = re.compile(r"^https?://[^/?#]+/[^?#]*\.(?:js|mjs|css|wasm|svg|png|jpe?g|webp|ico)(?:\?[^#]*)?$", re.IGNORECASE)
    context.route(route_pattern, handle_route)
    if cache_root:
        context.on("response", _capture_native_response)
"#
    .to_string()
}
