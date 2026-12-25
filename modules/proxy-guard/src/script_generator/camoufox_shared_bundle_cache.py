"""
Shared Cross-Worker Dual-Tier Bundle Cache, Service Worker No-Op Stub & Selective Image Guard
for Camoufox / Playwright (`proxy-guard` v1.62+ client interceptor module).

Key Architecture Guarantees:
1. Zero Global Route (`context.route("**/*")` is NEVER registered):
   - Uses narrow compiled regex routes matching ONLY static bundle extensions
     (`.js`, `.mjs`, `.css`, `.wasm`, `.svg`, `.ico`), decorative raster images,
     and explicitly opted-in public lookup endpoints (`orgsearch.sheerid.net`).
   - HTML document navigations, XHR/Fetch verification POST/GET calls, OAuth token
     exchanges, and anti-bot challenges bypass Playwright routing completely.
2. Dual-Tier RFC-9111 Cache (Defeating Playwright's Firefox/Chromium HTTP Cache Disablement):
   - Playwright's `context.route()` disables the browser's built-in HTTP cache in both
     Firefox/Juggler (Playwright Issue #30000) and Chromium (Playwright Issue #22865).
   - Tier 1 (`SharedAssetDiskStore`, Cross-Worker RAM + Sharded Disk): Shares public static
     bundles across all ephemeral workers—including same-origin hashed/public bundles where
     the browser attached ambient first-party `Cookie` headers—ONLY when response headers
     strictly prove public/immutable safety (`public` or `immutable`, or content-hashed path
     with explicit `max-age >= 3600`, zero `private`/`no-store`/`no-cache`/`Set-Cookie`, and
     no `Vary: Cookie` or `Vary: *`). Also supports `304 Not Modified` TTL renewal via `ETag`.
   - Tier 2 (`EphemeralContextAssetCache`, Per-`BrowserContext` Bounded RAM): Isolated
     in-memory cache for a single browser session that caches `Cache-Control: private` or
     unhashed same-origin static bundles across multi-step navigations within the same tab/context,
     never sharing private entries across workers or accounts.
3. Anti-Bot-Safe Service Worker No-Op Stub (`0` Workbox Precache Bytes):
   - Keeps `navigator.serviceWorker` intact in the DOM (passing Cloudflare/DataDome Web API
     checks) while fulfilling Service Worker script registrations (`Service-Worker: script`,
     `Sec-Fetch-Dest: serviceworker`, `/sw.js`, `/service-worker.js`, `/workbox-*.js`, etc.)
     with a minimal valid 117-byte lifecycle script (`skipWaiting` + `clients.claim`), stopping
     3–12 MB background Workbox precache storms at `0` RESI bytes.
4. 100% Native Browser TLS & HTTP/2 Fingerprint (`route.fetch()` is NEVER used):
   - On a cache MISS, requests flow through argument-free `route.continue_()` so Camoufox's
     C++ Firefox/NSS stack performs the real TLS 1.3 handshake and HTTP/2 framing.
5. Hard Exclusion for All CAPTCHA, Challenge & Anti-Fraud Domains:
   - Never intercepts, blocks, stubs, or caches LexisNexis ThreatMetrix (`*.online-metrix.net`),
     Cloudflare Turnstile (`challenges.cloudflare.com`, `/cdn-cgi/`), hCaptcha, reCAPTCHA,
     Arkose/FunCaptcha, DataDome, PerimeterX, or MFA/QR image endpoints.
"""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from dataclasses import dataclass, field
import email.utils
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import threading
import time
from typing import Any, Dict, Iterable, Literal, Optional, Sequence, Tuple
import urllib.error
import urllib.request
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# Valid 1x1 transparent payloads (CRC-verified) so decorative <img> elements fire `onload` cleanly at 0 proxy bytes.
TRANSPARENT_1X1_PNG: bytes = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII="
)
TRANSPARENT_1X1_GIF: bytes = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04"
    b"\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
)
EMPTY_SVG_BYTES: bytes = (
    b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1" viewBox="0 0 1 1"/>'
)

# Minimal valid Service Worker lifecycle script: resolves `navigator.serviceWorker.register()`
# and `navigator.serviceWorker.ready` immediately while downloading 0 precache chunks over RESI.
SERVICE_WORKER_NOOP_STUB_JS: bytes = (
    b"self.addEventListener('install',()=>self.skipWaiting());"
    b"self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));"
)

# Hardened Firefox / Camoufox `about:config` preferences silencing background Mozilla/SafeBrowsing,
# OCSP responder noise, HTTP/3 QUIC race packets, media preloading, and speculative preconnects
# while keeping WebGL/Canvas/Audio/WebRTC/ServiceWorker stealth APIs intact.
CAMOUFOX_RADIO_SILENCE_PREFS: Dict[str, Any] = {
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
    "network.http.http3.enable": False,
    "network.http.http2.coalesce-hostnames": False,
    "network.dns.echconfig.enabled": False,
    "network.dns.http3_echconfig.enabled": False,
    "network.dns.use_https_rr_as_altsvc": False,
    "security.tls.ech.disable_grease_on_fallback": True,
    "security.tls.ech.grease_http3": False,
    "security.tls.ech.grease_probability": 0,
    "network.trr.mode": 5,
    "network.proxy.socks_remote_dns": True,
    "network.prefetch-next": False,
    "network.dns.disablePrefetch": True,
    "network.dns.disablePrefetchFromHTTPS": True,
    "network.predictor.enabled": False,
    "network.predictor.enable-prefetch": False,
    "network.http.speculative-parallel-limit": 0,
    "browser.urlbar.speculativeConnect.enabled": False,
    "browser.places.speculativeConnect.enabled": False,
    "browser.discovery.enabled": False,
    "browser.region.network.url": "",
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
    "extensions.blocklist.enabled": False,
    "services.settings.poll_interval": 31536000,
    "services.settings.server": "",
    "browser.ping-centre.telemetry": False,
    "security.OCSP.enabled": 0,
    "browser.newtabpage.activity-stream.feeds.telemetry": False,
    "browser.newtabpage.activity-stream.telemetry": False,
    "browser.newtabpage.activity-stream.feeds.section.topstories": False,
    "browser.newtabpage.activity-stream.showSponsored": False,
    "browser.newtabpage.activity-stream.showSponsoredTopSites": False,
    "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False,
    # R4-2: Prevent WebRTC/UDP proxy leaks and background window JS occlusion freezes
    "media.peerconnection.ice.proxy_only_if_behind_proxy": True,
    "media.peerconnection.ice.no_host": True,
    "widget.windows.window_occlusion_tracking.enabled": False,
}

MEDIA_AUTOPLAY_GUARD_INIT_SCRIPT: str = """
(() => {
  try {
    if (typeof HTMLMediaElement !== 'undefined') {
      HTMLMediaElement.prototype.play = function() {
        this.pause();
        this.removeAttribute('src');
        return Promise.reject(new DOMException('Blocked by Media Saver', 'NotAllowedError'));
      };
    }
    if (typeof MediaSource !== 'undefined') {
      MediaSource.isTypeSupported = () => false;
    }
  } catch (_) {}
})();
"""

# Strict never-intercept / never-cache / never-block domains (CAPTCHA, anti-fraud, auth, IP checks).
PROTECTED_ANTI_BOT_AND_CAPTCHA_DOMAINS: Tuple[str, ...] = (
    "online-metrix.net",           # LexisNexis ThreatMetrix device risk scoring
    "challenges.cloudflare.com",   # Cloudflare Turnstile / Managed Challenge
    "hcaptcha.com",                # hCaptcha challenges & assets
    "recaptcha.net",               # Google reCAPTCHA enterprise/global
    "arkoselabs.com",              # Arkose Labs / FunCaptcha
    "funcaptcha.com",
    "captcha-delivery.com",        # DataDome challenge
    "datadome.co",
    "px-cloud.net",                # PerimeterX / HUMAN Security
    "perimeterx.net",
    "px-cdn.net",
    "kasada.io",
    "fpjs.io",                     # FingerprintJS Pro
    "fptls.com",
    "sift.com",
    "siftscience.com",
    "signifyd.com",
    "kount.com",
    "iovation.com",
    "m.stripe.com",                # Stripe fraud telemetry
    "m.stripe.network",
    "api.stripe.com",
    "services.sheerid.com",        # SheerID core verification state/API
    "dt.sheerid.com",
    "accounts.google.com",
    "duosecurity.com",             # Duo 2FA QR / push prompts
    "api.ipify.org",
    "ipinfo.io",
    "ip-api.com",
)

# Paths that must NEVER be cached, stubbed, or image-replaced (CAPTCHA images, QR codes, MFA, Cloudflare).
PROTECTED_URL_SUBSTRINGS: Tuple[str, ...] = (
    "/cdn-cgi/",
    "/recaptcha/",
    "/turnstile/",
    "/hcaptcha",
    "/captcha",
    "/challenge",
    "/arkose",
    "/funcaptcha",
    "/fp/clear.png",
    "/fp/tags.js",
    "/fp/check",
    "qrcode",
    "/qr/",
    "/qr?",
    "totp",
    "webauthn",
)

# Sensitive path tokens disqualified from static bundle caching even if ending in `.js` / `.css`.
SENSITIVE_BUNDLE_PATH_KEYWORDS: Tuple[str, ...] = (
    "/api/",
    "/graphql",
    "/oauth",
    "/auth/",
    "/login",
    "/signin",
    "/signup",
    "/token",
    "/session",
    "/verify",
    "/callback",
    "/webhook",
)

# Domains whose static `.js`, `.mjs`, `.css`, `.wasm`, `.svg`, `.ico` bundles are safe to cache
# across ephemeral workers (provided response headers pass strict public-static validation).
DEFAULT_CACHEABLE_BUNDLE_DOMAINS: Tuple[str, ...] = (
    "my.sheerid.com",
    "content.sheerid.com",
    "assets-resources.sheerid.com",
    "muse.ai",
    "auth.muse.ai",
    "auth.meta.com",
    "accountscenter.meta.com",
    "gstatic.com",
    "ssl.gstatic.com",
    "cdn.jsdelivr.net",
    "fastly.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    "esm.sh",
    "cdn.shopify.com",
    "js.stripe.com",
    "static.xx.fbcdn.net",
    "aadcdn.msftauth.net",
    "aadcdn.msauth.net",
    "logincdn.msftauth.net",
    "oktacdn.com",
    "ajax.googleapis.com",
    "ajax.aspnetcdn.com",
    "code.jquery.com",
    "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com",
    "use.fontawesome.com",
    "ka-f.fontawesome.com",
    "gcore.jsdelivr.net",
    "cdn.skypack.dev",
    "ga.jspm.io",
    "cdn.oaistatic.com",
    "assets.vercel.com",
    "static.cdninstagram.com",
    "abs.twimg.com",
    "pbs.twimg.com",
    "www.redditstatic.com",
    "static.licdn.com",
    "ttwstatic.com",
    "dlcdnimgs.asus.com",
)

# Framework-managed immutable static asset prefixes (route-named UI chunks inside these
# folders, e.g. `/_next/static/chunks/app/(auth)/login/page-7a8b9c.js`, are static bundles).
FRAMEWORK_IMMUTABLE_STATIC_PREFIXES: Tuple[str, ...] = (
    "/_next/static/",
    "/_app/immutable/",
    "/_nuxt/",
    "/_astro/",
    "/rsrc.php/",
)

# Content-hashed immutable bundle path signatures (Next.js, SvelteKit, Vite, Webpack, Meta rsrc).
IMMUTABLE_BUNDLE_PATH_RE: re.Pattern[str] = re.compile(
    r"(?:/_next/static/|/_app/immutable/|/_nuxt/|/_astro/|/rsrc\.php/|"
    r"[._-](?=[0-9a-z_-]*\d)[0-9a-z_-]{8,32}\.(?:chunk\.)?(?:js|mjs|css|wasm)$)",
    re.IGNORECASE,
)

# Service Worker registration entrypoint filenames (matched in addition to W3C `Service-Worker: script` header).
SERVICE_WORKER_PATH_RE: re.Pattern[str] = re.compile(
    r"/(?:sw|service-worker|pwa-sw|ngsw-worker|firebase-messaging-sw|"
    r"onesignalsdk(?:updater)?worker|workbox-[0-9a-f._-]+)\.js$",
    re.IGNORECASE,
)

# Public read-only JSON catalog endpoints (cached ONLY when request carries no Cookie/Authorization).
DEFAULT_PUBLIC_JSON_CACHE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"^https://orgsearch\.sheerid\.net/rest/v2/organization(?:\?|$)", re.IGNORECASE),
)

# Tracking query keys stripped when computing canonical cache keys so campaign tags don't cause misses.
STRIPPED_TRACKING_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "utm_id",
        "fbclid",
        "gclid",
        "dclid",
        "msclkid",
        "ttclid",
        "_hsenc",
        "_hsmi",
        "mc_cid",
        "mc_eid",
    }
)

STATIC_BUNDLE_EXTENSIONS: Tuple[str, ...] = (".js", ".mjs", ".css", ".wasm", ".svg", ".ico")
RASTER_IMAGE_EXTENSIONS: Tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".avif",
    ".bmp",
)
ALLOWED_STATIC_CONTENT_TYPES: Tuple[str, ...] = (
    "javascript",
    "ecmascript",
    "text/css",
    "application/wasm",
    "image/svg+xml",
    "image/x-icon",
    "image/vnd.microsoft.icon",
)
SAFE_REPLAY_HEADERS: Tuple[str, ...] = (
    "content-type",
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "timing-allow-origin",
    "cache-control",
    "etag",
    "last-modified",
)

# Narrow route regexes — NEVER matches HTML documents, XHR/Fetch APIs, or extensionless endpoints!
SCOPED_STATIC_AND_IMAGE_ROUTE_RE: re.Pattern[str] = re.compile(
    r"^https?://[^/?#]+/[^?#]*\.(?:js|mjs|css|wasm|svg|ico|png|jpe?g|webp|gif|avif|bmp)(?:\?[^#]*)?$",
    re.IGNORECASE,
)
SCOPED_ORGSEARCH_ROUTE_RE: re.Pattern[str] = re.compile(
    r"^https://orgsearch\.sheerid\.net/rest/v2/organization(?:\?.*)?$",
    re.IGNORECASE,
)
SCOPED_MEDIA_FONT_BLOCK_RE: re.Pattern[str] = re.compile(
    r"^https?://[^/?#]+/[^?#]*\.(?:mp4|webm|m3u8|mpd|m4s|m4v|mkv|mov|avi|flv|mp3|wav|aac|flac|ogg|lottie|riv|woff2?|ttf|otf|eot|(?:js|mjs|css)\.map)(?:\?[^#]*)?$",
    re.IGNORECASE,
)
SCOPED_RSC_PREFETCH_ROUTE_RE: re.Pattern[str] = re.compile(
    r"^https?://[^/?#]+/[^?#]*\?(?:[^#&]*&)*_rsc=[^#]*$",
    re.IGNORECASE,
)
HEAVY_BLOAT_SUBRESOURCE_SUFFIXES: Tuple[str, ...] = (
    ".lottie",
    ".riv",
    ".js.map",
    ".mjs.map",
    ".css.map",
    ".mp3",
    ".wav",
    ".aac",
    ".flac",
    ".ogg",
)


def _host_matches(host: str, domains: Iterable[str]) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    for d in domains:
        dl = d.strip().lower().rstrip(".")
        if dl and (h == dl or h.endswith("." + dl)):
            return True
    return False


def _has_sensitive_bundle_path(clean_path_lower: str) -> bool:
    if any(pref in clean_path_lower for pref in FRAMEWORK_IMMUTABLE_STATIC_PREFIXES):
        return False
    return any(kw in clean_path_lower for kw in SENSITIVE_BUNDLE_PATH_KEYWORDS)


def canonicalize_cache_url(raw_url: str) -> str:
    """Normalizes URL for deterministic cross-worker cache hashing while preserving version queries."""
    parts = urlsplit(raw_url.strip())
    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    if scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]
    elif scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    kept_params = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in STRIPPED_TRACKING_QUERY_KEYS
    ]
    clean_query = urlencode(kept_params, doseq=True)
    return urlunsplit((scheme, netloc, parts.path, clean_query, ""))


def guess_content_type(clean_path: str) -> str:
    low = clean_path.lower()
    if low.endswith(".css"):
        return "text/css; charset=utf-8"
    if low.endswith(".wasm"):
        return "application/wasm"
    if low.endswith(".svg"):
        return "image/svg+xml"
    if low.endswith(".ico"):
        return "image/x-icon"
    if low.endswith(".png"):
        return "image/png"
    if low.endswith((".jpg", ".jpeg")):
        return "image/jpeg"
    if low.endswith(".webp"):
        return "image/webp"
    if low.endswith(".gif"):
        return "image/gif"
    if low.endswith(".json"):
        return "application/json; charset=utf-8"
    return "application/javascript; charset=utf-8"


def _parse_cc_directives(cc_lower: str) -> set[str]:
    return {
        seg.split("=", 1)[0].strip()
        for seg in cc_lower.split(",")
        if seg.strip()
    }


IMMUTABLE_MAX_TTL_SECS: int = 604_800  # 7 days for RFC 9111 `immutable` bundles


def parse_public_cache_ttl_secs(
    headers_lower: Dict[str, str],
    *,
    default_ttl_secs: int = 21_600,
    max_ttl_secs: int = 86_400,
) -> int:
    """Validates HTTP response headers for cross-worker public cache safety (0 = DO NOT CACHE)."""
    cc = headers_lower.get("cache-control", "").lower()
    pragma = headers_lower.get("pragma", "").lower()
    vary = headers_lower.get("vary", "").lower()
    directives = _parse_cc_directives(cc)

    if "set-cookie" in headers_lower:
        return 0
    if "no-cache" in pragma:
        return 0
    if directives & {"no-store", "no-cache", "private", "must-revalidate"}:
        return 0

    if vary:
        vary_tokens = [t.strip() for t in vary.split(",") if t.strip()]
        if any(t != "accept-encoding" for t in vary_tokens):
            return 0

    age_secs = 0
    raw_age = headers_lower.get("age", "").strip()
    if raw_age.isdigit():
        age_secs = int(raw_age)

    effective_cap = max(max_ttl_secs, IMMUTABLE_MAX_TTL_SECS) if "immutable" in directives else max_ttl_secs
    m_swr = re.search(r"(?:^|,)\s*stale-while-revalidate=(\d+)", cc)
    swr_bonus = min(int(m_swr.group(1)), max_ttl_secs) if m_swr else 0

    m_shared = re.search(r"(?:^|,)\s*s-maxage=(\d+)", cc)
    m_max = re.search(r"(?:^|,)\s*max-age=(\d+)", cc)
    if m_shared or m_max:
        lifetime = int((m_shared or m_max).group(1))
        remaining = lifetime - age_secs
        return min(remaining + swr_bonus, effective_cap) if remaining > 0 else 0

    if "expires" in headers_lower:
        try:
            exp_dt = email.utils.parsedate_to_datetime(headers_lower["expires"])
            ttl = int(exp_dt.timestamp() - time.time()) - age_secs
            return min(ttl + swr_bonus, effective_cap) if ttl > 0 else 0
        except Exception:
            return 0

    if default_ttl_secs <= 0:
        return 0
    remaining = default_ttl_secs - age_secs
    return min(remaining, effective_cap) if remaining > 0 else 0


def parse_cookie_safe_shared_ttl_secs(
    clean_path_lower: str,
    headers_lower: Dict[str, str],
    *,
    max_ttl_secs: int = 86_400,
) -> int:
    """
    Validates whether a static bundle fetched with ambient first-party `Cookie` headers is
    provably public & immutable under RFC 9111 so it can safely enter Cross-Worker Tier-1 cache:
    - Must pass `parse_public_cache_ttl_secs(..., default_ttl_secs=0)` (requires explicit positive
      `max-age`/`s-maxage` or `Expires`, zero `Set-Cookie`, zero `private`/`no-store`/`no-cache`,
      and zero `Vary: Cookie` / `Vary: *`).
    - AND either `Cache-Control` explicitly declares `public` / `immutable`, or the URL path carries
      a content-hashed bundle fingerprint (`/_next/static/`, `*.[0-9a-f]{8,}.js`) with TTL >= 3600s.
    """
    ttl = parse_public_cache_ttl_secs(
        headers_lower,
        default_ttl_secs=0,
        max_ttl_secs=max_ttl_secs,
    )
    if ttl <= 0:
        return 0
    directives = _parse_cc_directives(headers_lower.get("cache-control", "").lower())
    if directives & {"public", "immutable"}:
        return ttl
    if ttl >= 3_600 and IMMUTABLE_BUNDLE_PATH_RE.search(clean_path_lower) is not None:
        return ttl
    return 0


def _parse_vary_tokens(vary_header: str) -> set[str]:
    return {t.strip().lower() for t in vary_header.split(",") if t.strip()}


def _context_cache_key(canonical: str, req_hdrs: Dict[str, str], *, vary_cookie: bool) -> str:
    if not vary_cookie:
        return canonical
    cookie_val = req_hdrs.get("cookie", "")
    if not cookie_val:
        return canonical
    digest = hashlib.sha256(cookie_val.encode("utf-8", errors="ignore")).hexdigest()[:16]
    return f"{canonical}#ck={digest}"


def _mark_locally_fulfilled(fulfilled_ids: OrderedDict[int, None], req: Any) -> None:
    req_id = id(req)
    fulfilled_ids[req_id] = None
    fulfilled_ids.move_to_end(req_id)
    while len(fulfilled_ids) > 1024:
        fulfilled_ids.popitem(last=False)


def _consume_locally_fulfilled(fulfilled_ids: OrderedDict[int, None], req: Any) -> bool:
    return fulfilled_ids.pop(id(req), False) is None


def _lookup_ctx_cache(
    cfg: CachePolicyConfig,
    ctx_cache: EphemeralContextAssetCache,
    canonical: str,
    req_hdrs: Dict[str, str],
) -> Optional[CachedAssetRecord]:
    if not cfg.enable_per_context_cache:
        return None
    hit = ctx_cache.get(canonical)
    if hit is not None:
        return hit
    if req_hdrs.get("cookie"):
        return ctx_cache.get(_context_cache_key(canonical, req_hdrs, vary_cookie=True))
    return None


def _refresh_ctx_cache_304(
    ctx_cache: EphemeralContextAssetCache,
    canonical: str,
    req_hdrs: Dict[str, str],
    ttl_secs: int,
) -> bool:
    refreshed = ctx_cache.refresh_ttl(canonical, ttl_secs)
    if req_hdrs.get("cookie"):
        cookie_key = _context_cache_key(canonical, req_hdrs, vary_cookie=True)
        refreshed = ctx_cache.refresh_ttl(cookie_key, ttl_secs) or refreshed
    return refreshed


def parse_private_context_ttl_secs(
    headers_lower: Dict[str, str],
    *,
    default_ttl_secs: int = 1_800,
    max_ttl_secs: int = 21_600,
) -> int:
    """
    Validates HTTP response headers for Tier-2 Per-Context RAM cache (single `BrowserContext` only).
    Allows `Cache-Control: private` and `Vary: Cookie` (cookie-digest scoped) within the same
    browser session while honoring `no-store`, `no-cache`, `Set-Cookie`, and rejecting unsafe `Vary`
    dimensions (`*`, `origin`, `authorization`, etc.).
    """
    cc = headers_lower.get("cache-control", "").lower()
    pragma = headers_lower.get("pragma", "").lower()
    vary_tokens = _parse_vary_tokens(headers_lower.get("vary", ""))
    directives = _parse_cc_directives(cc)

    if "set-cookie" in headers_lower or "no-cache" in pragma:
        return 0
    if directives & {"no-store", "no-cache"}:
        return 0
    if vary_tokens - {"accept-encoding", "cookie"}:
        return 0

    m_max = re.search(r"(?:^|,)\s*max-age=(\d+)", cc)
    if m_max:
        secs = int(m_max.group(1))
        return min(secs, max_ttl_secs) if secs > 0 else 0
    return min(default_ttl_secs, max_ttl_secs) if default_ttl_secs > 0 else 0


@dataclass
class SessionBandwidthStats:
    """Per-worker session counters compatible with Proxy Guard `/api/v1/proxies/report`."""

    session_id: str
    cache_hits: int = 0
    context_cache_hits: int = 0
    cache_misses: int = 0
    cache_bytes_saved: int = 0
    etag_revalidations: int = 0
    sw_stubbed_count: int = 0
    sw_bytes_saved: int = 0
    images_placeholder_count: int = 0
    images_placeholder_bytes_saved: int = 0
    media_font_blocked_count: int = 0
    media_font_bytes_saved: int = 0
    rsc_prefetch_blocked_count: int = 0
    rsc_prefetch_bytes_saved: int = 0

    @property
    def total_cache_hits(self) -> int:
        return self.cache_hits + self.context_cache_hits

    @property
    def total_blocked_requests(self) -> int:
        return (
            self.images_placeholder_count
            + self.media_font_blocked_count
            + self.sw_stubbed_count
            + self.rsc_prefetch_blocked_count
        )

    @property
    def total_bytes_saved(self) -> int:
        return (
            self.cache_bytes_saved
            + self.sw_bytes_saved
            + self.images_placeholder_bytes_saved
            + self.media_font_bytes_saved
            + self.rsc_prefetch_bytes_saved
        )

    def to_proxy_guard_report_payload(
        self,
        proxy_id: str,
        *,
        success: bool = True,
        via_interceptor: bool = True,
        latency_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Builds a deduplication-safe report payload for `POST /api/v1/proxies/report`."""
        payload: Dict[str, Any] = {
            "id": proxy_id,
            "session_id": self.session_id,
            "success": success,
            "via_interceptor": via_interceptor,
            "cache_hits": self.total_cache_hits,
            "cache_bytes_saved": self.cache_bytes_saved,
            "requests_blocked": self.total_blocked_requests,
            "bytes_saved": self.total_bytes_saved,
        }
        if latency_ms is not None:
            payload["latency_ms"] = max(0, int(latency_ms))
        return payload


@dataclass
class CachePolicyConfig:
    """Configuration for Dual-Tier bundle caching, Service Worker stubbing, and image guards."""

    cache_dir: Path = field(default_factory=lambda: Path("./cache/shared_bundles"))
    max_disk_mb: int = 512
    max_ram_mb: int = 64
    max_context_ram_mb: int = 32
    max_single_asset_bytes: int = 6 * 1024 * 1024
    default_ttl_secs: int = 21_600
    context_default_ttl_secs: int = 1_800
    max_ttl_secs: int = 86_400
    cache_all_third_party_static_bundles: bool = False
    allow_cookie_immutable_shared_bundles: bool = True
    enable_per_context_cache: bool = True
    stub_service_workers: bool = True
    extra_cacheable_domains: Tuple[str, ...] = ()
    extra_protected_domains: Tuple[str, ...] = ()
    block_decorative_images: bool = True
    image_block_mode: Literal["placeholder_1x1", "abort"] = "placeholder_1x1"
    estimated_saved_bytes_per_image: int = 45_000
    estimated_saved_bytes_per_media_font: int = 120_000
    estimated_saved_bytes_per_sw_precache: int = 650_000
    estimated_saved_bytes_per_rsc_prefetch: int = 18_000
    block_media_and_fonts: bool = True
    block_nextjs_rsc_prefetch: bool = True
    inject_autoplay_kill_script: bool = True


@dataclass
class CachedAssetRecord:
    body: bytes
    headers: Dict[str, str]
    expires_at_ms: float


class EphemeralContextAssetCache:
    """
    Tier-2 Per-`BrowserContext` bounded RAM LRU cache.
    Restores intra-session HTTP caching for `Cache-Control: private` or unhashed same-origin
    static bundles without ever sharing entries across distinct browser contexts or accounts.
    """

    def __init__(
        self,
        *,
        max_ram_mb: int = 32,
        max_single_asset_bytes: int = 6 * 1024 * 1024,
    ) -> None:
        self.max_ram_bytes = max(2, int(max_ram_mb)) * 1024 * 1024
        self.max_single_asset_bytes = max(65_536, int(max_single_asset_bytes))
        self._lock = threading.RLock()
        self._lru: "OrderedDict[str, CachedAssetRecord]" = OrderedDict()
        self._ram_bytes = 0

    def get(self, canonical_url: str) -> Optional[CachedAssetRecord]:
        now_ms = time.time() * 1000.0
        with self._lock:
            rec = self._lru.get(canonical_url)
            if rec is None:
                return None
            if rec.expires_at_ms > now_ms:
                self._lru.move_to_end(canonical_url)
                return rec
            self._ram_bytes -= len(rec.body)
            self._lru.pop(canonical_url, None)
            return None

    def put(
        self,
        canonical_url: str,
        body: bytes,
        headers: Dict[str, str],
        ttl_secs: int,
        *,
        expires_at_ms: Optional[float] = None,
    ) -> bool:
        size = len(body)
        if not body or ttl_secs <= 0 or size > self.max_single_asset_bytes or size > self.max_ram_bytes // 2:
            return False
        now_ms = time.time() * 1000.0
        target_exp = expires_at_ms if expires_at_ms is not None else now_ms + (ttl_secs * 1000.0)
        if target_exp <= now_ms:
            return False
        safe_headers = {
            h: headers[h]
            for h in SAFE_REPLAY_HEADERS
            if h in headers and "\r" not in headers[h] and "\n" not in headers[h]
        }
        rec = CachedAssetRecord(body=body, headers=safe_headers, expires_at_ms=target_exp)
        with self._lock:
            old = self._lru.pop(canonical_url, None)
            if old is not None:
                self._ram_bytes -= len(old.body)
            while self._lru and (self._ram_bytes + size > self.max_ram_bytes):
                _, evicted = self._lru.popitem(last=False)
                self._ram_bytes -= len(evicted.body)
            self._lru[canonical_url] = rec
            self._ram_bytes += size
        return True

    def refresh_ttl(self, canonical_url: str, ttl_secs: int) -> bool:
        if ttl_secs <= 0:
            return False
        new_exp = (time.time() + ttl_secs) * 1000.0
        with self._lock:
            rec = self._lru.get(canonical_url)
            if rec is None:
                return False
            rec.expires_at_ms = max(rec.expires_at_ms, new_exp)
            self._lru.move_to_end(canonical_url)
            return True

    def clear(self) -> None:
        with self._lock:
            self._lru.clear()
            self._ram_bytes = 0


class SharedAssetDiskStore:
    """
    Tier-1 Multi-process & multi-thread safe 2-tier (RAM LRU + sharded POSIX/NTFS disk) asset store.
    Share one instance across threads in a process, or point multiple workers at the same `cache_dir`.
    """

    def __init__(
        self,
        cache_dir: Path | str,
        *,
        max_disk_mb: int = 512,
        max_ram_mb: int = 64,
        max_single_asset_bytes: int = 6 * 1024 * 1024,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.max_disk_bytes = max(16, int(max_disk_mb)) * 1024 * 1024
        self.max_ram_bytes = max(4, int(max_ram_mb)) * 1024 * 1024
        self.max_single_asset_bytes = max(65_536, int(max_single_asset_bytes))

        self._lock = threading.RLock()
        self._ram_lru: "OrderedDict[str, CachedAssetRecord]" = OrderedDict()
        self._ram_bytes = 0
        self._writes_since_prune = 0

    @staticmethod
    def key_for_url(canonical_url: str) -> str:
        return hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()

    def _record_path_for_key(self, key: str) -> Path:
        shard = self.cache_dir / key[:2]
        return shard / f"{key}.cache"

    def get_ram(self, canonical_url: str) -> Optional[CachedAssetRecord]:
        """Fast lock-only RAM LRU lookup (never touches disk; safe on async event loops)."""
        key = self.key_for_url(canonical_url)
        now_ms = time.time() * 1000.0
        with self._lock:
            rec = self._ram_lru.get(key)
            if rec is not None:
                if rec.expires_at_ms > now_ms:
                    self._ram_lru.move_to_end(key)
                    return rec
                self._ram_bytes -= len(rec.body)
                self._ram_lru.pop(key, None)
        return None

    def _read_disk_record(self, key: str, *, allow_expired: bool = False) -> Optional[CachedAssetRecord]:
        rec_path = self._record_path_for_key(key)
        if not rec_path.is_file():
            return None
        now_ms = time.time() * 1000.0
        try:
            blob = rec_path.read_bytes()
            if len(blob) < 4:
                return None
            meta_len = struct.unpack(">I", blob[:4])[0]
            if meta_len == 0 or 4 + meta_len >= len(blob):
                return None
            meta = json.loads(blob[4 : 4 + meta_len].decode("utf-8"))
            expires_at_ms = float(meta.get("expiresAtMs", 0))
            if not allow_expired and expires_at_ms <= now_ms:
                return None
            body = blob[4 + meta_len :]
            if not body or len(body) > self.max_single_asset_bytes:
                return None
            raw_hdrs = meta.get("headers") or {}
            headers = {str(k).lower(): str(v) for k, v in raw_hdrs.items() if k and v}
            return CachedAssetRecord(body=body, headers=headers, expires_at_ms=expires_at_ms)
        except (OSError, ValueError, TypeError, struct.error):
            return None

    def get(self, canonical_url: str) -> Optional[CachedAssetRecord]:
        rec = self.get_ram(canonical_url)
        if rec is not None:
            return rec
        key = self.key_for_url(canonical_url)
        record = self._read_disk_record(key, allow_expired=False)
        if record is not None:
            self._put_ram(key, record)
        return record

    def refresh_ttl(
        self,
        canonical_url: str,
        ttl_secs: int,
        resp_headers_lower: Optional[Dict[str, str]] = None,
    ) -> bool:
        """
        Renews TTL in-place on `304 Not Modified` (matching `ETag` if provided) without
        needing to re-download or re-read the response body over the residential proxy.
        """
        if ttl_secs <= 0:
            return False
        key = self.key_for_url(canonical_url)
        existing: Optional[CachedAssetRecord] = None
        with self._lock:
            existing = self._ram_lru.get(key)
        if existing is None:
            existing = self._read_disk_record(key, allow_expired=True)
        if existing is None:
            return False

        resp_etag = (resp_headers_lower or {}).get("etag", "").strip()
        cached_etag = existing.headers.get("etag", "").strip()
        if resp_etag and cached_etag and resp_etag != cached_etag:
            return False

        merged_headers = dict(existing.headers)
        if resp_headers_lower:
            for h in SAFE_REPLAY_HEADERS:
                val = resp_headers_lower.get(h)
                if val and "\r" not in val and "\n" not in val:
                    merged_headers[h] = val
        new_exp = (time.time() + ttl_secs) * 1000.0
        return self.put(
            canonical_url,
            existing.body,
            merged_headers,
            ttl_secs,
            expires_at_ms=new_exp,
        )

    def put(
        self,
        canonical_url: str,
        body: bytes,
        headers: Dict[str, str],
        ttl_secs: int,
        *,
        expires_at_ms: Optional[float] = None,
    ) -> bool:
        if not body or ttl_secs <= 0 or len(body) > self.max_single_asset_bytes:
            return False

        now_ms = time.time() * 1000.0
        target_expires_ms = (
            expires_at_ms if expires_at_ms is not None else now_ms + (ttl_secs * 1000.0)
        )
        if target_expires_ms <= now_ms:
            return False

        key = self.key_for_url(canonical_url)
        safe_headers = {
            h: headers[h]
            for h in SAFE_REPLAY_HEADERS
            if h in headers and "\r" not in headers[h] and "\n" not in headers[h]
        }
        record = CachedAssetRecord(
            body=body,
            headers=safe_headers,
            expires_at_ms=target_expires_ms,
        )
        self._put_ram(key, record)

        rec_path = self._record_path_for_key(key)
        rec_path.parent.mkdir(parents=True, exist_ok=True)
        unique_tmp = f".{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
        tmp_path = rec_path.with_name(rec_path.name + unique_tmp)

        try:
            meta_bytes = json.dumps(
                {
                    "url": canonical_url,
                    "expiresAtMs": target_expires_ms,
                    "sizeBytes": len(body),
                    "headers": safe_headers,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            tmp_path.write_bytes(struct.pack(">I", len(meta_bytes)) + meta_bytes + body)
            os.replace(tmp_path, rec_path)
        except OSError:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return False

        with self._lock:
            self._writes_since_prune += 1
            should_prune = self._writes_since_prune >= 64
            if should_prune:
                self._writes_since_prune = 0
        if should_prune:
            self.prune_disk_if_needed()
        return True

    def _put_ram(self, key: str, record: CachedAssetRecord) -> None:
        size = len(record.body)
        if size > self.max_ram_bytes // 2:
            return
        with self._lock:
            old = self._ram_lru.pop(key, None)
            if old is not None:
                self._ram_bytes -= len(old.body)
            while self._ram_lru and (self._ram_bytes + size > self.max_ram_bytes):
                _, evicted = self._ram_lru.popitem(last=False)
                self._ram_bytes -= len(evicted.body)
            self._ram_lru[key] = record
            self._ram_bytes += size

    def prune_disk_if_needed(self) -> int:
        """Evicts expired or oldest `.cache` entries when total disk usage exceeds `max_disk_mb`."""
        entries: list[Tuple[float, int, Path]] = []
        total_bytes = 0
        now_ms = time.time() * 1000.0
        removed = 0

        for rec_file in self.cache_dir.glob("*/*.cache"):
            try:
                st = rec_file.stat()
            except OSError:
                continue
            expired = False
            try:
                with rec_file.open("rb") as fh:
                    hdr = fh.read(4)
                    if len(hdr) < 4:
                        expired = True
                    else:
                        meta_len = struct.unpack(">I", hdr)[0]
                        meta = json.loads(fh.read(meta_len).decode("utf-8"))
                        if float(meta.get("expiresAtMs", 0)) <= now_ms:
                            expired = True
            except Exception:
                expired = True
            if expired:
                try:
                    rec_file.unlink(missing_ok=True)
                except OSError:
                    pass
                removed += 1
                continue
            total_bytes += st.st_size
            entries.append((st.st_mtime, st.st_size, rec_file))

        if total_bytes <= self.max_disk_bytes:
            return removed

        entries.sort(key=lambda item: item[0])
        target_bytes = int(self.max_disk_bytes * 0.85)
        for _, sz, rec_file in entries:
            if total_bytes <= target_bytes:
                break
            try:
                rec_file.unlink(missing_ok=True)
            except OSError:
                pass
            total_bytes -= sz
            removed += 1
        return removed


class _PolicyEvaluator:
    """Pure classification logic shared identically between Sync and Async Playwright/Camoufox."""

    def __init__(self, config: CachePolicyConfig) -> None:
        self.config = config
        self.protected_domains = PROTECTED_ANTI_BOT_AND_CAPTCHA_DOMAINS + tuple(
            config.extra_protected_domains
        )
        self.cacheable_domains = DEFAULT_CACHEABLE_BUNDLE_DOMAINS + tuple(
            config.extra_cacheable_domains
        )

    def is_protected(self, host: str, lower_url: str) -> bool:
        if _host_matches(host, self.protected_domains):
            return True
        return any(sub in lower_url for sub in PROTECTED_URL_SUBSTRINGS)

    @staticmethod
    def is_service_worker_request(
        resource_type: str,
        clean_path_lower: str,
        req_headers_lower: Dict[str, str],
    ) -> bool:
        """
        Matches Service Worker script fetches by W3C `Service-Worker: script` / `Sec-Fetch-Dest: serviceworker`
        headers or canonical SW filenames (`/sw.js`, `/service-worker.js`, `/workbox-*.js`, etc.).
        Never matches HTML document navigations.
        """
        if resource_type == "document":
            return False
        if req_headers_lower.get("service-worker", "").strip().lower() == "script":
            return True
        if req_headers_lower.get("sec-fetch-dest", "").strip().lower() == "serviceworker":
            return True
        return SERVICE_WORKER_PATH_RE.search(clean_path_lower) is not None

    @staticmethod
    def is_public_json_endpoint(raw_url: str) -> bool:
        return any(pat.search(raw_url) is not None for pat in DEFAULT_PUBLIC_JSON_CACHE_PATTERNS)

    def is_eligible_static_bundle(
        self,
        host: str,
        clean_path_lower: str,
        *,
        allow_immutable_path: bool = True,
    ) -> bool:
        if not clean_path_lower.endswith(STATIC_BUNDLE_EXTENSIONS):
            return False
        if _has_sensitive_bundle_path(clean_path_lower):
            return False
        if self.config.cache_all_third_party_static_bundles:
            return True
        if _host_matches(host, self.cacheable_domains):
            return True
        return allow_immutable_path and (IMMUTABLE_BUNDLE_PATH_RE.search(clean_path_lower) is not None)

    @staticmethod
    def is_context_static_bundle_candidate(clean_path_lower: str) -> bool:
        return clean_path_lower.endswith(STATIC_BUNDLE_EXTENSIONS) and not _has_sensitive_bundle_path(
            clean_path_lower
        )

    @staticmethod
    def is_decorative_image_request(method: str, resource_type: str, clean_path_lower: str) -> bool:
        """Only match GET image subresources — never POST uploads or document navigations."""
        return (
            method.upper() == "GET"
            and resource_type == "image"
            and (clean_path_lower.endswith(RASTER_IMAGE_EXTENSIONS) or resource_type == "image")
        )

    @staticmethod
    def is_media_or_font_request(
        method: str,
        resource_type: str,
        clean_path_lower: str = "",
    ) -> bool:
        if method.upper() != "GET" or resource_type == "document":
            return False
        if resource_type in ("media", "font"):
            return True
        return bool(clean_path_lower) and clean_path_lower.endswith(HEAVY_BLOAT_SUBRESOURCE_SUFFIXES)

    def is_speculative_rsc_prefetch(
        self,
        method: str,
        resource_type: str,
        raw_url: str,
        req_headers_lower: Dict[str, str],
    ) -> bool:
        """
        Matches ONLY speculative background Next.js App Router / SPA prefetch requests (`?_rsc=...`
        carrying `Next-Router-Prefetch: 1`, `Next-Router-Segment-Prefetch`, or `Sec-Purpose: prefetch`).
        Genuine user/bot link clicks (`RSC: 1` without prefetch headers) return `False` so navigation works 100%.
        """
        if method.upper() != "GET" or resource_type == "document":
            return False
        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        lower_url = raw_url.lower()
        if self.is_protected(host, lower_url):
            return False
        if "_rsc=" not in parts.query.lower():
            return False
        if req_headers_lower.get("next-router-prefetch", "").strip() == "1":
            return True
        if req_headers_lower.get("next-router-segment-prefetch", "").strip():
            return True
        purpose = req_headers_lower.get("purpose", "").lower()
        sec_purpose = req_headers_lower.get("sec-purpose", "").lower()
        return ("prefetch" in purpose) or ("prefetch" in sec_purpose)

    @staticmethod
    def placeholder_for_image(clean_path_lower: str) -> Tuple[str, bytes]:
        if clean_path_lower.endswith(".svg"):
            return "image/svg+xml", EMPTY_SVG_BYTES
        if clean_path_lower.endswith(".gif"):
            return "image/gif", TRANSPARENT_1X1_GIF
        return "image/png", TRANSPARENT_1X1_PNG

    def classify_capturable_response(
        self,
        *,
        raw_url: str,
        method: str,
        status: int,
        req_headers_lower: Dict[str, str],
        resp_headers_lower: Dict[str, str],
    ) -> Optional[Tuple[Literal["shared", "context", "refresh_304"], str, int]]:
        """
        Classifies a natively completed browser response into:
        - `("shared", canonical_url, ttl_secs)` -> Cross-Worker Tier-1 Disk+RAM Store
        - `("context", canonical_url, ttl_secs)` -> Per-Context Tier-2 Ephemeral RAM Store
        - `("refresh_304", canonical_url, ttl_secs)` -> In-place TTL renewal on `304 Not Modified`
        - `None` -> Do not cache
        """
        if method.upper() != "GET" or status not in (200, 304):
            return None
        if req_headers_lower.get("authorization") or req_headers_lower.get("range"):
            return None

        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        lower_url = raw_url.lower()
        clean_path_lower = parts.path.lower()

        if self.is_protected(host, lower_url):
            return None
        if self.config.stub_service_workers and self.is_service_worker_request(
            "script", clean_path_lower, req_headers_lower
        ):
            return None

        has_cookie = bool(req_headers_lower.get("cookie"))
        is_json_catalog = (not has_cookie) and self.is_public_json_endpoint(raw_url)
        is_shared_bundle = self.is_eligible_static_bundle(
            host,
            clean_path_lower,
            allow_immutable_path=self.config.allow_cookie_immutable_shared_bundles,
        )
        is_ctx_bundle = self.config.enable_per_context_cache and self.is_context_static_bundle_candidate(
            clean_path_lower
        )
        if not (is_json_catalog or is_shared_bundle or is_ctx_bundle):
            return None

        canonical = canonicalize_cache_url(raw_url)
        if status == 304:
            ttl_304 = parse_public_cache_ttl_secs(
                resp_headers_lower,
                default_ttl_secs=self.config.default_ttl_secs,
                max_ttl_secs=self.config.max_ttl_secs,
            )
            if ttl_304 <= 0 and self.config.enable_per_context_cache:
                ttl_304 = parse_private_context_ttl_secs(
                    resp_headers_lower,
                    default_ttl_secs=self.config.context_default_ttl_secs,
                    max_ttl_secs=self.config.max_ttl_secs,
                )
            return ("refresh_304", canonical, ttl_304) if ttl_304 > 0 else None

        ctype = resp_headers_lower.get("content-type", "").lower()
        if "text/html" in ctype:
            return None
        if is_json_catalog:
            if "json" not in ctype:
                return None
        elif ctype and not any(tok in ctype for tok in ALLOWED_STATIC_CONTENT_TYPES):
            return None

        # 1. Attempt Tier-1 Cross-Worker Shared Store first
        if is_json_catalog or is_shared_bundle:
            if not has_cookie:
                shared_ttl = parse_public_cache_ttl_secs(
                    resp_headers_lower,
                    default_ttl_secs=self.config.default_ttl_secs,
                    max_ttl_secs=self.config.max_ttl_secs,
                )
            elif self.config.allow_cookie_immutable_shared_bundles:
                shared_ttl = parse_cookie_safe_shared_ttl_secs(
                    clean_path_lower,
                    resp_headers_lower,
                    max_ttl_secs=self.config.max_ttl_secs,
                )
            else:
                shared_ttl = 0
            if shared_ttl > 0:
                return "shared", canonical, shared_ttl

        # 2. Fall back to Tier-2 Per-Context Ephemeral RAM Cache for intra-session private bundles
        if is_ctx_bundle:
            ctx_ttl = parse_private_context_ttl_secs(
                resp_headers_lower,
                default_ttl_secs=self.config.context_default_ttl_secs,
                max_ttl_secs=self.config.max_ttl_secs,
            )
            if ctx_ttl > 0:
                return "context", canonical, ctx_ttl

        return None

    def validate_capturable_response(
        self,
        *,
        raw_url: str,
        method: str,
        status: int,
        req_headers_lower: Dict[str, str],
        resp_headers_lower: Dict[str, str],
    ) -> Optional[Tuple[str, int]]:
        """Backward-compatible helper returning `(canonical_url, ttl_secs)` for Tier-1 shared assets."""
        verdict = self.classify_capturable_response(
            raw_url=raw_url,
            method=method,
            status=status,
            req_headers_lower=req_headers_lower,
            resp_headers_lower=resp_headers_lower,
        )
        if verdict is not None and verdict[0] == "shared":
            return verdict[1], verdict[2]
        return None


def _classify_route_action(
    evaluator: _PolicyEvaluator,
    cfg: CachePolicyConfig,
    raw_url: str,
    method: str,
    resource_type: str,
    req_hdrs: Dict[str, str],
    has_complete_hdrs: bool,
) -> Tuple[str, str, str]:
    """
    Classifies a route callback into one of:
    - `("continue", "", clean_path_lower)`
    - `("sw_stub", "", clean_path_lower)`
    - `("cache_dual", canonical_url, clean_path_lower)` (checks Tier-2 Context RAM then Tier-1 Shared Disk+RAM)
    - `("cache_ctx", canonical_url, clean_path_lower)` (checks Tier-2 Context RAM only)
    - `("image", "", clean_path_lower)`
    """
    parts = urlsplit(raw_url)
    host = (parts.hostname or "").lower()
    lower_url = raw_url.lower()
    clean_path_lower = parts.path.lower()

    # 1. Hard safety bypass: CAPTCHA, ThreatMetrix, Turnstile, MFA/QR, navigations & non-GET never touched.
    if method.upper() != "GET" or resource_type == "document" or evaluator.is_protected(host, lower_url):
        return "continue", "", clean_path_lower

    # 2. Anti-Bot-Safe Service Worker No-Op Stub (resolves registration cleanly at 0 precache bytes).
    if cfg.stub_service_workers and evaluator.is_service_worker_request(
        resource_type, clean_path_lower, req_hdrs
    ):
        return "sw_stub", "", clean_path_lower

    # 3. Dual-Tier Bundle & Public JSON Cache (blocked only by `Authorization` or `Range` headers).
    has_auth_or_range = bool(req_hdrs.get("authorization") or req_hdrs.get("range"))
    if has_complete_hdrs and not has_auth_or_range:
        has_cookie = bool(req_hdrs.get("cookie"))
        is_json_cat = (not has_cookie) and evaluator.is_public_json_endpoint(raw_url)
        is_shared_bundle = evaluator.is_eligible_static_bundle(
            host,
            clean_path_lower,
            allow_immutable_path=cfg.allow_cookie_immutable_shared_bundles,
        )
        if is_json_cat or is_shared_bundle:
            if has_cookie and not cfg.allow_cookie_immutable_shared_bundles:
                if cfg.enable_per_context_cache:
                    return "cache_ctx", canonicalize_cache_url(raw_url), clean_path_lower
            else:
                return "cache_dual", canonicalize_cache_url(raw_url), clean_path_lower
        elif cfg.enable_per_context_cache and evaluator.is_context_static_bundle_candidate(
            clean_path_lower
        ):
            return "cache_ctx", canonicalize_cache_url(raw_url), clean_path_lower

    # 4. Selective Decorative Image Guard (zero `onerror` 1x1 transparent placeholder, GET image only).
    if cfg.block_decorative_images and evaluator.is_decorative_image_request(
        method, resource_type, clean_path_lower
    ):
        return "image", "", clean_path_lower

    return "continue", "", clean_path_lower


def _prepare_response_capture(
    evaluator: _PolicyEvaluator,
    disk_store: SharedAssetDiskStore,
    raw_url: str,
    method: str,
    status: int,
    req_hdrs: Dict[str, str],
    req_complete: bool,
    resp_hdrs: Dict[str, str],
    resp_complete: bool,
) -> Optional[Tuple[Literal["shared", "context", "refresh_304"], str, int, float]]:
    """
    Shared pre-body capture validation for both sync and async `context.on("response")` handlers.
    Returns `(tier, canonical_url, ttl_secs, expires_at_ms)` when safe to capture/refresh, or `None`.
    """
    if not (req_complete and resp_complete):
        return None
    verdict = evaluator.classify_capturable_response(
        raw_url=raw_url,
        method=method,
        status=status,
        req_headers_lower=req_hdrs,
        resp_headers_lower=resp_hdrs,
    )
    if verdict is None:
        return None
    tier, canonical, ttl_secs = verdict
    expires_at_ms = (time.time() + ttl_secs) * 1000.0
    if tier != "refresh_304":
        raw_cl = resp_hdrs.get("content-length")
        if raw_cl is not None:
            try:
                cl_val = int(raw_cl.strip())
            except ValueError:
                return None
            if cl_val <= 0 or cl_val > disk_store.max_single_asset_bytes:
                return None
    return tier, canonical, ttl_secs, expires_at_ms


def _record_cache_hit_headers(
    cached: CachedAssetRecord,
    stats: SessionBandwidthStats,
    clean_path_lower: str,
    *,
    from_context_cache: bool = False,
) -> Dict[str, str]:
    if from_context_cache:
        stats.context_cache_hits += 1
    else:
        stats.cache_hits += 1
    stats.cache_bytes_saved += len(cached.body)
    hdrs = dict(cached.headers)
    hdrs.setdefault("content-type", guess_content_type(clean_path_lower))
    return hdrs


def _build_sw_stub_outcome(
    cfg: CachePolicyConfig,
    stats: SessionBandwidthStats,
) -> Tuple[Dict[str, str], bytes]:
    stats.sw_stubbed_count += 1
    stats.sw_bytes_saved += cfg.estimated_saved_bytes_per_sw_precache
    headers = {
        "content-type": "application/javascript; charset=utf-8",
        "service-worker-allowed": "/",
        "cache-control": "no-store",
    }
    return headers, SERVICE_WORKER_NOOP_STUB_JS


def _build_image_guard_outcome(
    evaluator: _PolicyEvaluator,
    cfg: CachePolicyConfig,
    stats: SessionBandwidthStats,
    clean_path_lower: str,
) -> Optional[Tuple[Dict[str, str], bytes]]:
    stats.images_placeholder_count += 1
    stats.images_placeholder_bytes_saved += cfg.estimated_saved_bytes_per_image
    if cfg.image_block_mode == "abort":
        return None
    ctype, payload = evaluator.placeholder_for_image(clean_path_lower)
    return {"content-type": ctype, "cache-control": "public, max-age=86400"}, payload


def _init_attachment_components(
    session_id: str,
    config: Optional[CachePolicyConfig],
    store: Optional[SharedAssetDiskStore],
) -> Tuple[
    CachePolicyConfig,
    SharedAssetDiskStore,
    EphemeralContextAssetCache,
    _PolicyEvaluator,
    SessionBandwidthStats,
]:
    cfg = config or CachePolicyConfig()
    disk_store = store or SharedAssetDiskStore(
        cfg.cache_dir,
        max_disk_mb=cfg.max_disk_mb,
        max_ram_mb=cfg.max_ram_mb,
        max_single_asset_bytes=cfg.max_single_asset_bytes,
    )
    ctx_cache = EphemeralContextAssetCache(
        max_ram_mb=cfg.max_context_ram_mb,
        max_single_asset_bytes=cfg.max_single_asset_bytes,
    )
    evaluator = _PolicyEvaluator(cfg)
    stats = SessionBandwidthStats(session_id=session_id)
    return cfg, disk_store, ctx_cache, evaluator, stats


def _should_abort_media_or_font(
    evaluator: _PolicyEvaluator,
    cfg: CachePolicyConfig,
    stats: SessionBandwidthStats,
    url: str,
    method: str,
    resource_type: str,
) -> bool:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    clean_path_lower = parts.path.lower()
    if not evaluator.is_media_or_font_request(
        method, resource_type, clean_path_lower
    ) or evaluator.is_protected(host, url.lower()):
        return False
    stats.media_font_blocked_count += 1
    stats.media_font_bytes_saved += cfg.estimated_saved_bytes_per_media_font
    return True


def _should_abort_rsc_prefetch(
    evaluator: _PolicyEvaluator,
    cfg: CachePolicyConfig,
    stats: SessionBandwidthStats,
    url: str,
    method: str,
    resource_type: str,
    req_hdrs: Dict[str, str],
) -> bool:
    if not evaluator.is_speculative_rsc_prefetch(method, resource_type, url, req_hdrs):
        return False
    stats.rsc_prefetch_blocked_count += 1
    stats.rsc_prefetch_bytes_saved += cfg.estimated_saved_bytes_per_rsc_prefetch
    return True


def attach_shared_cache_sync(
    context: Any,
    *,
    session_id: str,
    config: Optional[CachePolicyConfig] = None,
    store: Optional[SharedAssetDiskStore] = None,
) -> SessionBandwidthStats:
    """
    Attaches Dual-Tier bundle caching, Service Worker No-Op stubbing, selective image guard,
    and passive native-TLS response capture to a synchronous Camoufox / Playwright `BrowserContext`.
    """
    cfg, disk_store, ctx_cache, evaluator, stats = _init_attachment_components(
        session_id, config, store
    )

    if cfg.inject_autoplay_kill_script:
        context.add_init_script(MEDIA_AUTOPLAY_GUARD_INIT_SCRIPT)

    if cfg.block_media_and_fonts:
        def _handle_media_font(route: Any) -> None:
            req = route.request
            if _should_abort_media_or_font(
                evaluator, cfg, stats, req.url, req.method, req.resource_type
            ):
                route.abort("blockedbyclient")
            else:
                route.continue_()

        context.route(SCOPED_MEDIA_FONT_BLOCK_RE, _handle_media_font)

    def _read_headers_sync(obj: Any) -> Tuple[Dict[str, str], bool]:
        if hasattr(obj, "all_headers"):
            try:
                raw = obj.all_headers() or {}
                return {k.lower(): v for k, v in raw.items()}, True
            except Exception:
                return {}, False
        return {k.lower(): v for k, v in (obj.headers or {}).items()}, False

    locally_fulfilled_ids: OrderedDict[int, None] = OrderedDict()

    def _handle_static_or_image(route: Any) -> None:
        req = route.request
        req_hdrs, has_complete_hdrs = _read_headers_sync(req)
        action, canonical, clean_path_lower = _classify_route_action(
            evaluator, cfg, req.url, req.method, req.resource_type, req_hdrs, has_complete_hdrs
        )
        if action == "sw_stub":
            hdrs, payload = _build_sw_stub_outcome(cfg, stats)
            _mark_locally_fulfilled(locally_fulfilled_ids, req)
            route.fulfill(status=200, headers=hdrs, body=payload)
            return
        if action in ("cache_dual", "cache_ctx"):
            ctx_hit = _lookup_ctx_cache(cfg, ctx_cache, canonical, req_hdrs)
            if ctx_hit is not None:
                hdrs = _record_cache_hit_headers(
                    ctx_hit, stats, clean_path_lower, from_context_cache=True
                )
                _mark_locally_fulfilled(locally_fulfilled_ids, req)
                route.fulfill(status=200, headers=hdrs, body=ctx_hit.body)
                return
            if action == "cache_dual":
                shared_hit = disk_store.get(canonical)
                if shared_hit is not None:
                    hdrs = _record_cache_hit_headers(
                        shared_hit, stats, clean_path_lower, from_context_cache=False
                    )
                    _mark_locally_fulfilled(locally_fulfilled_ids, req)
                    route.fulfill(status=200, headers=hdrs, body=shared_hit.body)
                    return
            stats.cache_misses += 1
            route.continue_()
            return
        if action == "image":
            placeholder = _build_image_guard_outcome(evaluator, cfg, stats, clean_path_lower)
            if placeholder is None:
                route.abort("blockedbyclient")
            else:
                hdrs, payload = placeholder
                _mark_locally_fulfilled(locally_fulfilled_ids, req)
                route.fulfill(status=200, headers=hdrs, body=payload)
            return
        route.continue_()

    def _on_response(resp: Any) -> None:
        try:
            req = resp.request
            if _consume_locally_fulfilled(locally_fulfilled_ids, req):
                return
            req_hdrs, req_complete = _read_headers_sync(req)
            resp_hdrs, resp_complete = _read_headers_sync(resp)
            prep = _prepare_response_capture(
                evaluator, disk_store, resp.url, req.method, resp.status,
                req_hdrs, req_complete, resp_hdrs, resp_complete,
            )
            if prep is None:
                return
            tier, canonical, ttl_secs, expires_at_ms = prep
            if tier == "refresh_304":
                refreshed_ctx = _refresh_ctx_cache_304(ctx_cache, canonical, req_hdrs, ttl_secs)
                refreshed_shared = disk_store.refresh_ttl(canonical, ttl_secs, resp_hdrs)
                if refreshed_ctx or refreshed_shared:
                    stats.etag_revalidations += 1
                return
            ctx_key = canonical
            if tier == "shared":
                if disk_store.get(canonical) is not None:
                    return
            else:
                vary_cookie = "cookie" in _parse_vary_tokens(resp_hdrs.get("vary", ""))
                ctx_key = _context_cache_key(canonical, req_hdrs, vary_cookie=vary_cookie)
                if ctx_cache.get(ctx_key) is not None:
                    return
            body = resp.body()
            if time.time() * 1000.0 >= expires_at_ms:
                return
            resp_hdrs.setdefault("content-type", guess_content_type(urlsplit(resp.url).path))
            if tier == "shared":
                disk_store.put(canonical, body, resp_hdrs, ttl_secs, expires_at_ms=expires_at_ms)
            else:
                ctx_cache.put(ctx_key, body, resp_hdrs, ttl_secs, expires_at_ms=expires_at_ms)
        except Exception:
            pass

    if cfg.block_nextjs_rsc_prefetch:
        def _handle_rsc_prefetch(route: Any) -> None:
            req = route.request
            req_hdrs, _ = _read_headers_sync(req)
            if _should_abort_rsc_prefetch(
                evaluator, cfg, stats, req.url, req.method, req.resource_type, req_hdrs
            ):
                route.abort("blockedbyclient")
            else:
                route.continue_()

        context.route(SCOPED_RSC_PREFETCH_ROUTE_RE, _handle_rsc_prefetch)

    context.route(SCOPED_STATIC_AND_IMAGE_ROUTE_RE, _handle_static_or_image)
    context.route(SCOPED_ORGSEARCH_ROUTE_RE, _handle_static_or_image)
    context.on("response", _on_response)
    if hasattr(context, "on"):
        try:
            context.on("close", lambda *_: ctx_cache.clear())
        except Exception:
            pass
    return stats


async def attach_shared_cache_async(
    context: Any,
    *,
    session_id: str,
    config: Optional[CachePolicyConfig] = None,
    store: Optional[SharedAssetDiskStore] = None,
) -> SessionBandwidthStats:
    """
    Attaches Dual-Tier bundle caching, Service Worker No-Op stubbing, selective image guard,
    and passive native-TLS response capture to an asynchronous `AsyncCamoufox` / Playwright `BrowserContext`.
    """
    cfg, disk_store, ctx_cache, evaluator, stats = _init_attachment_components(
        session_id, config, store
    )

    if cfg.inject_autoplay_kill_script:
        await context.add_init_script(MEDIA_AUTOPLAY_GUARD_INIT_SCRIPT)

    if cfg.block_media_and_fonts:
        async def _handle_media_font(route: Any) -> None:
            req = route.request
            if _should_abort_media_or_font(
                evaluator, cfg, stats, req.url, req.method, req.resource_type
            ):
                await route.abort("blockedbyclient")
            else:
                await route.continue_()

        await context.route(SCOPED_MEDIA_FONT_BLOCK_RE, _handle_media_font)

    async def _read_headers_async(obj: Any) -> Tuple[Dict[str, str], bool]:
        if hasattr(obj, "all_headers"):
            try:
                raw = await obj.all_headers()
                return {k.lower(): v for k, v in (raw or {}).items()}, True
            except Exception:
                return {}, False
        return {k.lower(): v for k, v in (obj.headers or {}).items()}, False

    locally_fulfilled_ids: OrderedDict[int, None] = OrderedDict()
    inflight_fetches: Dict[str, asyncio.Event] = {}

    async def _handle_static_or_image(route: Any) -> None:
        req = route.request
        req_hdrs, has_complete_hdrs = await _read_headers_async(req)
        action, canonical, clean_path_lower = _classify_route_action(
            evaluator, cfg, req.url, req.method, req.resource_type, req_hdrs, has_complete_hdrs
        )
        if action == "sw_stub":
            hdrs, payload = _build_sw_stub_outcome(cfg, stats)
            _mark_locally_fulfilled(locally_fulfilled_ids, req)
            await route.fulfill(status=200, headers=hdrs, body=payload)
            return
        if action in ("cache_dual", "cache_ctx"):
            ctx_hit = _lookup_ctx_cache(cfg, ctx_cache, canonical, req_hdrs)
            if ctx_hit is not None:
                hdrs = _record_cache_hit_headers(
                    ctx_hit, stats, clean_path_lower, from_context_cache=True
                )
                _mark_locally_fulfilled(locally_fulfilled_ids, req)
                await route.fulfill(status=200, headers=hdrs, body=ctx_hit.body)
                return
            if action == "cache_dual":
                shared_hit = disk_store.get_ram(canonical)
                if shared_hit is None:
                    shared_hit = await asyncio.to_thread(disk_store.get, canonical)
                if shared_hit is None and canonical in inflight_fetches:
                    try:
                        await asyncio.wait_for(inflight_fetches[canonical].wait(), timeout=3.0)
                        shared_hit = disk_store.get_ram(canonical)
                    except Exception:
                        shared_hit = None
                if shared_hit is not None:
                    hdrs = _record_cache_hit_headers(
                        shared_hit, stats, clean_path_lower, from_context_cache=False
                    )
                    _mark_locally_fulfilled(locally_fulfilled_ids, req)
                    await route.fulfill(status=200, headers=hdrs, body=shared_hit.body)
                    return
                if len(inflight_fetches) < 256 and canonical not in inflight_fetches:
                    inflight_fetches[canonical] = asyncio.Event()
            stats.cache_misses += 1
            await route.continue_()
            return
        if action == "image":
            placeholder = _build_image_guard_outcome(evaluator, cfg, stats, clean_path_lower)
            if placeholder is None:
                await route.abort("blockedbyclient")
            else:
                hdrs, payload = placeholder
                _mark_locally_fulfilled(locally_fulfilled_ids, req)
                await route.fulfill(status=200, headers=hdrs, body=payload)
            return
        await route.continue_()

    async def _on_response(resp: Any) -> None:
        try:
            req = resp.request
            if _consume_locally_fulfilled(locally_fulfilled_ids, req):
                return
            req_hdrs, req_complete = await _read_headers_async(req)
            resp_hdrs, resp_complete = await _read_headers_async(resp)
            prep = _prepare_response_capture(
                evaluator, disk_store, resp.url, req.method, resp.status,
                req_hdrs, req_complete, resp_hdrs, resp_complete,
            )
            if prep is None:
                return
            tier, canonical, ttl_secs, expires_at_ms = prep
            if tier == "refresh_304":
                refreshed_ctx = _refresh_ctx_cache_304(ctx_cache, canonical, req_hdrs, ttl_secs)
                refreshed_shared = await asyncio.to_thread(
                    disk_store.refresh_ttl, canonical, ttl_secs, resp_hdrs
                )
                if refreshed_ctx or refreshed_shared:
                    stats.etag_revalidations += 1
                return
            ctx_key = canonical
            if tier == "shared":
                if disk_store.get_ram(canonical) is not None:
                    return
                if await asyncio.to_thread(disk_store.get, canonical) is not None:
                    return
            else:
                vary_cookie = "cookie" in _parse_vary_tokens(resp_hdrs.get("vary", ""))
                ctx_key = _context_cache_key(canonical, req_hdrs, vary_cookie=vary_cookie)
                if ctx_cache.get(ctx_key) is not None:
                    return
            body = await resp.body()
            if time.time() * 1000.0 >= expires_at_ms:
                return
            resp_hdrs.setdefault("content-type", guess_content_type(urlsplit(resp.url).path))
            if tier == "shared":
                await asyncio.to_thread(
                    disk_store.put,
                    canonical,
                    body,
                    resp_hdrs,
                    ttl_secs,
                    expires_at_ms=expires_at_ms,
                )
            else:
                ctx_cache.put(ctx_key, body, resp_hdrs, ttl_secs, expires_at_ms=expires_at_ms)
        except Exception:
            pass
        finally:
            try:
                done_ev = inflight_fetches.pop(canonicalize_cache_url(resp.url), None)
                if done_ev is not None:
                    done_ev.set()
            except Exception:
                pass

    if cfg.block_nextjs_rsc_prefetch:
        async def _handle_rsc_prefetch(route: Any) -> None:
            req = route.request
            req_hdrs, _ = await _read_headers_async(req)
            if _should_abort_rsc_prefetch(
                evaluator, cfg, stats, req.url, req.method, req.resource_type, req_hdrs
            ):
                await route.abort("blockedbyclient")
            else:
                await route.continue_()

        await context.route(SCOPED_RSC_PREFETCH_ROUTE_RE, _handle_rsc_prefetch)

    await context.route(SCOPED_STATIC_AND_IMAGE_ROUTE_RE, _handle_static_or_image)
    await context.route(SCOPED_ORGSEARCH_ROUTE_RE, _handle_static_or_image)
    context.on("response", _on_response)
    if hasattr(context, "on"):
        try:
            context.on("close", lambda *_: ctx_cache.clear())
        except Exception:
            pass
    return stats


def lease_proxy_guard_interceptor(
    gateway_base_url: str,
    *,
    pool: str = "residential",
    country: Optional[str] = None,
    session_id: Optional[str] = None,
    provider: Optional[str] = "sheerid",
    exclude_ids: Optional[Sequence[str]] = None,
    api_headers: Optional[Dict[str, str]] = None,
    timeout_secs: float = 10.0,
) -> Tuple[str, Dict[str, str]]:
    """
    Leases a residential proxy from Proxy Guard (`/proxies/next`) and ALWAYS extracts
    `playwright_config` (`http://...:3128` HTTP->SOCKS5 interceptor bridge) rather than
    raw `proxy.url`, ensuring split-routing (`BypassDirect`) and quota guards stay active.

    Returns `(leased_proxy_id, playwright_proxy_dict)`.
    """
    url = f"{gateway_base_url.rstrip('/')}/proxies/next"
    body: Dict[str, Any] = {"pool": pool, "mode": "intercept"}
    if country:
        body["country"] = country.strip().upper()
    if session_id:
        body["session_id"] = session_id
    if provider:
        body["provider"] = provider
    if exclude_ids:
        body["exclude_ids"] = list(exclude_ids)

    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if api_headers:
        headers.update(api_headers)

    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    proxy_obj = data.get("proxy") or {}
    proxy_id = str(proxy_obj.get("id") or "").strip()
    pw_cfg = dict(data.get("playwright_config") or {})
    if not pw_cfg.get("server"):
        raise RuntimeError("Proxy Guard response missing playwright_config.server")
    if not proxy_id:
        raise RuntimeError("Proxy Guard response missing proxy.id")
    # Forward optional exit_ip metadata if Proxy Guard already knows it
    known_ip = str(data.get("exit_ip") or proxy_obj.get("exit_ip") or "").strip()
    if known_ip:
        pw_cfg["exit_ip"] = known_ip
    return proxy_id, pw_cfg


def report_proxy_guard_session(
    gateway_base_url: str,
    *,
    proxy_id: str,
    stats: SessionBandwidthStats,
    success: bool,
    status_code: Optional[int] = None,
    provider: Optional[str] = None,
    error_reason: Optional[str] = None,
    exit_ip: Optional[str] = None,
    api_headers: Optional[Dict[str, str]] = None,
    timeout_secs: float = 8.0,
) -> Dict[str, Any]:
    """
    Reports session outcome to Proxy Guard (`/proxies/report`) with `via_interceptor=True`
    and explicit worker `session_id` so multi-worker counters never double-count or cross-match.
    """
    url = f"{gateway_base_url.rstrip('/')}/proxies/report"
    payload = stats.to_proxy_guard_report_payload(
        proxy_id,
        success=success,
        via_interceptor=True,
    )
    if status_code is not None:
        payload["status_code"] = int(status_code)
    if provider:
        payload["provider"] = provider
    if error_reason:
        payload["reason"] = error_reason
    if exit_ip and exit_ip.strip():
        payload["exit_ip"] = exit_ip.strip()

    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if api_headers:
        headers.update(api_headers)

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace")
        raise RuntimeError(f"Proxy report HTTP {exc.code}: {detail}") from exc