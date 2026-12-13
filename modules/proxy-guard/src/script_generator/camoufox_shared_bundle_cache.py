"""
Dual-Tier Shared & Ephemeral Static Bundle Cache, Service Worker No-Op Stub,
Hybrid In-Page Fetch, and Selective Image Guard for Camoufox / Playwright.

Key Architecture Guarantees:
1. Solving Playwright's HTTP Cache Disable Trap (`Page.setCacheDisabled`, Issue #30000):
   - Registering any `context.route(...)` disables Firefox/Chromium's internal HTTP cache
     and conditional `304 Not Modified`. To eliminate redundant 1-4 MB same-origin JS/CSS
     re-downloads across steps and workers, this module implements an RFC 9111 Dual-Tier Cache:
     * Tier 1 (Cross-Worker Shared Disk + RAM): Caches static bundles (`.js`, `.mjs`, `.css`,
       `.wasm`, `.svg`, `.ico`) even when requests carry ambient first-party `Cookie` headers
       (e.g. `cf_clearance`, `_cfuvid`), STRICTLY when the server response has no `Set-Cookie`,
       no `private`/`no-store`/`no-cache`, no `Vary: Cookie`, AND either `Cache-Control`
       advertises `public`/`immutable` or the URL is a content-hashed bundle (`/_next/static/`).
     * Tier 2 (Per-Context Ephemeral RAM): Bounded in-memory LRU scoped strictly to a single
       `BrowserContext` (destroyed on close, never shared across workers) for same-origin
       static assets with `Cache-Control: private, max-age=...`.
   - Zero Global Route (`context.route("**/*")` is NEVER registered): HTML navigations,
     XHR/Fetch APIs, OAuth exchanges, and anti-bot challenges bypass Playwright routing.
2. Anti-Bot-Safe Service Worker No-Op Stub (`LEAK-3`):
   - Preserves `navigator.serviceWorker` Web API (never deletes it) while fulfilling common
     SW registration paths (`/sw.js`, `/service-worker.js`, `/workbox-*.js`, `/ngsw-worker.js`,
     `/firebase-messaging-sw.js`) with a valid 56-byte no-op JS stub (`0` precache bytes).
3. 100% Native Browser TLS & HTTP/2 Fingerprint (`route.fetch()` is NEVER used):
   - On a cache MISS, requests flow through `route.continue_()` so Camoufox's C++
     Firefox/NSS stack performs the real TLS 1.3 handshake and HTTP/2 framing over `:3128`.
   - A passive `context.on("response", ...)` listener captures eligible `200 OK` payloads.
4. Hard Exclusion for All CAPTCHA, Challenge & Anti-Fraud Domains:
   - Never intercepts, blocks, stubs, or caches LexisNexis ThreatMetrix
     (`*.online-metrix.net`), Cloudflare Turnstile (`challenges.cloudflare.com`,
     `/cdn-cgi/`), hCaptcha, reCAPTCHA, Arkose/FunCaptcha, DataDome, PerimeterX, or MFA/QR.
5. Hybrid Bootstrap + In-Page `fetch()` Helpers (`in_page_fetch_sync` / `in_page_fetch_async`):
   - Load page 1 once in Camoufox to clear challenges & acquire cookies, then execute
     step 2-3 API calls directly inside the tab via `page.evaluate("fetch(...)")`.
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
from typing import Any, Callable, Dict, Iterable, Literal, Optional, Sequence, Tuple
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
# Anti-bot-safe 56-byte Service Worker stub: preserves navigator.serviceWorker registration at 0 precache bytes.
SERVICE_WORKER_NOOP_STUB_BYTES: bytes = (
    b"self.addEventListener('install',()=>self.skipWaiting());"
)

# Hardened Firefox / Camoufox `about:config` preferences silencing background Mozilla/SafeBrowsing
# downloads, HTTP/3 QUIC attempts, media preload, and speculative preconnects while keeping stealth intact.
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
    "browser.region.network.url": "",
    "network.http.http3.enable": False,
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

# Paths that must NEVER be cached or image-stubbed (CAPTCHA images, QR codes, MFA, Cloudflare).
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

# Domains whose static `.js`, `.mjs`, `.css`, `.wasm`, `.svg`, `.ico` bundles are safe to cache
# across ephemeral workers (provided response headers pass strict public-static validation).
DEFAULT_CACHEABLE_BUNDLE_DOMAINS: Tuple[str, ...] = (
    "my.sheerid.com",
    "content.sheerid.com",
    "assets-resources.sheerid.com",
    "gstatic.com",
    "ssl.gstatic.com",
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "unpkg.com",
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
    r"^https?://[^/?#]+/[^?#]*\.(?:mp4|webm|m3u8|mpd|m4s|m4v|mkv|mov|avi|flv|woff2?|ttf|otf|eot)(?:\?[^#]*)?$",
    re.IGNORECASE,
)
SCOPED_SERVICE_WORKER_ROUTE_RE: re.Pattern[str] = re.compile(
    r"^https?://[^/?#]+/(?:[^?#]*/)?(?:sw|service-?worker|(?!workbox-window)workbox-[^/?#]+|ngsw-worker|firebase-messaging-sw|pwabuilder-sw)\.(?:js|mjs)(?:\?[^#]*)?$",
    re.IGNORECASE,
)
# Content-hashed immutable SPA bundle paths safe for Tier-1 shared cache even with ambient Cookie.
# Requires either Next.js build-hashed `/_next/static/` chunks OR an explicit 8+ hex content hash in the filename.
CONTENT_HASHED_STATIC_BUNDLE_RE: re.Pattern[str] = re.compile(
    r"(?:/_next/static/(?:chunks/|css/|media/|[^/?#]+/_(?:build|ssg)Manifest\.js$)|[.-][0-9a-f]{8,}\.(?:chunk\.)?(?:js|mjs|css|wasm)$)",
    re.IGNORECASE,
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
    # Preserve original query parameter order (repeated keys like ?v=1&v=2 vs ?v=2&v=1 can differ).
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


def parse_public_cache_ttl_secs(
    headers_lower: Dict[str, str],
    *,
    default_ttl_secs: int = 21_600,
    max_ttl_secs: int = 86_400,
    require_explicit_freshness: bool = False,
) -> int:
    """Validates HTTP response headers and returns safe TTL in seconds (0 = DO NOT CACHE)."""
    cc = headers_lower.get("cache-control", "").lower()
    pragma = headers_lower.get("pragma", "").lower()
    vary = headers_lower.get("vary", "").lower()

    if "set-cookie" in headers_lower:
        return 0
    if "no-cache" in pragma:
        return 0
    if any(tok in cc for tok in ("no-store", "no-cache", "private", "must-revalidate")):
        return 0

    if vary:
        vary_tokens = [t.strip() for t in vary.split(",") if t.strip()]
        # Reject Vary: Origin (and any non-accept-encoding Vary) under a URL-only cache key (RFC 9111).
        if any(t != "accept-encoding" for t in vary_tokens):
            return 0

    age_secs = 0
    raw_age = headers_lower.get("age", "").strip()
    if raw_age.isdigit():
        age_secs = int(raw_age)

    # RFC 9111: s-maxage takes precedence over max-age for shared caches regardless of order.
    m_shared = re.search(r"(?:^|,)\s*s-maxage=(\d+)", cc)
    m_max = re.search(r"(?:^|,)\s*max-age=(\d+)", cc)
    if m_shared or m_max:
        lifetime = int((m_shared or m_max).group(1))
        remaining = lifetime - age_secs
        return min(remaining, max_ttl_secs) if remaining > 0 else 0

    if "expires" in headers_lower:
        try:
            exp_dt = email.utils.parsedate_to_datetime(headers_lower["expires"])
            ttl = int(exp_dt.timestamp() - time.time()) - age_secs
            return min(ttl, max_ttl_secs) if ttl > 0 else 0
        except Exception:
            return 0

    if require_explicit_freshness:
        return 0

    remaining = default_ttl_secs - age_secs
    return min(remaining, max_ttl_secs) if remaining > 0 else 0


def has_public_or_immutable_cache_control(headers_lower: Dict[str, str]) -> bool:
    """Returns True when `Cache-Control` explicitly contains a `public` or `immutable` token."""
    cc = headers_lower.get("cache-control", "").lower()
    if not cc:
        return False
    tokens = {tok.strip().split("=", 1)[0].strip() for tok in cc.split(",") if tok.strip()}
    return "public" in tokens or "immutable" in tokens


def _vary_has_cookie(headers_lower: Dict[str, str]) -> bool:
    vary = headers_lower.get("vary", "").lower()
    if not vary:
        return False
    return any(tok.strip() == "cookie" for tok in vary.split(","))


def _cookie_scoped_ephemeral_key(canonical_url: str, req_headers_lower: Dict[str, str]) -> str:
    cookie_val = req_headers_lower.get("cookie", "")
    digest = hashlib.sha256(cookie_val.encode("utf-8")).hexdigest()[:16]
    return f"{canonical_url}#ck={digest}"


def parse_ephemeral_context_ttl_secs(
    headers_lower: Dict[str, str],
    *,
    default_ttl_secs: int = 300,
    max_ttl_secs: int = 3_600,
) -> int:
    """
    RFC 9111 Tier-2 (Per-Context Ephemeral RAM) freshness parser.
    Allows `Cache-Control: private, max-age=...` and `Vary: Cookie` (scoped by cookie digest)
    because entries live strictly inside a single `BrowserContext` and are destroyed on close.
    Rejects `Set-Cookie`, `no-store`, `no-cache`, `Pragma: no-cache`, `Vary: *`, and `Vary: Origin`.
    """
    cc = headers_lower.get("cache-control", "").lower()
    pragma = headers_lower.get("pragma", "").lower()
    vary = headers_lower.get("vary", "").lower()

    if "set-cookie" in headers_lower:
        return 0
    if "no-cache" in pragma:
        return 0
    if any(tok in cc for tok in ("no-store", "no-cache")):
        return 0
    if vary:
        vary_tokens = [t.strip() for t in vary.split(",") if t.strip()]
        if any(t not in ("accept-encoding", "cookie") for t in vary_tokens):
            return 0

    age_secs = 0
    raw_age = headers_lower.get("age", "").strip()
    if raw_age.isdigit():
        age_secs = int(raw_age)

    m_max = re.search(r"(?:^|,)\s*max-age=(\d+)", cc)
    if m_max:
        lifetime = int(m_max.group(1))
        remaining = lifetime - age_secs
        return min(remaining, max_ttl_secs) if remaining > 0 else 0

    if "expires" in headers_lower:
        try:
            exp_dt = email.utils.parsedate_to_datetime(headers_lower["expires"])
            ttl = int(exp_dt.timestamp() - time.time()) - age_secs
            return min(ttl, max_ttl_secs) if ttl > 0 else 0
        except Exception:
            return 0

    remaining = default_ttl_secs - age_secs
    return min(remaining, max_ttl_secs) if remaining > 0 else 0


@dataclass
class SessionBandwidthStats:
    """Per-worker session counters compatible with Proxy Guard `/api/v1/proxies/report`."""

    session_id: str
    cache_hits: int = 0
    ephemeral_cache_hits: int = 0
    cache_misses: int = 0
    cache_bytes_saved: int = 0
    ephemeral_cache_bytes_saved: int = 0
    images_placeholder_count: int = 0
    images_placeholder_bytes_saved: int = 0
    media_font_blocked_count: int = 0
    media_font_bytes_saved: int = 0
    service_worker_stubbed_count: int = 0
    service_worker_bytes_saved: int = 0

    @property
    def total_blocked_requests(self) -> int:
        return (
            self.images_placeholder_count
            + self.media_font_blocked_count
            + self.service_worker_stubbed_count
        )

    @property
    def total_bytes_saved(self) -> int:
        return (
            self.cache_bytes_saved
            + self.images_placeholder_bytes_saved
            + self.media_font_bytes_saved
            + self.service_worker_bytes_saved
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
            "cache_hits": self.cache_hits,
            "cache_bytes_saved": self.cache_bytes_saved,
            "requests_blocked": self.total_blocked_requests,
            "bytes_saved": self.total_bytes_saved,
        }
        if latency_ms is not None:
            payload["latency_ms"] = max(0, int(latency_ms))
        return payload


@dataclass
class CachePolicyConfig:
    """Configuration for cross-worker bundle caching and selective image optimization."""

    cache_dir: Path = field(default_factory=lambda: Path("./cache/shared_bundles"))
    max_disk_mb: int = 512
    max_ram_mb: int = 64
    max_ephemeral_ram_mb: int = 32
    max_single_asset_bytes: int = 6 * 1024 * 1024
    default_ttl_secs: int = 21_600
    max_ttl_secs: int = 86_400
    ephemeral_default_ttl_secs: int = 300
    ephemeral_max_ttl_secs: int = 3_600
    enable_ephemeral_context_cache: bool = True
    cache_all_third_party_static_bundles: bool = False
    extra_cacheable_domains: Tuple[str, ...] = ()
    extra_protected_domains: Tuple[str, ...] = ()
    block_decorative_images: bool = True
    image_block_mode: Literal["placeholder_1x1", "abort"] = "placeholder_1x1"
    estimated_saved_bytes_per_image: int = 45_000
    estimated_saved_bytes_per_media_font: int = 120_000
    estimated_saved_bytes_per_service_worker: int = 850_000
    block_media_and_fonts: bool = True
    stub_service_workers: bool = True
    inject_autoplay_kill_script: bool = True


@dataclass
class CachedAssetRecord:
    body: bytes
    headers: Dict[str, str]
    expires_at_ms: float


class ContextEphemeralRamCache:
    """
    Tier-2 Per-`BrowserContext` Ephemeral RAM LRU Cache (`LEAK-1`).
    Restores in-session HTTP caching disabled by Playwright's `Page.setCacheDisabled`
    for same-origin static assets carrying `Cache-Control: private, max-age=...` or
    ambient first-party cookies. Destroyed automatically when the context closes;
    never written to disk and never shared across worker sessions.
    """

    def __init__(self, *, max_ram_mb: int = 32, max_single_asset_bytes: int = 6 * 1024 * 1024) -> None:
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
        if not body or ttl_secs <= 0 or len(body) > self.max_single_asset_bytes:
            return False
        size = len(body)
        if size > self.max_ram_bytes // 2:
            return False
        now_ms = time.time() * 1000.0
        target_expires_ms = (
            expires_at_ms if expires_at_ms is not None else now_ms + (ttl_secs * 1000.0)
        )
        if target_expires_ms <= now_ms:
            return False
        safe_headers = {
            h: headers[h]
            for h in SAFE_REPLAY_HEADERS
            if h in headers and "\r" not in headers[h] and "\n" not in headers[h]
        }
        record = CachedAssetRecord(body=body, headers=safe_headers, expires_at_ms=target_expires_ms)
        with self._lock:
            old = self._lru.pop(canonical_url, None)
            if old is not None:
                self._ram_bytes -= len(old.body)
            while self._lru and (self._ram_bytes + size > self.max_ram_bytes):
                _, evicted = self._lru.popitem(last=False)
                self._ram_bytes -= len(evicted.body)
            self._lru[canonical_url] = record
            self._ram_bytes += size
        return True

    def clear(self) -> None:
        with self._lock:
            self._lru.clear()
            self._ram_bytes = 0


class SharedAssetDiskStore:
    """
    Multi-process & multi-thread safe 2-tier (RAM LRU + sharded NTFS/POSIX disk) asset store.
    Share a single instance across threads in one Python process, or point multiple worker
    processes at the same `cache_dir`.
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

    def get(self, canonical_url: str) -> Optional[CachedAssetRecord]:
        rec = self.get_ram(canonical_url)
        if rec is not None:
            return rec

        key = self.key_for_url(canonical_url)
        now_ms = time.time() * 1000.0
        rec_path = self._record_path_for_key(key)
        if not rec_path.is_file():
            return None

        try:
            blob = rec_path.read_bytes()
            if len(blob) < 4:
                return None
            meta_len = struct.unpack(">I", blob[:4])[0]
            if meta_len == 0 or 4 + meta_len >= len(blob):
                return None
            meta = json.loads(blob[4 : 4 + meta_len].decode("utf-8"))
            expires_at_ms = float(meta.get("expiresAtMs", 0))
            if expires_at_ms <= now_ms:
                return None
            body = blob[4 + meta_len :]
            if not body or len(body) > self.max_single_asset_bytes:
                return None
            raw_hdrs = meta.get("headers") or {}
            headers = {str(k).lower(): str(v) for k, v in raw_hdrs.items() if k and v}
            record = CachedAssetRecord(body=body, headers=headers, expires_at_ms=expires_at_ms)
            self._put_ram(key, record)
            return record
        except OSError:
            return None
        except (ValueError, TypeError, struct.error):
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
        if not body or ttl_secs <= 0 or len(body) > self.max_single_asset_bytes:
            return False

        now_ms = time.time() * 1000.0
        target_expires_ms = (
            expires_at_ms if expires_at_ms is not None else now_ms + (ttl_secs * 1000.0)
        )
        if target_expires_ms <= now_ms:
            return False

        key = self.key_for_url(canonical_url)
        expires_at_ms = target_expires_ms
        safe_headers = {
            h: headers[h]
            for h in SAFE_REPLAY_HEADERS
            if h in headers and "\r" not in headers[h] and "\n" not in headers[h]
        }
        record = CachedAssetRecord(body=body, headers=safe_headers, expires_at_ms=expires_at_ms)
        self._put_ram(key, record)

        rec_path = self._record_path_for_key(key)
        rec_path.parent.mkdir(parents=True, exist_ok=True)
        unique_tmp = f".{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
        tmp_path = rec_path.with_name(rec_path.name + unique_tmp)

        try:
            meta_bytes = json.dumps(
                {
                    "url": canonical_url,
                    "expiresAtMs": expires_at_ms,
                    "sizeBytes": len(body),
                    "headers": safe_headers,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            # Publish metadata + body together in one atomic rename (zero torn reads).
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

    def is_public_json_endpoint(self, raw_url: str) -> bool:
        return any(pat.search(raw_url) is not None for pat in DEFAULT_PUBLIC_JSON_CACHE_PATTERNS)

    def is_eligible_static_bundle(self, host: str, clean_path_lower: str) -> bool:
        if not clean_path_lower.endswith(STATIC_BUNDLE_EXTENSIONS):
            return False
        if self.config.cache_all_third_party_static_bundles:
            return True
        return _host_matches(host, self.cacheable_domains)

    @staticmethod
    def is_content_hashed_static_bundle(clean_path_lower: str) -> bool:
        return (
            clean_path_lower.endswith(STATIC_BUNDLE_EXTENSIONS)
            and CONTENT_HASHED_STATIC_BUNDLE_RE.search(clean_path_lower) is not None
        )

    @staticmethod
    def is_any_static_bundle_path(clean_path_lower: str) -> bool:
        return clean_path_lower.endswith(STATIC_BUNDLE_EXTENSIONS)

    @staticmethod
    def is_service_worker_script(raw_url: str) -> bool:
        return SCOPED_SERVICE_WORKER_ROUTE_RE.search(raw_url) is not None

    @staticmethod
    def is_decorative_image_request(method: str, resource_type: str, clean_path_lower: str) -> bool:
        """Only match GET image subresources — never POST uploads or document navigations."""
        return (
            method.upper() == "GET"
            and resource_type == "image"
            and (clean_path_lower.endswith(RASTER_IMAGE_EXTENSIONS) or resource_type == "image")
        )

    @staticmethod
    def is_media_or_font_request(method: str, resource_type: str) -> bool:
        return method.upper() == "GET" and resource_type in ("media", "font")

    @staticmethod
    def placeholder_for_image(clean_path_lower: str) -> Tuple[str, bytes]:
        if clean_path_lower.endswith(".svg"):
            return "image/svg+xml", EMPTY_SVG_BYTES
        if clean_path_lower.endswith(".gif"):
            return "image/gif", TRANSPARENT_1X1_GIF
        return "image/png", TRANSPARENT_1X1_PNG

    def validate_capturable_response(
        self,
        *,
        raw_url: str,
        method: str,
        status: int,
        req_headers_lower: Dict[str, str],
        resp_headers_lower: Dict[str, str],
    ) -> Optional[Tuple[str, int]]:
        """
        Tier-1 (Cross-Worker Shared Disk+RAM) RFC 9111 validation (`LEAK-1`).
        Returns `(canonical_url, ttl_secs)` when a natively completed browser response is
        100% safe to share across workers; returns `None` otherwise.

        Ambient first-party `Cookie` headers on static bundles (e.g. `cf_clearance`, `_cfuvid`
        on same-origin `/_next/static/chunks/*.js`) are allowed ONLY when the server response
        contains no `Set-Cookie`, no `private`/`no-store`/`no-cache`/`must-revalidate`, no
        `Vary: Cookie`/`Origin`/`*`, AND either advertises `Cache-Control: public`/`immutable`
        or matches a content-hashed static bundle path.
        """
        if method.upper() != "GET" or status != 200:
            return None
        if req_headers_lower.get("authorization") or req_headers_lower.get("range"):
            return None

        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        lower_url = raw_url.lower()
        clean_path_lower = parts.path.lower()

        if self.is_protected(host, lower_url) or self.is_service_worker_script(raw_url):
            return None

        has_cookie = bool(req_headers_lower.get("cookie"))
        is_json_catalog = self.is_public_json_endpoint(raw_url)
        is_hashed_bundle = self.is_content_hashed_static_bundle(clean_path_lower)
        is_static_bundle = self.is_eligible_static_bundle(host, clean_path_lower) or is_hashed_bundle

        # JSON catalog endpoints must remain strictly uncredentialed (no Cookie).
        if has_cookie and is_json_catalog:
            is_json_catalog = False
        if not (is_json_catalog or is_static_bundle):
            return None

        ctype = resp_headers_lower.get("content-type", "").lower()
        if "text/html" in ctype:
            return None
        if is_static_bundle and ctype and not any(tok in ctype for tok in ALLOWED_STATIC_CONTENT_TYPES):
            return None
        if is_json_catalog and "json" not in ctype:
            return None

        if has_cookie and not (
            has_public_or_immutable_cache_control(resp_headers_lower) or is_hashed_bundle
        ):
            return None

        ttl_secs = parse_public_cache_ttl_secs(
            resp_headers_lower,
            default_ttl_secs=self.config.default_ttl_secs,
            max_ttl_secs=self.config.max_ttl_secs,
            require_explicit_freshness=has_cookie,
        )
        if ttl_secs <= 0:
            return None

        canonical = canonicalize_cache_url(raw_url)
        return canonical, ttl_secs

    def validate_ephemeral_response(
        self,
        *,
        raw_url: str,
        method: str,
        status: int,
        req_headers_lower: Dict[str, str],
        resp_headers_lower: Dict[str, str],
    ) -> Optional[Tuple[str, int]]:
        """
        Tier-2 (Per-Context Ephemeral RAM) validation (`LEAK-1`).
        Captures same-origin static assets with `Cache-Control: private, max-age=...` or ambient
        cookies strictly inside this `BrowserContext`'s RAM (never written to disk or shared).
        """
        if not self.config.enable_ephemeral_context_cache:
            return None
        if method.upper() != "GET" or status != 200:
            return None
        if req_headers_lower.get("authorization") or req_headers_lower.get("range"):
            return None

        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        lower_url = raw_url.lower()
        clean_path_lower = parts.path.lower()

        if (
            self.is_protected(host, lower_url)
            or self.is_service_worker_script(raw_url)
            or not self.is_any_static_bundle_path(clean_path_lower)
        ):
            return None

        ctype = resp_headers_lower.get("content-type", "").lower()
        if "text/html" in ctype:
            return None
        if ctype and not any(tok in ctype for tok in ALLOWED_STATIC_CONTENT_TYPES):
            return None

        ttl_secs = parse_ephemeral_context_ttl_secs(
            resp_headers_lower,
            default_ttl_secs=self.config.ephemeral_default_ttl_secs,
            max_ttl_secs=self.config.ephemeral_max_ttl_secs,
        )
        if ttl_secs <= 0:
            return None

        canonical = canonicalize_cache_url(raw_url)
        if _vary_has_cookie(resp_headers_lower):
            canonical = _cookie_scoped_ephemeral_key(canonical, req_headers_lower)
        return canonical, ttl_secs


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
    - `("continue", "", "")`
    - `("sw_stub", "", clean_path_lower)`
    - `("cache", canonical_url, clean_path_lower)`
    - `("image", "", clean_path_lower)`

    `Authorization` and `Range` skip cache lookup; ambient first-party `Cookie` headers are
    permitted for Dual-Tier static bundle lookup (`LEAK-1`) while JSON catalog endpoints remain
    strictly uncredentialed.
    """
    parts = urlsplit(raw_url)
    host = (parts.hostname or "").lower()
    lower_url = raw_url.lower()
    clean_path_lower = parts.path.lower()

    # 1. Hard safety bypass: CAPTCHA, ThreatMetrix, Turnstile, MFA/QR, navigations & non-GET never touched.
    if method.upper() != "GET" or resource_type == "document" or evaluator.is_protected(host, lower_url):
        return "continue", "", clean_path_lower

    # 2. Anti-Bot-Safe Service Worker No-Op Stub (LEAK-3): stops Workbox precache while preserving SW API.
    if cfg.stub_service_workers and evaluator.is_service_worker_script(raw_url):
        return "sw_stub", "", clean_path_lower

    # 3. Check Dual-Tier Cache (Tier-1 Shared Disk+RAM + Tier-2 Per-Context RAM).
    has_hard_bypass_hdrs = bool(req_hdrs.get("authorization") or req_hdrs.get("range"))
    has_cookie = bool(req_hdrs.get("cookie"))
    if has_complete_hdrs and not has_hard_bypass_hdrs:
        is_json_cat = (not has_cookie) and evaluator.is_public_json_endpoint(raw_url)
        is_static_candidate = (
            evaluator.is_eligible_static_bundle(host, clean_path_lower)
            or evaluator.is_content_hashed_static_bundle(clean_path_lower)
            or (cfg.enable_ephemeral_context_cache and evaluator.is_any_static_bundle_path(clean_path_lower))
        )
        if is_static_candidate or is_json_cat:
            return "cache", canonicalize_cache_url(raw_url), clean_path_lower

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
) -> Optional[Tuple[str, str, int, float]]:
    """
    Shared pre-body Dual-Tier capture validation for sync and async `context.on("response")` handlers.
    Returns `(tier, canonical_url, ttl_secs, expires_at_ms)` where `tier` is `"shared"` or
    `"ephemeral"`, or `None` when the response must not be cached.
    """
    if not (req_complete and resp_complete):
        return None
    tier = "shared"
    verdict = evaluator.validate_capturable_response(
        raw_url=raw_url,
        method=method,
        status=status,
        req_headers_lower=req_hdrs,
        resp_headers_lower=resp_hdrs,
    )
    if verdict is None:
        verdict = evaluator.validate_ephemeral_response(
            raw_url=raw_url,
            method=method,
            status=status,
            req_headers_lower=req_hdrs,
            resp_headers_lower=resp_hdrs,
        )
        if verdict is None:
            return None
        tier = "ephemeral"
    canonical, ttl_secs = verdict
    expires_at_ms = (time.time() + ttl_secs) * 1000.0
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
    ephemeral: bool = False,
) -> Dict[str, str]:
    stats.cache_hits += 1
    stats.cache_bytes_saved += len(cached.body)
    if ephemeral:
        stats.ephemeral_cache_hits += 1
        stats.ephemeral_cache_bytes_saved += len(cached.body)
    hdrs = dict(cached.headers)
    hdrs.setdefault("content-type", guess_content_type(clean_path_lower))
    return hdrs


def _build_sw_stub_outcome(
    cfg: CachePolicyConfig,
    stats: SessionBandwidthStats,
) -> Tuple[Dict[str, str], bytes]:
    stats.service_worker_stubbed_count += 1
    stats.service_worker_bytes_saved += cfg.estimated_saved_bytes_per_service_worker
    return (
        {
            "content-type": "application/javascript; charset=utf-8",
            "cache-control": "no-cache",
            "service-worker-allowed": "/",
        },
        SERVICE_WORKER_NOOP_STUB_BYTES,
    )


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


def attach_shared_cache_sync(
    context: Any,
    *,
    session_id: str,
    config: Optional[CachePolicyConfig] = None,
    store: Optional[SharedAssetDiskStore] = None,
) -> SessionBandwidthStats:
    """
    Attaches scoped cross-worker bundle caching, selective image placeholder guard,
    and passive native-TLS response capture to a synchronous Camoufox / Playwright `BrowserContext`.
    """
    cfg = config or CachePolicyConfig()
    disk_store = store or SharedAssetDiskStore(
        cfg.cache_dir,
        max_disk_mb=cfg.max_disk_mb,
        max_ram_mb=cfg.max_ram_mb,
        max_single_asset_bytes=cfg.max_single_asset_bytes,
    )
    evaluator = _PolicyEvaluator(cfg)
    stats = SessionBandwidthStats(session_id=session_id)
    ephemeral_cache = (
        ContextEphemeralRamCache(
            max_ram_mb=cfg.max_ephemeral_ram_mb,
            max_single_asset_bytes=cfg.max_single_asset_bytes,
        )
        if cfg.enable_ephemeral_context_cache
        else None
    )
    locally_fulfilled_req_ids: "OrderedDict[int, None]" = OrderedDict()

    def _mark_locally_fulfilled(req_obj: Any) -> None:
        rid = id(req_obj)
        locally_fulfilled_req_ids[rid] = None
        if len(locally_fulfilled_req_ids) > 1024:
            locally_fulfilled_req_ids.popitem(last=False)

    if cfg.inject_autoplay_kill_script:
        context.add_init_script(MEDIA_AUTOPLAY_GUARD_INIT_SCRIPT)

    if cfg.block_media_and_fonts:
        def _handle_media_font(route: Any) -> None:
            req = route.request
            host = (urlsplit(req.url).hostname or "").lower()
            if not evaluator.is_media_or_font_request(req.method, req.resource_type) or evaluator.is_protected(
                host, req.url.lower()
            ):
                route.continue_()
                return
            stats.media_font_blocked_count += 1
            stats.media_font_bytes_saved += cfg.estimated_saved_bytes_per_media_font
            route.abort("blockedbyclient")

        context.route(SCOPED_MEDIA_FONT_BLOCK_RE, _handle_media_font)

    def _read_headers_sync(obj: Any) -> Tuple[Dict[str, str], bool]:
        if hasattr(obj, "all_headers"):
            try:
                raw = obj.all_headers() or {}
                return {k.lower(): v for k, v in raw.items()}, True
            except Exception:
                return {}, False
        return {k.lower(): v for k, v in (obj.headers or {}).items()}, False

    def _handle_static_or_image(route: Any) -> None:
        req = route.request
        req_hdrs, has_complete_hdrs = _read_headers_sync(req)
        action, canonical, clean_path_lower = _classify_route_action(
            evaluator, cfg, req.url, req.method, req.resource_type, req_hdrs, has_complete_hdrs
        )
        if action == "sw_stub":
            hdrs, payload = _build_sw_stub_outcome(cfg, stats)
            _mark_locally_fulfilled(req)
            route.fulfill(status=200, headers=hdrs, body=payload)
            return
        if action == "cache":
            cached = disk_store.get(canonical)
            from_ephemeral = False
            if cached is None and ephemeral_cache is not None:
                cached = ephemeral_cache.get(canonical)
                if cached is None:
                    cached = ephemeral_cache.get(_cookie_scoped_ephemeral_key(canonical, req_hdrs))
                from_ephemeral = cached is not None
            if cached is not None:
                hdrs = _record_cache_hit_headers(
                    cached, stats, clean_path_lower, ephemeral=from_ephemeral
                )
                _mark_locally_fulfilled(req)
                route.fulfill(status=200, headers=hdrs, body=cached.body)
                return
            stats.cache_misses += 1
            # Let Camoufox/Firefox's own C++ TLS stack fetch natively (NEVER route.fetch()!).
            route.continue_()
            return
        if action == "image":
            placeholder = _build_image_guard_outcome(evaluator, cfg, stats, clean_path_lower)
            if placeholder is None:
                route.abort("blockedbyclient")
            else:
                hdrs, payload = placeholder
                _mark_locally_fulfilled(req)
                route.fulfill(status=200, headers=hdrs, body=payload)
            return
        route.continue_()

    def _on_response(resp: Any) -> None:
        try:
            req = resp.request
            if locally_fulfilled_req_ids.pop(id(req), ...) is not ...:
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
            if tier == "shared":
                if disk_store.get(canonical) is not None:
                    return
            elif ephemeral_cache is None or ephemeral_cache.get(canonical) is not None:
                return
            body = resp.body()
            if time.time() * 1000.0 >= expires_at_ms:
                return
            resp_hdrs.setdefault("content-type", guess_content_type(urlsplit(resp.url).path))
            if tier == "shared":
                disk_store.put(canonical, body, resp_hdrs, ttl_secs, expires_at_ms=expires_at_ms)
            elif ephemeral_cache is not None:
                ephemeral_cache.put(canonical, body, resp_hdrs, ttl_secs, expires_at_ms=expires_at_ms)
        except Exception:
            # Target closed or body evicted by browser; ignore quietly.
            pass

    context.route(SCOPED_STATIC_AND_IMAGE_ROUTE_RE, _handle_static_or_image)
    context.route(SCOPED_ORGSEARCH_ROUTE_RE, _handle_static_or_image)
    context.on("response", _on_response)
    if ephemeral_cache is not None and hasattr(context, "on"):
        try:
            context.on("close", lambda *_: ephemeral_cache.clear())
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
    Attaches Dual-Tier bundle caching, anti-bot-safe Service Worker no-op stub, selective image
    placeholder guard, and passive native-TLS response capture to an asynchronous `AsyncCamoufox`
    / Playwright `BrowserContext`.
    """
    cfg = config or CachePolicyConfig()
    disk_store = store or SharedAssetDiskStore(
        cfg.cache_dir,
        max_disk_mb=cfg.max_disk_mb,
        max_ram_mb=cfg.max_ram_mb,
        max_single_asset_bytes=cfg.max_single_asset_bytes,
    )
    evaluator = _PolicyEvaluator(cfg)
    stats = SessionBandwidthStats(session_id=session_id)
    ephemeral_cache = (
        ContextEphemeralRamCache(
            max_ram_mb=cfg.max_ephemeral_ram_mb,
            max_single_asset_bytes=cfg.max_single_asset_bytes,
        )
        if cfg.enable_ephemeral_context_cache
        else None
    )
    locally_fulfilled_req_ids: "OrderedDict[int, None]" = OrderedDict()

    def _mark_locally_fulfilled(req_obj: Any) -> None:
        rid = id(req_obj)
        locally_fulfilled_req_ids[rid] = None
        if len(locally_fulfilled_req_ids) > 1024:
            locally_fulfilled_req_ids.popitem(last=False)

    if cfg.inject_autoplay_kill_script:
        await context.add_init_script(MEDIA_AUTOPLAY_GUARD_INIT_SCRIPT)

    if cfg.block_media_and_fonts:
        async def _handle_media_font(route: Any) -> None:
            req = route.request
            host = (urlsplit(req.url).hostname or "").lower()
            if not evaluator.is_media_or_font_request(req.method, req.resource_type) or evaluator.is_protected(
                host, req.url.lower()
            ):
                await route.continue_()
                return
            stats.media_font_blocked_count += 1
            stats.media_font_bytes_saved += cfg.estimated_saved_bytes_per_media_font
            await route.abort("blockedbyclient")

        await context.route(SCOPED_MEDIA_FONT_BLOCK_RE, _handle_media_font)

    async def _read_headers_async(obj: Any) -> Tuple[Dict[str, str], bool]:
        if hasattr(obj, "all_headers"):
            try:
                raw = await obj.all_headers()
                return {k.lower(): v for k, v in (raw or {}).items()}, True
            except Exception:
                return {}, False
        return {k.lower(): v for k, v in (obj.headers or {}).items()}, False

    async def _handle_static_or_image(route: Any) -> None:
        req = route.request
        req_hdrs, has_complete_hdrs = await _read_headers_async(req)
        action, canonical, clean_path_lower = _classify_route_action(
            evaluator, cfg, req.url, req.method, req.resource_type, req_hdrs, has_complete_hdrs
        )
        if action == "sw_stub":
            hdrs, payload = _build_sw_stub_outcome(cfg, stats)
            _mark_locally_fulfilled(req)
            await route.fulfill(status=200, headers=hdrs, body=payload)
            return
        if action == "cache":
            cached = disk_store.get_ram(canonical)
            from_ephemeral = False
            if cached is None:
                cached = await asyncio.to_thread(disk_store.get, canonical)
            if cached is None and ephemeral_cache is not None:
                cached = ephemeral_cache.get(canonical)
                if cached is None:
                    cached = ephemeral_cache.get(_cookie_scoped_ephemeral_key(canonical, req_hdrs))
                from_ephemeral = cached is not None
            if cached is not None:
                hdrs = _record_cache_hit_headers(
                    cached, stats, clean_path_lower, ephemeral=from_ephemeral
                )
                _mark_locally_fulfilled(req)
                await route.fulfill(status=200, headers=hdrs, body=cached.body)
                return
            stats.cache_misses += 1
            await route.continue_()
            return
        if action == "image":
            placeholder = _build_image_guard_outcome(evaluator, cfg, stats, clean_path_lower)
            if placeholder is None:
                await route.abort("blockedbyclient")
            else:
                hdrs, payload = placeholder
                _mark_locally_fulfilled(req)
                await route.fulfill(status=200, headers=hdrs, body=payload)
            return
        await route.continue_()

    async def _on_response(resp: Any) -> None:
        try:
            req = resp.request
            if locally_fulfilled_req_ids.pop(id(req), ...) is not ...:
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
            if tier == "shared":
                if disk_store.get_ram(canonical) is not None:
                    return
                if await asyncio.to_thread(disk_store.get, canonical) is not None:
                    return
            elif ephemeral_cache is None or ephemeral_cache.get(canonical) is not None:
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
            elif ephemeral_cache is not None:
                ephemeral_cache.put(canonical, body, resp_hdrs, ttl_secs, expires_at_ms=expires_at_ms)
        except Exception:
            pass

    await context.route(SCOPED_STATIC_AND_IMAGE_ROUTE_RE, _handle_static_or_image)
    await context.route(SCOPED_ORGSEARCH_ROUTE_RE, _handle_static_or_image)
    context.on("response", _on_response)
    if ephemeral_cache is not None and hasattr(context, "on"):
        try:
            context.on("close", lambda *_: ephemeral_cache.clear())
        except Exception:
            pass
    return stats


@dataclass
class ProxyLeaseInfo:
    """Structured lease returned by `lease_proxy_guard_session` with optional cached `exit_ip`."""

    proxy_id: str
    playwright_config: Dict[str, str]
    exit_ip: Optional[str] = None
    clean_score: Optional[int] = None

    @property
    def geoip_param(self) -> Any:
        """
        Passes cached `exit_ip` directly to `Camoufox(geoip=lease.geoip_param)` (0 RESI bytes,
        300-800ms faster boot), falling back to `True` only when no Exit IP is cached yet (`LEAK-4`).
        """
        return self.exit_ip if self.exit_ip else True


def lease_proxy_guard_session(
    gateway_base_url: str,
    *,
    pool: str = "residential",
    country: Optional[str] = None,
    session_id: Optional[str] = None,
    provider: Optional[str] = "sheerid",
    exclude_ids: Optional[Sequence[str]] = None,
    api_headers: Optional[Dict[str, str]] = None,
    timeout_secs: float = 10.0,
) -> ProxyLeaseInfo:
    """
    Leases a proxy from Proxy Guard (`/proxies/lease`) and returns `ProxyLeaseInfo` containing
    `playwright_config` (`http://...:3128` interceptor bridge) and cached sticky `exit_ip`
    so Camoufox can pass `geoip=lease.geoip_param` at 0 RESI bytes (`LEAK-4`).
    """
    url = f"{gateway_base_url.rstrip('/')}/proxies/lease"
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

    proxy_id = str((data.get("proxy") or {}).get("id") or "").strip()
    pw_cfg = data.get("playwright_config") or {}
    if not pw_cfg.get("server"):
        raise RuntimeError("Proxy Guard response missing playwright_config.server")
    if not proxy_id:
        raise RuntimeError("Proxy Guard response missing proxy.id")
    raw_exit_ip = data.get("exit_ip") or data.get("geoip_hint")
    exit_ip = str(raw_exit_ip).strip() if raw_exit_ip else None
    raw_score = data.get("clean_score")
    clean_score = int(raw_score) if isinstance(raw_score, (int, float)) else None
    return ProxyLeaseInfo(
        proxy_id=proxy_id,
        playwright_config=pw_cfg,
        exit_ip=exit_ip or None,
        clean_score=clean_score,
    )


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
    Backward-compatible wrapper returning `(leased_proxy_id, playwright_proxy_dict)`.
    Prefer `lease_proxy_guard_session(...)` when you also want `lease.geoip_param` (`exit_ip`).
    """
    lease = lease_proxy_guard_session(
        gateway_base_url,
        pool=pool,
        country=country,
        session_id=session_id,
        provider=provider,
        exclude_ids=exclude_ids,
        api_headers=api_headers,
        timeout_secs=timeout_secs,
    )
    return lease.proxy_id, lease.playwright_config


def should_retry_after_http_status(
    status_code: int,
    consecutive_403: int,
    *,
    max_consecutive_403: int = 2,
) -> bool:
    """
    Fail-fast retry guard (`LEAK-6`):
    - HTTP 429 is an IP rate limit -> rotate Exit IP + backoff and retry.
    - HTTP 403 across `max_consecutive_403` (default 2) consecutive Exit IPs indicates a
      TLS/JS fingerprint or payload block -> fail fast to avoid burning 5x RESI bandwidth.
    """
    if status_code == 429:
        return True
    if status_code == 403:
        return consecutive_403 < max_consecutive_403
    return status_code in (408, 500, 502, 503, 504)


def report_proxy_guard_session(
    gateway_base_url: str,
    *,
    proxy_id: str,
    stats: SessionBandwidthStats,
    success: bool,
    status_code: Optional[int] = None,
    provider: Optional[str] = None,
    exit_ip: Optional[str] = None,
    api_headers: Optional[Dict[str, str]] = None,
    timeout_secs: float = 8.0,
) -> Dict[str, Any]:
    """
    Reports session outcome to Proxy Guard (`/proxies/report`) with `via_interceptor=True`,
    optional `exit_ip` (populates 15-min sticky GeoIP cache, `LEAK-4`), and optional
    `status_code`/`provider` (drives `consecutive_403_by_provider` fail-fast, `LEAK-6`).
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
        payload["provider"] = provider.strip().lower()
    if exit_ip:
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


_IN_PAGE_FETCH_JS: str = """
async ({ url, method, headers, body, credentials, timeoutMs }) => {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const init = { method, headers, credentials, signal: controller.signal };
    if (body !== null && body !== undefined && method !== 'GET' && method !== 'HEAD') {
      init.body = body;
    }
    const resp = await fetch(url, init);
    const text = await resp.text();
    const outHeaders = {};
    resp.headers.forEach((v, k) => { outHeaders[k.toLowerCase()] = v; });
    return { status: resp.status, ok: resp.ok, headers: outHeaders, text };
  } finally {
    clearTimeout(timer);
  }
}
"""


def _prepare_in_page_fetch_args(
    url: str,
    method: str,
    headers: Optional[Dict[str, str]],
    json_body: Any,
    body: Optional[str],
    credentials: str,
    timeout_ms: int,
) -> Dict[str, Any]:
    hdrs = dict(headers or {})
    payload = body
    if json_body is not None:
        payload = json.dumps(json_body)
        if not any(k.lower() == "content-type" for k in hdrs):
            hdrs["Content-Type"] = "application/json"
    return {
        "url": url,
        "method": method.upper(),
        "headers": hdrs,
        "body": payload,
        "credentials": credentials,
        "timeoutMs": max(1_000, int(timeout_ms)),
    }


def _finalize_in_page_fetch_result(raw: Dict[str, Any]) -> Dict[str, Any]:
    text = str(raw.get("text") or "")
    parsed_json: Any = None
    if text:
        try:
            parsed_json = json.loads(text)
        except ValueError:
            parsed_json = None
    return {
        "status": int(raw.get("status") or 0),
        "ok": bool(raw.get("ok")),
        "headers": dict(raw.get("headers") or {}),
        "text": text,
        "json": parsed_json,
    }


def in_page_fetch_sync(
    page: Any,
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    json_body: Any = None,
    body: Optional[str] = None,
    credentials: str = "include",
    timeout_ms: int = 30_000,
) -> Dict[str, Any]:
    """
    Hybrid Bootstrap + In-Page `fetch()` helper (Sync):
    Executes step 2-3 API calls directly inside the already-bootstrapped Camoufox tab so
    requests reuse the exact TLS socket, HTTP/2 frame, Cookie jar, and JS context at
    65-85% lower RESI bandwidth than loading full HTML/JS pages per step.
    """
    args = _prepare_in_page_fetch_args(
        url, method, headers, json_body, body, credentials, timeout_ms
    )
    raw = page.evaluate(_IN_PAGE_FETCH_JS, args)
    return _finalize_in_page_fetch_result(raw)


async def in_page_fetch_async(
    page: Any,
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    json_body: Any = None,
    body: Optional[str] = None,
    credentials: str = "include",
    timeout_ms: int = 30_000,
) -> Dict[str, Any]:
    """
    Hybrid Bootstrap + In-Page `fetch()` helper (Async):
    Executes step 2-3 API calls directly inside the already-bootstrapped AsyncCamoufox tab.
    """
    args = _prepare_in_page_fetch_args(
        url, method, headers, json_body, body, credentials, timeout_ms
    )
    raw = await page.evaluate(_IN_PAGE_FETCH_JS, args)
    return _finalize_in_page_fetch_result(raw)