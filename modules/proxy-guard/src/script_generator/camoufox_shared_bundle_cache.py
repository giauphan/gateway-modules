"""
Shared Cross-Worker Static Bundle & Selective Image Cache for Camoufox / Playwright.

Key Architecture Guarantees:
1. Zero Global Route (`context.route("**/*")` is NEVER registered):
   - Uses narrow compiled regex routes matching ONLY static bundle extensions
     (`.js`, `.mjs`, `.css`, `.wasm`, `.svg`, `.ico`), decorative raster images,
     and explicitly opted-in public lookup endpoints (`orgsearch.sheerid.net`).
   - HTML document navigations, XHR/Fetch verification POST/GET calls, OAuth token
     exchanges, and anti-bot challenges bypass Playwright routing completely,
     preserving the browser's native HTTP cache and event timing.
2. 100% Native Browser TLS & HTTP/2 Fingerprint (`route.fetch()` is NEVER used):
   - On a cache MISS, requests flow through `route.continue_()` so Camoufox's C++
     Firefox/NSS stack (or Chromium's BoringSSL stack) performs the real TLS 1.3
     handshake and HTTP/2 framing over Proxy Guard (`:3128`).
   - A passive `context.on("response", ...)` listener captures eligible `200 OK`
     static payloads after native download and atomically persists them to the
     cross-worker disk + RAM cache for all subsequent ephemeral browser profiles.
3. Hard Exclusion for All CAPTCHA, Challenge & Anti-Fraud Domains:
   - Never intercepts, blocks, stubs, or caches LexisNexis ThreatMetrix
     (`*.online-metrix.net`), Cloudflare Turnstile (`challenges.cloudflare.com`,
     `/cdn-cgi/`), hCaptcha, reCAPTCHA, Arkose/FunCaptcha, DataDome, PerimeterX,
     or MFA/QR image endpoints.
4. Zero-`onerror` Selective Image Guard:
   - Replaces uncached decorative banners/photos with a valid 1x1 transparent
     PNG/GIF/SVG matching the URL extension (`0` RESI bytes, `img.onload` succeeds
     cleanly without firing React/SSO `onerror` handlers), while letting all
     CAPTCHA/MFA/anti-fraud images load normally.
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

# Hardened Firefox / Camoufox `about:config` preferences silencing background Mozilla/SafeBrowsing
# downloads and speculative preconnects while keeping WebGL/Canvas/Audio/WebRTC stealth intact.
CAMOUFOX_RADIO_SILENCE_PREFS: Dict[str, Any] = {
    "media.gmp-provider.enabled": False,
    "media.gmp-gmpopenh264.enabled": False,
    "media.gmp-manager.url": "",
    "media.autoplay.default": 5,
    "media.autoplay.blocking_policy": 2,
    "media.mediasource.enabled": False,
    "app.update.auto": False,
    "app.update.enabled": False,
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

    remaining = default_ttl_secs - age_secs
    return min(remaining, max_ttl_secs) if remaining > 0 else 0


@dataclass
class SessionBandwidthStats:
    """Per-worker session counters compatible with Proxy Guard `/api/v1/proxies/report`."""

    session_id: str
    cache_hits: int = 0
    cache_misses: int = 0
    cache_bytes_saved: int = 0
    images_placeholder_count: int = 0
    images_placeholder_bytes_saved: int = 0
    media_font_blocked_count: int = 0
    media_font_bytes_saved: int = 0

    @property
    def total_blocked_requests(self) -> int:
        return self.images_placeholder_count + self.media_font_blocked_count

    @property
    def total_bytes_saved(self) -> int:
        return (
            self.cache_bytes_saved
            + self.images_placeholder_bytes_saved
            + self.media_font_bytes_saved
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
    max_single_asset_bytes: int = 6 * 1024 * 1024
    default_ttl_secs: int = 21_600
    max_ttl_secs: int = 86_400
    cache_all_third_party_static_bundles: bool = False
    extra_cacheable_domains: Tuple[str, ...] = ()
    extra_protected_domains: Tuple[str, ...] = ()
    block_decorative_images: bool = True
    image_block_mode: Literal["placeholder_1x1", "abort"] = "placeholder_1x1"
    estimated_saved_bytes_per_image: int = 45_000
    estimated_saved_bytes_per_media_font: int = 120_000
    block_media_and_fonts: bool = True
    inject_autoplay_kill_script: bool = True


@dataclass
class CachedAssetRecord:
    body: bytes
    headers: Dict[str, str]
    expires_at_ms: float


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
        Returns `(canonical_url, ttl_secs)` when a natively completed browser response is
        100% safe to share across workers; returns `None` otherwise.
        """
        if method.upper() != "GET" or status != 200:
            return None
        if (
            req_headers_lower.get("authorization")
            or req_headers_lower.get("cookie")
            or req_headers_lower.get("range")
        ):
            return None

        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        lower_url = raw_url.lower()
        clean_path_lower = parts.path.lower()

        if self.is_protected(host, lower_url):
            return None

        is_json_catalog = self.is_public_json_endpoint(raw_url)
        is_static_bundle = self.is_eligible_static_bundle(host, clean_path_lower)
        if not (is_json_catalog or is_static_bundle):
            return None

        ctype = resp_headers_lower.get("content-type", "").lower()
        if "text/html" in ctype:
            return None
        if is_static_bundle and ctype and not any(tok in ctype for tok in ALLOWED_STATIC_CONTENT_TYPES):
            return None
        if is_json_catalog and "json" not in ctype:
            return None

        ttl_secs = parse_public_cache_ttl_secs(
            resp_headers_lower,
            default_ttl_secs=self.config.default_ttl_secs,
            max_ttl_secs=self.config.max_ttl_secs,
        )
        if ttl_secs <= 0:
            return None

        canonical = canonicalize_cache_url(raw_url)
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
    - `("cache", canonical_url, clean_path_lower)`
    - `("image", "", clean_path_lower)`

    Sensitive headers (`Authorization`, `Cookie`, `Range`) only gate Step 2 (shared cache
    lookup/replay) so Step 3 (Selective Decorative Image Guard) still replaces same-origin
    decorative images on cookie-bearing sites with 1x1 transparent placeholders at 0 RESI bytes.
    """
    parts = urlsplit(raw_url)
    host = (parts.hostname or "").lower()
    lower_url = raw_url.lower()
    clean_path_lower = parts.path.lower()

    # 1. Hard safety bypass: CAPTCHA, ThreatMetrix, Turnstile, MFA/QR, navigations & non-GET never touched.
    if method.upper() != "GET" or resource_type == "document" or evaluator.is_protected(host, lower_url):
        return "continue", "", clean_path_lower

    # 2. Check Shared Cross-Worker Bundle / JSON Cache ONLY when uncredentialed and headers are complete.
    has_sensitive_req_hdrs = bool(
        req_hdrs.get("authorization") or req_hdrs.get("cookie") or req_hdrs.get("range")
    )
    if has_complete_hdrs and not has_sensitive_req_hdrs:
        is_json_cat = evaluator.is_public_json_endpoint(raw_url)
        is_bundle = evaluator.is_eligible_static_bundle(host, clean_path_lower)
        if is_bundle or is_json_cat:
            return "cache", canonicalize_cache_url(raw_url), clean_path_lower

    # 3. Selective Decorative Image Guard (zero `onerror` 1x1 transparent placeholder, GET image only).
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
) -> Optional[Tuple[str, int, float]]:
    """
    Shared pre-body capture validation for both sync and async `context.on("response")` handlers.
    Returns `(canonical_url, ttl_secs, expires_at_ms)` when safe to capture, or `None`.
    """
    if not (req_complete and resp_complete):
        return None
    verdict = evaluator.validate_capturable_response(
        raw_url=raw_url,
        method=method,
        status=status,
        req_headers_lower=req_hdrs,
        resp_headers_lower=resp_hdrs,
    )
    if verdict is None:
        return None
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
    return canonical, ttl_secs, expires_at_ms


def _record_cache_hit_headers(
    cached: CachedAssetRecord,
    stats: SessionBandwidthStats,
    clean_path_lower: str,
) -> Dict[str, str]:
    stats.cache_hits += 1
    stats.cache_bytes_saved += len(cached.body)
    hdrs = dict(cached.headers)
    hdrs.setdefault("content-type", guess_content_type(clean_path_lower))
    return hdrs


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
        if action == "cache":
            cached = disk_store.get(canonical)
            if cached is not None:
                hdrs = _record_cache_hit_headers(cached, stats, clean_path_lower)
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
                route.fulfill(status=200, headers=hdrs, body=payload)
            return
        route.continue_()

    def _on_response(resp: Any) -> None:
        try:
            req = resp.request
            req_hdrs, req_complete = _read_headers_sync(req)
            resp_hdrs, resp_complete = _read_headers_sync(resp)
            prep = _prepare_response_capture(
                evaluator, disk_store, resp.url, req.method, resp.status,
                req_hdrs, req_complete, resp_hdrs, resp_complete,
            )
            if prep is None:
                return
            canonical, ttl_secs, expires_at_ms = prep
            if disk_store.get(canonical) is not None:
                return
            body = resp.body()
            if time.time() * 1000.0 >= expires_at_ms:
                return
            resp_hdrs.setdefault("content-type", guess_content_type(urlsplit(resp.url).path))
            disk_store.put(canonical, body, resp_hdrs, ttl_secs, expires_at_ms=expires_at_ms)
        except Exception:
            # Target closed or body evicted by browser; ignore quietly.
            pass

    context.route(SCOPED_STATIC_AND_IMAGE_ROUTE_RE, _handle_static_or_image)
    context.route(SCOPED_ORGSEARCH_ROUTE_RE, _handle_static_or_image)
    context.on("response", _on_response)
    return stats


async def attach_shared_cache_async(
    context: Any,
    *,
    session_id: str,
    config: Optional[CachePolicyConfig] = None,
    store: Optional[SharedAssetDiskStore] = None,
) -> SessionBandwidthStats:
    """
    Attaches scoped cross-worker bundle caching, selective image placeholder guard,
    and passive native-TLS response capture to an asynchronous `AsyncCamoufox` / Playwright `BrowserContext`.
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
        if action == "cache":
            cached = disk_store.get_ram(canonical)
            if cached is None:
                cached = await asyncio.to_thread(disk_store.get, canonical)
            if cached is not None:
                hdrs = _record_cache_hit_headers(cached, stats, clean_path_lower)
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
                await route.fulfill(status=200, headers=hdrs, body=payload)
            return
        await route.continue_()

    async def _on_response(resp: Any) -> None:
        try:
            req = resp.request
            req_hdrs, req_complete = await _read_headers_async(req)
            resp_hdrs, resp_complete = await _read_headers_async(resp)
            prep = _prepare_response_capture(
                evaluator, disk_store, resp.url, req.method, resp.status,
                req_hdrs, req_complete, resp_hdrs, resp_complete,
            )
            if prep is None:
                return
            canonical, ttl_secs, expires_at_ms = prep
            if disk_store.get_ram(canonical) is not None:
                return
            if await asyncio.to_thread(disk_store.get, canonical) is not None:
                return
            body = await resp.body()
            if time.time() * 1000.0 >= expires_at_ms:
                return
            resp_hdrs.setdefault("content-type", guess_content_type(urlsplit(resp.url).path))
            await asyncio.to_thread(
                disk_store.put,
                canonical,
                body,
                resp_hdrs,
                ttl_secs,
                expires_at_ms=expires_at_ms,
            )
        except Exception:
            pass

    await context.route(SCOPED_STATIC_AND_IMAGE_ROUTE_RE, _handle_static_or_image)
    await context.route(SCOPED_ORGSEARCH_ROUTE_RE, _handle_static_or_image)
    context.on("response", _on_response)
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

    proxy_id = str((data.get("proxy") or {}).get("id") or "").strip()
    pw_cfg = data.get("playwright_config") or {}
    if not pw_cfg.get("server"):
        raise RuntimeError("Proxy Guard response missing playwright_config.server")
    if not proxy_id:
        raise RuntimeError("Proxy Guard response missing proxy.id")
    return proxy_id, pw_cfg


def report_proxy_guard_session(
    gateway_base_url: str,
    *,
    proxy_id: str,
    stats: SessionBandwidthStats,
    success: bool,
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