//! Playwright TypeScript & Python Launcher Generators (with Optional Local Asset Disk Cache).

pub(super) fn playwright_ts() -> String {
    r#"// [Proxy Guard] Bandwidth-Optimized Playwright Launcher (TypeScript/Node.js)
// Preserves Chromium's HTTP disk cache AND original JA3/JA4 TLS fingerprint!
//
// IMPORTANT (HTTP Cache Trap):
// Enabling context.route() / page.route() disables Chromium's native HTTP disk cache,
// forcing heavy JS bundles to re-download on every navigation.
// By default (`enablePageRouteBlocking = false`), ALL ad/font/tracker blocking and
// domain split-routing (`Reject` / `Direct` / `Pool`) are offloaded to Proxy Guard
// at the local proxy layer (http://127.0.0.1:3128).
// For direct upstream proxy runs without local port 3128, enable `enablePageRouteBlocking`
// and `enableLocalAssetCache` to store static JS/CSS bundles in `cache/browser_assets/`.

import { chromium, BrowserContext, Route } from 'playwright';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

export interface ProxyGuardLaunchOptions {
  proxyServer?: string;
  userDataDir?: string;
  assetCacheDir?: string;
  sessionId?: string;
  pool?: string;
  timezoneId?: string;
  locale?: string;
  headless?: boolean;
  /** Opt-in fallback when not routing via Proxy Guard port 3128. Defaults to `false`. */
  enablePageRouteBlocking?: boolean;
  /** Disk cache static JS/CSS assets locally (`cache/browser_assets/`). Defaults to `false`. */
  enableLocalAssetCache?: boolean;
}

export const FIREFOX_CAMOUFOX_PREFS: Record<string, boolean> = {
  'media.gmp-provider.enabled': false,
  'media.gmp-gmpopenh264.enabled': false,
  'app.update.auto': false,
  'app.update.enabled': false,
};

export async function launchWithProxyGuard(
  opts: ProxyGuardLaunchOptions = {}
): Promise<BrowserContext> {
  const {
    proxyServer = 'http://127.0.0.1:3128',
    userDataDir = './cache/pw-profile',
    assetCacheDir = './cache/browser_assets',
    sessionId = 'domain-session-01',
    pool = 'residential',
    timezoneId = 'America/New_York',
    locale = 'en-US',
    headless = true,
    enablePageRouteBlocking = false,
    enableLocalAssetCache = false,
  } = opts;

  const proxyUsername = pool ? `${pool}:${sessionId}` : `session-${sessionId}`;

  const context = await chromium.launchPersistentContext(userDataDir, {
    headless,
    timezoneId,
    locale,
    proxy: { server: proxyServer, username: proxyUsername, password: 'x' },
    args: [
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-default-apps',
      '--no-default-browser-check',
      '--disable-sync',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      '--enforce-webrtc-ip-permission-check',
    ],
  });

  if (enablePageRouteBlocking || enableLocalAssetCache) {
    await attachFallbackRouteBlocker(context, {
      blockBloat: enablePageRouteBlocking,
      assetCacheDir: enableLocalAssetCache ? assetCacheDir : undefined,
    });
  }
  return context;
}

const FALLBACK_BLOCKED_EXTENSIONS = ['.mp4', '.webm', '.m3u8', '.ts', '.ogg', '.woff2', '.woff', '.ttf'];
const FALLBACK_BLOCKED_DOMAINS = [
  'hatch.metaaivm.com', 'gvt1.com', 'ciscobinary.openh264.org', 'scontent',
  'fbthirdpartypixel.com', 'doubleclick.net', 'bam.nr-data.net', 'newrelic.com',
  'events.launchdarkly.com', 'clientstream.launchdarkly.com', 'mediavine.com',
  'consentmanager.net', 'ingage.tech', 'analytics.tiktok.com', 'fonts.gstatic.com',
  'fonts.googleapis.com', 'fonts.net', 'update.googleapis.com', 'aus5.mozilla.org',
  'online-metrix.net', 'activity.windows.com', 'events.data.microsoft.com', 'radar.cedexis.com',
];
const FALLBACK_STUB_SCRIPTS = ['connect.facebook.net', 'googletagmanager.com', 'google-analytics.com', 'analytics.google.com'];
const CACHEABLE_CDN_HOSTS = [
  'static.xx.fbcdn.net', 'js.stripe.com', 'cdn.jsdelivr.net',
  'gstatic.com', 'ssl.gstatic.com', 'content.sheerid.com', 'assets-resources.sheerid.com',
  'dlcdnimgs.asus.com', 'muse.ai', 'content.domain.example',
];
const JSON_API_CACHE_HOSTS = ['orgsearch.sheerid.net', 'orgsearch.domain.example'];
const SPA_STATIC_BUNDLE_HOSTS = ['my.sheerid.com', 'my.domain.example'];
const CACHEABLE_CDN_EXTENSIONS = ['.js', '.mjs', '.css', '.wasm', '.svg', '.png', '.jpg', '.jpeg', '.webp', '.ico'];
const SPA_STATIC_EXTENSIONS = ['.js', '.mjs', '.css', '.wasm', '.svg', '.png', '.jpg', '.jpeg', '.webp', '.ico'];
const SENSITIVE_CACHE_KEYWORDS = ['/api/', 'login', 'signin', 'signup', 'auth', 'oauth', 'token', 'verify', 'submit', 'session', 'manifest.json'];
const SAFE_REPLAY_HEADERS = [
  'content-type', 'access-control-allow-origin', 'access-control-allow-credentials',
  'access-control-allow-methods', 'access-control-allow-headers', 'access-control-expose-headers',
  'cache-control', 'etag', 'last-modified',
];
const NEVER_CACHE_DOMAINS = [
  'auth.meta.com', 'auth.muse.ai', 'api.muse.ai', 'auth.app.example', 'api.app.example',
  'm.stripe.com', 'm.stripe.network', 'api.stripe.com', 'challenges.cloudflare.com',
  'services.sheerid.com', 'services.domain.example', 'dt.sheerid.com',
  'accounts.google.com', 'one.google.com', 'safelinks.protection.outlook.com',
  'api.ipify.org', 'ipinfo.io', 'ip-api.com',
];

function guessContentType(cleanUrl: string): string {
  if (cleanUrl.endsWith('.css')) return 'text/css';
  if (cleanUrl.endsWith('.json')) return 'application/json';
  if (cleanUrl.endsWith('.wasm')) return 'application/wasm';
  if (cleanUrl.endsWith('.svg')) return 'image/svg+xml';
  if (cleanUrl.endsWith('.png')) return 'image/png';
  if (cleanUrl.endsWith('.jpg') || cleanUrl.endsWith('.jpeg')) return 'image/jpeg';
  if (cleanUrl.endsWith('.webp')) return 'image/webp';
  if (cleanUrl.endsWith('.ico')) return 'image/x-icon';
  return 'application/javascript';
}

function isCacheableAssetUrl(host: string, cleanUrl: string): boolean {
  if (SENSITIVE_CACHE_KEYWORDS.some((kw) => cleanUrl.includes(kw))) {
    return false;
  }
  if (JSON_API_CACHE_HOSTS.some((d) => host === d || host.endsWith('.' + d))) {
    return true;
  }
  if (CACHEABLE_CDN_HOSTS.some((d) => host === d || host.endsWith('.' + d))) {
    return CACHEABLE_CDN_EXTENSIONS.some((ext) => cleanUrl.endsWith(ext));
  }
  if (SPA_STATIC_BUNDLE_HOSTS.some((d) => host === d || host.endsWith('.' + d))) {
    return SPA_STATIC_EXTENSIONS.some((ext) => cleanUrl.endsWith(ext));
  }
  return false;
}

function parseFreshnessMs(hdrs: Record<string, string>): number {
  const cc = (hdrs['cache-control'] || '').toLowerCase();
  const pragma = (hdrs['pragma'] || '').toLowerCase();
  const vary = (hdrs['vary'] || '').toLowerCase();
  if (
    hdrs['set-cookie'] ||
    pragma.includes('no-cache') ||
    cc.includes('no-store') ||
    cc.includes('no-cache') ||
    cc.includes('must-revalidate') ||
    cc.includes('private')
  ) {
    return 0;
  }
  if (vary) {
    const tokens = vary.split(',').map((t) => t.trim()).filter(Boolean);
    if (tokens.some((t) => t !== 'accept-encoding')) return 0;
  }
  const m = /(?:^|,)\s*(?:s-maxage|max-age)=(\d+)/.exec(cc);
  if (m) {
    const secs = Number.parseInt(m[1], 10);
    return secs > 0 ? Math.min(secs, 86_400) * 1000 : 0;
  }
  if (hdrs['expires']) {
    const expMs = Date.parse(hdrs['expires']) - Date.now();
    return Number.isFinite(expMs) && expMs > 0 ? Math.min(expMs, 86_400_000) : 0;
  }
  return 3_600_000;
}

async function attachFallbackRouteBlocker(
  context: BrowserContext,
  cfg: { blockBloat: boolean; assetCacheDir?: string }
): Promise<void> {
  if (cfg.assetCacheDir) await fs.promises.mkdir(cfg.assetCacheDir, { recursive: true });

  await context.route('**/*', async (route: Route) => {
    const req = route.request();
    const url = req.url();
    const lowerUrl = url.toLowerCase();
    const cleanUrl = lowerUrl.split('?')[0];
    const host = new URL(url).hostname.toLowerCase();

    if (NEVER_CACHE_DOMAINS.some((d) => host === d || host.endsWith('.' + d))) {
      return route.continue();
    }
    if (cfg.blockBloat) {
      if (FALLBACK_STUB_SCRIPTS.some((d) => host === d || host.endsWith('.' + d))) {
        return route.fulfill({ status: 200, contentType: 'application/javascript', body: 'window.dataLayer=window.dataLayer||[];window.gtag=function(){};' });
      }
      if (host === 'app.launchdarkly.com') {
        return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
      }
      if (
        req.resourceType() === 'media' ||
        req.resourceType() === 'font' ||
        FALLBACK_BLOCKED_EXTENSIONS.some((ext) => cleanUrl.endsWith(ext)) ||
        FALLBACK_BLOCKED_DOMAINS.some((d) => (d === 'scontent' ? host.includes(d) : host === d || host.endsWith('.' + d)))
      ) {
        return route.abort('blockedbyclient');
      }
    }
    if (cfg.assetCacheDir && req.method() === 'GET' && isCacheableAssetUrl(host, cleanUrl)) {
      const rawReqHdrs = typeof req.allHeaders === 'function' ? await req.allHeaders() : req.headers();
      const hasCreds = Object.keys(rawReqHdrs).some((k) => {
        const lk = k.toLowerCase();
        return (lk === 'authorization' || lk === 'cookie') && Boolean(rawReqHdrs[k]);
      });
      if (hasCreds) return route.continue();

      const key = crypto.createHash('sha256').update(url).digest('hex');
      const cacheFile = path.join(cfg.assetCacheDir, `${key}.bin`);
      const metaFile = path.join(cfg.assetCacheDir, `${key}.meta.json`);
      try {
        const meta = JSON.parse(await fs.promises.readFile(metaFile, 'utf8'));
        if (typeof meta?.expiresAtMs === 'number' && Date.now() < meta.expiresAtMs) {
          const cachedBody = await fs.promises.readFile(cacheFile);
          if (cachedBody.length > 0) {
            return route.fulfill({ status: 200, headers: meta.headers || { 'content-type': guessContentType(cleanUrl) }, body: cachedBody });
          }
        }
      } catch {
        // Cache miss or corrupted metadata; refetch cleanly
      }
      try {
        const resp = await route.fetch();
        if (resp.status() !== 200) {
          return route.fulfill({ response: resp });
        }
        const hdrs: Record<string, string> = {};
        for (const [k, v] of Object.entries(resp.headers())) hdrs[k.toLowerCase()] = v;
        const body = await resp.body();
        const ttlMs = parseFreshnessMs(hdrs);
        if (ttlMs > 0 && body.length > 0 && body.length <= 4 * 1024 * 1024) {
          const safeHdrs: Record<string, string> = {};
          for (const h of SAFE_REPLAY_HEADERS) {
            if (hdrs[h]) safeHdrs[h] = hdrs[h];
          }
          if (!safeHdrs['content-type']) safeHdrs['content-type'] = guessContentType(cleanUrl);
          const metaPayload = JSON.stringify({ expiresAtMs: Date.now() + ttlMs, headers: safeHdrs });
          const suffix = `.${process.pid}.${Date.now()}.tmp`;
          await fs.promises.writeFile(cacheFile + suffix, body);
          await fs.promises.rename(cacheFile + suffix, cacheFile);
          await fs.promises.writeFile(metaFile + suffix, metaPayload);
          await fs.promises.rename(metaFile + suffix, metaFile);
        }
        return route.fulfill({ response: resp, body });
      } catch (err) {
        console.debug('[proxy-guard] fallback asset cache bypassed:', err);
      }
    }
    return route.continue();
  });
}
"#
    .to_string()
}

pub(super) fn playwright_py() -> String {
    r#"# [Proxy Guard] Bandwidth-Optimized Playwright Launcher (Python)
# Preserves Chromium's HTTP disk cache AND original JA3/JA4 TLS fingerprint!
#
# IMPORTANT (HTTP Cache Trap):
# Enabling context.route() / page.route() disables Chromium's native HTTP disk cache.
# By default (`enable_page_route_blocking=False`), ALL ad/font/tracker blocking and
# domain split-routing (`Reject` / `Direct` / `Pool`) are offloaded to Proxy Guard (127.0.0.1:3128).
# For Camoufox/Firefox, apply `FIREFOX_CAMOUFOX_PREFS` to suppress OpenH264/telemetry downloads.

import email.utils
import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import Playwright, BrowserContext

FIREFOX_CAMOUFOX_PREFS = {
    "media.gmp-provider.enabled": False,
    "media.gmp-gmpopenh264.enabled": False,
    "app.update.auto": False,
    "app.update.enabled": False,
}
FALLBACK_BLOCKED_EXTENSIONS = (".mp4", ".webm", ".m3u8", ".ts", ".ogg", ".woff2", ".woff", ".ttf")
FALLBACK_BLOCKED_DOMAINS = (
    "hatch.metaaivm.com", "gvt1.com", "ciscobinary.openh264.org", "scontent",
    "fbthirdpartypixel.com", "doubleclick.net", "bam.nr-data.net", "newrelic.com",
    "events.launchdarkly.com", "clientstream.launchdarkly.com", "mediavine.com",
    "consentmanager.net", "ingage.tech", "analytics.tiktok.com", "fonts.gstatic.com",
    "fonts.googleapis.com", "fonts.net", "update.googleapis.com", "aus5.mozilla.org",
    "online-metrix.net", "activity.windows.com", "events.data.microsoft.com", "radar.cedexis.com",
)
FALLBACK_STUB_SCRIPTS = ("connect.facebook.net", "googletagmanager.com", "google-analytics.com", "analytics.google.com")
CACHEABLE_CDN_HOSTS = (
    "static.xx.fbcdn.net", "js.stripe.com", "cdn.jsdelivr.net",
    "gstatic.com", "ssl.gstatic.com", "content.sheerid.com", "assets-resources.sheerid.com",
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
    "services.sheerid.com", "services.domain.example", "dt.sheerid.com",
    "accounts.google.com", "one.google.com", "safelinks.protection.outlook.com",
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


def launch_with_proxy_guard(
    playwright: Playwright,
    proxy_server: str = "http://127.0.0.1:3128",
    user_data_dir: str = "./cache/pw-profile",
    asset_cache_dir: str = "./cache/browser_assets",
    session_id: str = "domain-session-01",
    pool: str = "residential",
    timezone_id: str = "America/New_York",
    locale: str = "en-US",
    headless: bool = True,
    enable_page_route_blocking: bool = False,
    enable_local_asset_cache: bool = False,
) -> BrowserContext:
    proxy_username = f"{pool}:{session_id}" if pool else f"session-{session_id}"

    context = playwright.chromium.launch_persistent_context(
        user_data_dir=user_data_dir,
        headless=headless,
        timezone_id=timezone_id,
        locale=locale,
        proxy={"server": proxy_server, "username": proxy_username, "password": "x"},
        args=[
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-default-apps",
            "--no-default-browser-check",
            "--disable-sync",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--enforce-webrtc-ip-permission-check",
        ],
    )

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

    def handle_route(route):
        req = route.request
        lower_url = req.url.lower()
        clean_url = lower_url.split("?")[0]
        host = (urlparse(req.url).hostname or "").lower()

        if any(host == d or host.endswith("." + d) for d in NEVER_CACHE_DOMAINS):
            route.continue_()
            return
        if block_bloat:
            if any(host == d or host.endswith("." + d) for d in FALLBACK_STUB_SCRIPTS):
                route.fulfill(status=200, content_type="application/javascript", body="window.dataLayer=window.dataLayer||[];window.gtag=function(){};")
                return
            if host == "app.launchdarkly.com":
                route.fulfill(status=200, content_type="application/json", body="{}")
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
            has_creds = any(k.lower() in ("authorization", "cookie") and v for k, v in raw_req_hdrs.items())
            if has_creds:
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
                            route.fulfill(status=200, headers=meta.get("headers") or {"content-type": ctype}, body=raw)
                            return
            except Exception:
                pass
            try:
                resp = route.fetch()
                if resp.status != 200:
                    route.fulfill(response=resp)
                    return
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.body()
                ttl_secs = _parse_freshness_secs(hdrs)
                if ttl_secs > 0 and 0 < len(raw) <= 4 * 1024 * 1024:
                    safe_hdrs = {h: hdrs[h] for h in SAFE_REPLAY_HEADERS if h in hdrs}
                    safe_hdrs.setdefault("content-type", ctype)
                    suffix = f".{os.getpid()}.{int(time.time() * 1000)}.tmp"
                    tmp_bin = cache_root / f"{key}.bin{suffix}"
                    tmp_meta = cache_root / f"{key}.meta.json{suffix}"
                    tmp_bin.write_bytes(raw)
                    os.replace(tmp_bin, cache_file)
                    tmp_meta.write_text(json.dumps({"expiresAtMs": (time.time() + ttl_secs) * 1000, "headers": safe_hdrs}), encoding="utf-8")
                    os.replace(tmp_meta, meta_file)
                route.fulfill(response=resp, body=raw)
                return
            except Exception:
                pass
        route.continue_()

    context.route("**/*", handle_route)
"#
    .to_string()
}
