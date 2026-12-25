//! Playwright & Firefox/Camoufox TypeScript Launcher Generator (Dual-Tier HTTPS Asset Cache + CDP Guard).

#[allow(clippy::too_many_lines)]
pub(super) fn playwright_ts() -> String {
    r#"// [Proxy Guard v1.66] Bandwidth-Optimized Playwright & Firefox/Camoufox Launcher (TypeScript/Node.js)
// Preserves 100% of native browser JA3/JA4 TLS fingerprint + Dual-Tier HTTPS Asset Cache!
//
// ARCHITECTURE (Solving Zero-MITM HTTPS Asset Caching + Encrypted Video Streaming):
// 1. Global `context.route('**/*')` is NEVER registered (preserves native browser TLS & navigation cache).
// 2. Chromium (`launchWithProxyGuard`): uses CDP (`Network.setBlockedURLs` + `Fetch.enable` scoped
//    STRICTLY to `Media` | `Font`) by default, plus optional Dual-Tier HTTPS Asset Cache.
// 3. Firefox / Camoufox (`launchFirefoxWithProxyGuard`): pre-wires `FIREFOX_CAMOUFOX_PREFS` and
//    enables Dual-Tier (L1 RAM LRU + Per-Context Ephemeral RAM + Bounded Disk) HTTPS Asset Cache
//    with RFC-9111 `immutable` (7-day TTL), `stale-while-revalidate`, query canonicalization, and telemetry.

import { chromium, firefox, BrowserContext, Page, Route } from 'playwright';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

export type CleanProxyTier = 'standard' | 'clean_prefer' | 'clean_strict';

export interface BrowserAssetCacheStats {
  ramHits: number;
  diskHits: number;
  contextHits: number;
  misses: number;
  bytesSaved: number;
}

export interface ProxyGuardLaunchOptions {
  proxyServer?: string;
  proxyPassword?: string;
  userDataDir?: string;
  assetCacheDir?: string;
  sessionId?: string;
  pool?: string;
  country?: string;
  cleanTier?: CleanProxyTier;
  timezoneId?: string;
  locale?: string;
  headless?: boolean;
  /** Zero-cache-penalty CDP Media/Video/Font blocker. Defaults to `true`. */
  enableCdpMediaGuard?: boolean;
  /** Opt-in page.route fallback when not using Chromium CDP or port 3128. Defaults to `false`. */
  enablePageRouteBlocking?: boolean;
  /** Dual-Tier (L1 RAM + Per-Context RAM + Disk) HTTPS static asset cache (`cache/browser_assets/`). */
  enableLocalAssetCache?: boolean;
  /** Maximum disk quota in MiB for `assetCacheDir` before automatic oldest-file pruning. Defaults to `256`. */
  maxCacheMb?: number;
}

export const FIREFOX_CAMOUFOX_PREFS: Record<string, boolean | number | string> = {
  'media.gmp-provider.enabled': false,
  'media.gmp-gmpopenh264.enabled': false,
  'media.gmp-manager.url': '',
  'media.autoplay.default': 5,
  'media.autoplay.blocking_policy': 2,
  'media.mediasource.enabled': false,
  'media.preload.default': 1,
  'media.preload.auto': 1,
  'app.update.auto': false,
  'app.update.enabled': false,
  'app.normandy.enabled': false,
  'app.shield.optoutstudies.enabled': false,
  'browser.region.network.url': '',
  'network.http.http3.enable': false,
  'network.http.http2.coalesce-hostnames': false,
  'network.dns.echconfig.enabled': false,
  'network.dns.http3_echconfig.enabled': false,
  'network.dns.use_https_rr_as_altsvc': false,
  'security.tls.ech.grease_probability': 0,
  'network.trr.mode': 5,
  'network.prefetch-next': false,
  'network.dns.disablePrefetch': true,
  'network.dns.disablePrefetchFromHTTPS': true,
  'network.predictor.enabled': false,
  'network.predictor.enable-prefetch': false,
  'network.http.speculative-parallel-limit': 0,
  'browser.urlbar.speculativeConnect.enabled': false,
  'browser.places.speculativeConnect.enabled': false,
  'browser.safebrowsing.malware.enabled': false,
  'browser.safebrowsing.phishing.enabled': false,
  'browser.safebrowsing.downloads.enabled': false,
  'browser.safebrowsing.downloads.remote.enabled': false,
  'datareporting.healthreport.uploadEnabled': false,
  'datareporting.policy.dataSubmissionEnabled': false,
  'toolkit.telemetry.enabled': false,
  'toolkit.telemetry.unified': false,
  'toolkit.telemetry.archive.enabled': false,
  'dom.push.enabled': false,
  'dom.push.connection.enabled': false,
  'extensions.getAddons.cache.enabled': false,
  'extensions.systemAddon.update.enabled': false,
  'browser.newtabpage.activity-stream.feeds.telemetry': false,
  'browser.newtabpage.activity-stream.telemetry': false,
  'browser.newtabpage.activity-stream.feeds.section.topstories': false,
  'browser.newtabpage.activity-stream.showSponsored': false,
  'browser.newtabpage.activity-stream.showSponsoredTopSites': false,
  'network.captive-portal-service.enabled': false,
  'network.connectivity-service.enabled': false,
  'media.peerconnection.ice.proxy_only_if_behind_proxy': true,
  'media.peerconnection.ice.no_host': true,
  'widget.windows.window_occlusion_tracking.enabled': false,
};

const CDP_BLOCKED_VIDEO_AND_FONT_URLS: string[] = [
  '*.mp4', '*.mp4?*', '*.webm', '*.webm?*', '*.m3u8', '*.m3u8?*',
  '*.mpd', '*.mpd?*', '*.m4s', '*.m4s?*', '*.m4v', '*.mkv', '*.mov', '*.avi', '*.flv',
  '*/videoplayback*', '*/segment/*.ts*',
  '*://*.googlevideo.com/*', '*://video.twimg.com/*', '*://*.tiktokcdn.com/*',
  '*://*.tiktokcdn-us.com/*', '*://*.byteoversea.com/*', '*://*.ttvnw.net/*',
  '*://*.vimeocdn.com/*', '*://*.jwpcdn.com/*', '*://*.mux.com/*', '*://*.wistia.net/*',
  '*.woff2', '*.woff2?*', '*.woff', '*.ttf', '*.otf', '*.eot',
  '*://fonts.gstatic.com/*', '*://fonts.googleapis.com/*', '*://*.fonts.net/*', '*://fonts.bunny.net/*',
];

const MEDIA_AUTOPLAY_KILL_INIT_SCRIPT = `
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
    document.addEventListener('DOMContentLoaded', () => {
      document.querySelectorAll('video, audio').forEach((el) => {
        el.setAttribute('preload', 'none');
        el.removeAttribute('autoplay');
      });
    }, { once: true });
  } catch (_) {}
})();
`;

interface RamCacheEntry {
  expiresAtMs: number;
  headers: Record<string, string>;
  body: Buffer;
}

class BoundedRamAssetLru {
  private readonly maxBytes: number;
  private readonly map = new Map<string, RamCacheEntry>();
  private usedBytes = 0;

  constructor(maxMb = 64) {
    this.maxBytes = Math.max(4, maxMb) * 1024 * 1024;
  }

  get(key: string): RamCacheEntry | undefined {
    const entry = this.map.get(key);
    if (!entry) return undefined;
    if (Date.now() < entry.expiresAtMs) {
      this.map.delete(key);
      this.map.set(key, entry);
      return entry;
    }
    this.usedBytes -= entry.body.length;
    this.map.delete(key);
    return undefined;
  }

  put(key: string, expiresAtMs: number, headers: Record<string, string>, body: Buffer): void {
    const sz = body.length;
    if (sz === 0 || sz > Math.floor(this.maxBytes / 2) || expiresAtMs <= Date.now()) return;
    const prev = this.map.get(key);
    if (prev) {
      this.usedBytes -= prev.body.length;
      this.map.delete(key);
    }
    while (this.map.size > 0 && this.usedBytes + sz > this.maxBytes) {
      const oldestKey = this.map.keys().next().value;
      if (!oldestKey) break;
      const evicted = this.map.get(oldestKey);
      if (evicted) this.usedBytes -= evicted.body.length;
      this.map.delete(oldestKey);
    }
    this.map.set(key, { expiresAtMs, headers, body });
    this.usedBytes += sz;
  }

  clear(): void {
    this.map.clear();
    this.usedBytes = 0;
  }
}

const SHARED_L1_RAM_CACHE = new BoundedRamAssetLru(64);
const CONTEXT_CACHE_STATS = new WeakMap<BrowserContext, BrowserAssetCacheStats>();
let diskWritesSincePrune = 0;

export function getBrowserCacheStats(context: BrowserContext): BrowserAssetCacheStats {
  return CONTEXT_CACHE_STATS.get(context) ?? { ramHits: 0, diskHits: 0, contextHits: 0, misses: 0, bytesSaved: 0 };
}

function buildProxyUsername(opts: {
  pool: string;
  country?: string;
  sessionId: string;
  cleanTier: CleanProxyTier;
}): string {
  const tierSuffix =
    opts.cleanTier === 'clean_strict'
      ? '~clean_strict'
      : opts.cleanTier === 'clean_prefer'
      ? '~clean'
      : '';
  if (opts.country || tierSuffix) {
    const cc = (opts.country || '').toUpperCase();
    return `${opts.pool}~${cc}~${opts.sessionId}${tierSuffix}`;
  }
  return opts.pool ? `${opts.pool}:${opts.sessionId}` : `session-${opts.sessionId}`;
}

async function attachCdpMediaGuardToPage(page: Page): Promise<void> {
  try {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Network.enable');
    await cdp.send('Network.setBlockedURLs', { urls: CDP_BLOCKED_VIDEO_AND_FONT_URLS });
    await cdp.send('Fetch.enable', {
      patterns: [
        { urlPattern: '*', resourceType: 'Media', requestStage: 'Request' },
        { urlPattern: '*', resourceType: 'Font', requestStage: 'Request' },
      ],
    });
    cdp.on('Fetch.requestPaused', async (event: { requestId: string }) => {
      try {
        await cdp.send('Fetch.failRequest', {
          requestId: event.requestId,
          errorReason: 'BlockedByClient',
        });
      } catch {
        // Page or session already closed
      }
    });
  } catch {
    // Non-Chromium engine; handled by Proxy Guard :3128 + initScript
  }
}

export async function launchWithProxyGuard(
  opts: ProxyGuardLaunchOptions = {}
): Promise<BrowserContext> {
  const {
    proxyServer = 'http://127.0.0.1:3128',
    proxyPassword = 'x',
    userDataDir = './cache/pw-profile',
    assetCacheDir = './cache/browser_assets',
    sessionId = 'domain-session-01',
    pool = 'residential',
    country,
    cleanTier = 'standard',
    timezoneId = 'America/New_York',
    locale = 'en-US',
    headless = true,
    enableCdpMediaGuard = true,
    enablePageRouteBlocking = false,
    enableLocalAssetCache = false,
    maxCacheMb = 256,
  } = opts;

  const proxyUsername = buildProxyUsername({ pool, country, sessionId, cleanTier });

  const context = await chromium.launchPersistentContext(userDataDir, {
    headless,
    timezoneId,
    locale,
    proxy: { server: proxyServer, username: proxyUsername, password: proxyPassword },
    args: [
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-default-apps',
      '--no-default-browser-check',
      '--disable-sync',
      '--autoplay-policy=document-user-activation-required',
      '--disable-features=SpeculationRulesPrefetchProxy,Prerender2',
      '--disable-quic',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      '--enforce-webrtc-ip-permission-check',
    ],
  });

  if (enableCdpMediaGuard) {
    await context.addInitScript(MEDIA_AUTOPLAY_KILL_INIT_SCRIPT);
    for (const page of context.pages()) {
      await attachCdpMediaGuardToPage(page);
    }
    context.on('page', (page: Page) => {
      void attachCdpMediaGuardToPage(page);
    });
  }

  if (enablePageRouteBlocking || enableLocalAssetCache) {
    await attachFallbackRouteBlocker(context, {
      blockBloat: enablePageRouteBlocking,
      assetCacheDir: enableLocalAssetCache ? assetCacheDir : undefined,
      maxCacheMb,
    });
  }
  return context;
}

export async function launchFirefoxWithProxyGuard(
  opts: ProxyGuardLaunchOptions = {}
): Promise<BrowserContext> {
  const {
    proxyServer = 'http://127.0.0.1:3128',
    proxyPassword = 'x',
    userDataDir = './cache/camoufox-profile',
    assetCacheDir = './cache/browser_assets',
    sessionId = 'domain-session-01',
    pool = 'residential',
    country,
    cleanTier = 'clean_prefer',
    timezoneId = 'America/New_York',
    locale = 'en-US',
    headless = true,
    enablePageRouteBlocking = true,
    enableLocalAssetCache = true,
    maxCacheMb = 256,
  } = opts;

  const proxyUsername = buildProxyUsername({ pool, country, sessionId, cleanTier });
  const context = await firefox.launchPersistentContext(userDataDir, {
    headless,
    timezoneId,
    locale,
    firefoxUserPrefs: FIREFOX_CAMOUFOX_PREFS,
    proxy: { server: proxyServer, username: proxyUsername, password: proxyPassword },
  });
  await context.addInitScript(MEDIA_AUTOPLAY_KILL_INIT_SCRIPT);
  await attachFallbackRouteBlocker(context, {
    blockBloat: enablePageRouteBlocking,
    assetCacheDir: enableLocalAssetCache ? assetCacheDir : undefined,
    maxCacheMb,
  });
  return context;
}

const FALLBACK_BLOCKED_EXTENSIONS = [
  '.mp4', '.webm', '.m3u8', '.mpd', '.m4s', '.ts', '.ogg', '.flac', '.wav',
  '.woff2', '.woff', '.ttf', '.lottie', '.riv', '.map',
];
const SERVICE_WORKER_NOOP_STUB = "self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));";
const SERVICE_WORKER_PATH_RE = /\/(?:sw|service-worker|workbox-(?!window\b)[^/?#]+|ngsw-worker|firebase-messaging-sw)\.js(?:\?|$)/i;
const FRAMEWORK_IMMUTABLE_STATIC_PREFIXES = ['/_next/static/', '/_app/immutable/', '/_nuxt/', '/_astro/', '/rsrc.php/'];
const IMMUTABLE_BUNDLE_RE = /(?:\/_next\/static\/|\/_app\/immutable\/|\/_nuxt\/|\/_astro\/|\/rsrc\.php\/|[._-](?=[0-9a-z_-]*\d)[0-9a-z_-]{8,32}\.(?:chunk\.)?(?:js|mjs|css|wasm)$)/i;
const VOLATILE_QUERY_PARAMS = new Set([
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
  'fbclid', 'gclid', 'dclid', 'msclkid', 'yclid', 'igshid', 'mc_cid', 'mc_eid',
  '_hsenc', '_hsmi', '_ts', '_t', 'cb', 'nocache',
]);
const FALLBACK_BLOCKED_DOMAINS = [
  'hatch.metaaivm.com', 'gvt1.com', 'ciscobinary.openh264.org', 'scontent',
  'googlevideo.com', 'video.twimg.com', 'tiktokcdn.com', 'ttvnw.net', 'vimeocdn.com',
  'fbthirdpartypixel.com', 'doubleclick.net', 'bam.nr-data.net', 'newrelic.com',
  'events.launchdarkly.com', 'clientstream.launchdarkly.com', 'mediavine.com',
  'consentmanager.net', 'ingage.tech', 'analytics.tiktok.com', 'fonts.gstatic.com',
  'fonts.googleapis.com', 'fonts.net', 'fonts.bunny.net', 'update.googleapis.com', 'aus5.mozilla.org',
  'incoming.telemetry.mozilla.org', 'telemetry.mozilla.org', 'contile.services.mozilla.com',
  'merino.services.mozilla.com', 'push.services.mozilla.com', 'shavar.services.mozilla.com',
  'spocs.getpocket.com', 'detectportal.firefox.com', 'safebrowsing.googleapis.com',
  'optimizationguide-pa.googleapis.com', 'content-autofill.googleapis.com',
  'cdn.cookielaw.org', 'geolocation.onetrust.com',
  'activity.windows.com', 'events.data.microsoft.com', 'radar.cedexis.com',
  'posthog.com', 'browser-intake-datadoghq.eu', 'browser-intake-us3-datadoghq.com',
  'browser-intake-us5-datadoghq.com', 'browser-intake-ap1-datadoghq.com',
  'cloudflareinsights.com', 'contentsquare.net', 'mouseflow.com', 'pendo.io',
];
const FALLBACK_STUB_SCRIPTS = [
  'connect.facebook.net', 'googletagmanager.com', 'google-analytics.com',
  'analytics.google.com', 'datadoghq-browser-agent.com',
];
const CACHEABLE_CDN_HOSTS = [
  'static.xx.fbcdn.net', 'js.stripe.com', 'cdn.jsdelivr.net', 'fastly.jsdelivr.net',
  'gcore.jsdelivr.net', 'cdnjs.cloudflare.com', 'unpkg.com', 'cdn.skypack.dev', 'ga.jspm.io',
  'gstatic.com', 'ssl.gstatic.com', 'ajax.googleapis.com', 'code.jquery.com',
  'content.sheerid.com', 'assets-resources.sheerid.com',
  'aadcdn.msftauth.net', 'aadcdn.msauth.net', 'logincdn.msftauth.net', 'oktacdn.com',
  'ajax.aspnetcdn.com', 'stackpath.bootstrapcdn.com', 'maxcdn.bootstrapcdn.com',
  'use.fontawesome.com', 'ka-f.fontawesome.com', 'esm.sh', 'cdn.shopify.com',
  'cdn.oaistatic.com', 'assets.vercel.com', 'static.cdninstagram.com', 'abs.twimg.com',
  'www.redditstatic.com', 'static.licdn.com', 'ttwstatic.com',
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
  'api.muse.ai', 'api.app.example',
  'm.stripe.com', 'm.stripe.network', 'api.stripe.com', 'challenges.cloudflare.com',
  'hcaptcha.com', 'recaptcha.net', 'arkoselabs.com', 'funcaptcha.com',
  'online-metrix.net', 'captcha-delivery.com', 'datadome.co',
  'perimeterx.net', 'px-cdn.net', 'px-cloud.net', 'px-client.net',
  'kasada.io', 'fpjs.io', 'fptls.com',
  'services.sheerid.com', 'services.domain.example', 'dt.sheerid.com',
  'accounts.google.com', 'one.google.com', 'duosecurity.com', 'safelinks.protection.outlook.com',
  'api.ipify.org', 'ipinfo.io', 'ip-api.com',
];

const IMMUTABLE_MAX_TTL_MS = 604_800_000; // 7 days
const STANDARD_MAX_TTL_MS = 86_400_000;   // 24 hours

function canonicalizeCacheUrl(rawUrl: string): string {
  const u = new URL(rawUrl);
  u.hash = '';
  const kept: Array<[string, string]> = [];
  u.searchParams.forEach((v, k) => {
    if (!VOLATILE_QUERY_PARAMS.has(k.toLowerCase())) kept.push([k, v]);
  });
  kept.sort((a, b) => a[0].localeCompare(b[0]));
  u.search = '';
  for (const [k, v] of kept) u.searchParams.append(k, v);
  return u.toString();
}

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
  let pathLow = cleanUrl.toLowerCase();
  try {
    pathLow = new URL(cleanUrl).pathname.toLowerCase();
  } catch (_) {}
  const isFrameworkStatic = FRAMEWORK_IMMUTABLE_STATIC_PREFIXES.some((p) => pathLow.includes(p));
  if (!isFrameworkStatic && SENSITIVE_CACHE_KEYWORDS.some((kw) => pathLow.includes(kw))) {
    return false;
  }
  if (JSON_API_CACHE_HOSTS.some((d) => host === d || host.endsWith('.' + d))) {
    return true;
  }
  if (IMMUTABLE_BUNDLE_RE.test(pathLow)) {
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

function parseFreshnessMs(hdrs: Record<string, string>, cleanUrl = ''): number {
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
  const isImmutable = cc.includes('immutable') || (cleanUrl.length > 0 && IMMUTABLE_BUNDLE_RE.test(cleanUrl));
  const capMs = isImmutable ? IMMUTABLE_MAX_TTL_MS : STANDARD_MAX_TTL_MS;
  const swrM = /(?:^|,)\s*stale-while-revalidate=(\d+)/.exec(cc);
  const swrBonusMs = swrM ? Math.min(Number.parseInt(swrM[1], 10) * 1000, STANDARD_MAX_TTL_MS) : 0;
  const m = /(?:^|,)\s*(?:s-maxage|max-age)=(\d+)/.exec(cc);
  if (m) {
    const secs = Number.parseInt(m[1], 10);
    return secs > 0 ? Math.min(secs * 1000 + swrBonusMs, capMs) : 0;
  }
  if (hdrs['expires']) {
    const expMs = Date.parse(hdrs['expires']) - Date.now();
    return Number.isFinite(expMs) && expMs > 0 ? Math.min(expMs + swrBonusMs, capMs) : 0;
  }
  return isImmutable ? 21_600_000 : 3_600_000;
}

function parsePrivateContextFreshnessMs(hdrs: Record<string, string>): number {
  const cc = (hdrs['cache-control'] || '').toLowerCase();
  const pragma = (hdrs['pragma'] || '').toLowerCase();
  const vary = (hdrs['vary'] || '').toLowerCase();
  if (hdrs['set-cookie'] || pragma.includes('no-cache') || cc.includes('no-store') || cc.includes('no-cache')) {
    return 0;
  }
  if (vary) {
    const tokens = vary.split(',').map((t) => t.trim()).filter(Boolean);
    if (tokens.some((t) => t !== 'accept-encoding' && t !== 'cookie')) return 0;
  }
  const m = /(?:^|,)\s*max-age=(\d+)/.exec(cc);
  if (m) {
    const secs = Number.parseInt(m[1], 10);
    return secs > 0 ? Math.min(secs * 1000, 21_600_000) : 0;
  }
  return 1_800_000;
}

async function pruneDiskCacheIfNeeded(cacheDir: string, maxCacheMb: number): Promise<void> {
  diskWritesSincePrune += 1;
  if (diskWritesSincePrune < 32) return;
  diskWritesSincePrune = 0;
  const limitBytes = Math.max(16, maxCacheMb) * 1024 * 1024;
  try {
    const names = await fs.promises.readdir(cacheDir);
    const entries: Array<{ mtimeMs: number; size: number; binPath: string }> = [];
    let total = 0;
    for (const name of names) {
      if (!name.endsWith('.bin')) continue;
      const binPath = path.join(cacheDir, name);
      const st = await fs.promises.stat(binPath);
      total += st.size;
      entries.push({ mtimeMs: st.mtimeMs, size: st.size, binPath });
    }
    if (total <= limitBytes) return;
    entries.sort((a, b) => a.mtimeMs - b.mtimeMs);
    const target = Math.floor(limitBytes * 0.8);
    for (const item of entries) {
      if (total <= target) break;
      const stem = item.binPath.slice(0, -4);
      await fs.promises.rm(item.binPath, { force: true });
      await fs.promises.rm(`${stem}.meta.json`, { force: true });
      total -= item.size;
    }
  } catch {
    // Ignore concurrent cleanup races across workers
  }
}

async function attachFallbackRouteBlocker(
  context: BrowserContext,
  cfg: { blockBloat: boolean; assetCacheDir?: string; maxCacheMb?: number }
): Promise<BrowserAssetCacheStats> {
  if (cfg.assetCacheDir) await fs.promises.mkdir(cfg.assetCacheDir, { recursive: true });
  const locallyFulfilled = new WeakSet<object>();
  const ctxL2Cache = new BoundedRamAssetLru(32);
  const stats: BrowserAssetCacheStats = { ramHits: 0, diskHits: 0, contextHits: 0, misses: 0, bytesSaved: 0 };
  CONTEXT_CACHE_STATS.set(context, stats);

  const blockedHostsRe = [...FALLBACK_BLOCKED_DOMAINS, ...FALLBACK_STUB_SCRIPTS]
    .map((d) => d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('|');
  const jsonHostsRe = JSON_API_CACHE_HOSTS
    .map((d) => d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('|');
  const routePattern = cfg.blockBloat
    ? new RegExp(
        `^https?://(?:[^/?#]*(?:${blockedHostsRe}|${jsonHostsRe})[^/?#]*|[^/?#]+/[^?#]*(?:\\.(?:js|mjs|css|wasm|svg|png|jpe?g|webp|ico|mp4|webm|m3u8|mpd|m4s|ts|ogg|flac|wav|woff2?|ttf|lottie|riv|map)|/(?:sw|service-worker|workbox-(?!window\\b)[^/?#]+|ngsw-worker|firebase-messaging-sw)\\.js))(?:\\?[^#]*)?$`,
        'i'
      )
    : new RegExp(
        `^https?://(?:[^/?#]*(?:${jsonHostsRe})[^/?#]*/[^#]*|[^/?#]+/[^?#]*\\.(?:js|mjs|css|wasm|svg|png|jpe?g|webp|ico))(?:\\?[^#]*)?$`,
        'i'
      );
  await context.route(routePattern, async (route: Route) => {
    const req = route.request();
    const url = req.url();
    const lowerUrl = url.toLowerCase();
    const cleanUrl = lowerUrl.split('?')[0];
    const host = new URL(url).hostname.toLowerCase();

    if (NEVER_CACHE_DOMAINS.some((d) => host === d || host.endsWith('.' + d))) {
      return route.continue();
    }
    if (cfg.blockBloat) {
      if (SERVICE_WORKER_PATH_RE.test(lowerUrl)) {
        locallyFulfilled.add(req);
        return route.fulfill({
          status: 200,
          headers: {
            'content-type': 'application/javascript',
            'service-worker-allowed': '/',
            'cache-control': 'no-store',
          },
          body: SERVICE_WORKER_NOOP_STUB,
        });
      }
      if (FALLBACK_STUB_SCRIPTS.some((d) => host === d || host.endsWith('.' + d))) {
        locallyFulfilled.add(req);
        return route.fulfill({ status: 200, contentType: 'application/javascript', body: 'window.dataLayer=window.dataLayer||[];window.gtag=function(){};' });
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
      const hasAuth = Object.keys(rawReqHdrs).some((k) => k.toLowerCase() === 'authorization' && Boolean(rawReqHdrs[k]));
      const hasRange = Object.keys(rawReqHdrs).some((k) => k.toLowerCase() === 'range' && Boolean(rawReqHdrs[k]));
      if (hasAuth || hasRange) return route.continue();
      const hasCookie = Object.keys(rawReqHdrs).some((k) => k.toLowerCase() === 'cookie' && Boolean(rawReqHdrs[k]));

      const canonical = canonicalizeCacheUrl(url);
      const key = crypto.createHash('sha256').update(canonical).digest('hex');

      const ctxHit = ctxL2Cache.get(key);
      if (ctxHit) {
        stats.contextHits += 1;
        stats.bytesSaved += ctxHit.body.length;
        locallyFulfilled.add(req);
        return route.fulfill({ status: 200, headers: ctxHit.headers, body: ctxHit.body });
      }

      if (!hasCookie || IMMUTABLE_BUNDLE_RE.test(cleanUrl)) {
        const ramHit = SHARED_L1_RAM_CACHE.get(key);
        if (ramHit) {
          stats.ramHits += 1;
          stats.bytesSaved += ramHit.body.length;
          locallyFulfilled.add(req);
          return route.fulfill({ status: 200, headers: ramHit.headers, body: ramHit.body });
        }

        const cacheFile = path.join(cfg.assetCacheDir, `${key}.bin`);
        const metaFile = path.join(cfg.assetCacheDir, `${key}.meta.json`);
        try {
          const meta = JSON.parse(await fs.promises.readFile(metaFile, 'utf8'));
          if (typeof meta?.expiresAtMs === 'number' && Date.now() < meta.expiresAtMs) {
            const cachedBody = await fs.promises.readFile(cacheFile);
            if (cachedBody.length > 0) {
              const hdrs = meta.headers || { 'content-type': guessContentType(cleanUrl) };
              SHARED_L1_RAM_CACHE.put(key, meta.expiresAtMs, hdrs, cachedBody);
              stats.diskHits += 1;
              stats.bytesSaved += cachedBody.length;
              locallyFulfilled.add(req);
              return route.fulfill({ status: 200, headers: hdrs, body: cachedBody });
            }
          }
        } catch {
          // Cache miss or corrupted metadata; refetch cleanly
        }
      }
      stats.misses += 1;
    }
    return route.continue();
  });

  if (cfg.assetCacheDir) {
    const cacheDir = cfg.assetCacheDir;
    const maxMb = cfg.maxCacheMb ?? 256;
    context.on('close', () => ctxL2Cache.clear());
    context.on('response', async (resp) => {
      try {
        const req = resp.request();
        if (locallyFulfilled.has(req) || resp.status() !== 200 || req.method() !== 'GET') return;
        const url = resp.url();
        const cleanUrl = url.toLowerCase().split('?')[0];
        const host = new URL(url).hostname.toLowerCase();
        if (NEVER_CACHE_DOMAINS.some((d) => host === d || host.endsWith('.' + d))) return;
        if (!isCacheableAssetUrl(host, cleanUrl)) return;
        const rawReqHdrs = typeof req.allHeaders === 'function' ? await req.allHeaders() : req.headers();
        const hasAuth = Object.keys(rawReqHdrs).some((k) => k.toLowerCase() === 'authorization' && Boolean(rawReqHdrs[k]));
        const hasRange = Object.keys(rawReqHdrs).some((k) => k.toLowerCase() === 'range' && Boolean(rawReqHdrs[k]));
        if (hasAuth || hasRange) return;
        const hasCookie = Object.keys(rawReqHdrs).some((k) => k.toLowerCase() === 'cookie' && Boolean(rawReqHdrs[k]));
        const rawRespHdrs = typeof resp.allHeaders === 'function' ? await resp.allHeaders() : resp.headers();
        const hdrs: Record<string, string> = {};
        for (const [k, v] of Object.entries(rawRespHdrs)) hdrs[k.toLowerCase()] = v;

        const canonical = canonicalizeCacheUrl(url);
        const key = crypto.createHash('sha256').update(canonical).digest('hex');
        const safeHdrs: Record<string, string> = {};
        for (const h of SAFE_REPLAY_HEADERS) {
          if (hdrs[h]) safeHdrs[h] = hdrs[h];
        }
        if (!safeHdrs['content-type']) safeHdrs['content-type'] = guessContentType(cleanUrl);

        const canShare = !hasCookie || IMMUTABLE_BUNDLE_RE.test(cleanUrl);
        const ttlMs = canShare ? parseFreshnessMs(hdrs, cleanUrl) : 0;
        if (ttlMs > 0) {
          const body = await resp.body();
          if (body.length === 0 || body.length > 6 * 1024 * 1024) return;
          const expiresAtMs = Date.now() + ttlMs;
          SHARED_L1_RAM_CACHE.put(key, expiresAtMs, safeHdrs, body);
          const cacheFile = path.join(cacheDir, `${key}.bin`);
          const metaFile = path.join(cacheDir, `${key}.meta.json`);
          const metaPayload = JSON.stringify({ expiresAtMs, headers: safeHdrs });
          const suffix = `.${process.pid}.${Date.now()}.tmp`;
          await fs.promises.writeFile(cacheFile + suffix, body);
          await fs.promises.rename(cacheFile + suffix, cacheFile);
          await fs.promises.writeFile(metaFile + suffix, metaPayload);
          await fs.promises.rename(metaFile + suffix, metaFile);
          await pruneDiskCacheIfNeeded(cacheDir, maxMb);
          return;
        }

        const ctxTtlMs = parsePrivateContextFreshnessMs(hdrs);
        if (ctxTtlMs > 0) {
          const body = await resp.body();
          if (body.length > 0 && body.length <= 4 * 1024 * 1024) {
            ctxL2Cache.put(key, Date.now() + ctxTtlMs, safeHdrs, body);
          }
        }
      } catch {
        // Ignore transient body read errors on navigated/closed pages
      }
    });
  }
  return stats;
}
"#
    .to_string()
}
