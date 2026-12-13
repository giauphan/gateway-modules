//! Playwright TypeScript & Python Launcher Generators (CDP Media/Font Guard + HTTP Disk Cache Preservation).

#[allow(clippy::too_many_lines)]
pub(super) fn playwright_ts() -> String {
    r#"// [Proxy Guard v2.0] Bandwidth-Optimized Playwright Launcher (TypeScript/Node.js)
// Preserves 100% of Chromium's native HTTP Disk Cache AND original JA3/JA4 TLS fingerprint!
//
// ARCHITECTURE (Solving the HTTP Cache Trap + Encrypted Video Streaming):
// 1. Global `context.route('**/*')` disables Chromium's native HTTP disk cache on all JS/CSS/HTML!
// 2. Instead, `enableCdpMediaGuard = true` (DEFAULT) uses Chromium DevTools Protocol (CDP):
//    - `Network.setBlockedURLs` blocks all video/streaming extensions & video CDNs at 0 network bytes.
//    - `Fetch.enable` scoped STRICTLY to `resourceType: 'Media' | 'Font'` aborts media/font streams
//      while leaving Document/Script/Stylesheet/XHR untouched so Chromium's HTTP Disk Cache stays 100% active!
//    - `context.addInitScript` neutralizes HTMLMediaElement autoplay, preload, and MediaSource (MSE) video buffers.
// 3. `cleanTier` ('standard' | 'clean_prefer' | 'clean_strict') requests verified clean Exit-IPs from Proxy Guard.

import { chromium, BrowserContext, Page, Route } from 'playwright';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

export type CleanProxyTier = 'standard' | 'clean_prefer' | 'clean_strict';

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
  /** Disk cache static JS/CSS assets locally (`cache/browser_assets/`). Defaults to `false`. */
  enableLocalAssetCache?: boolean;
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
  '*://fonts.gstatic.com/*', '*://fonts.googleapis.com/*', '*://*.fonts.net/*',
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
    // Intercept ONLY Media & Font resource types — HTML/JS/CSS/XHR bypass Fetch completely and use Chromium Disk Cache!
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
    // Non-Chromium engine (e.g. Firefox/WebKit); handled by Proxy Guard :3128 + initScript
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
    });
  }
  return context;
}

const FALLBACK_BLOCKED_EXTENSIONS = [
  '.mp4', '.webm', '.m3u8', '.mpd', '.m4s', '.ts', '.ogg', '.flac', '.wav',
  '.woff2', '.woff', '.ttf', '.lottie', '.riv', '.map',
];
const SERVICE_WORKER_NOOP_STUB = "self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));";
const SERVICE_WORKER_PATH_RE = /\/(?:sw|service-worker|workbox-(?!window\b)[^/?#]+|ngsw-worker|firebase-messaging-sw)\.js(?:\?|$)/i;
const IMMUTABLE_BUNDLE_RE = /(?:\/_next\/static\/|[.-][0-9a-f]{8,32}\.(?:js|mjs|css|wasm)$)/i;
const FALLBACK_BLOCKED_DOMAINS = [
  'hatch.metaaivm.com', 'gvt1.com', 'ciscobinary.openh264.org', 'scontent',
  'googlevideo.com', 'video.twimg.com', 'tiktokcdn.com', 'ttvnw.net', 'vimeocdn.com',
  'fbthirdpartypixel.com', 'doubleclick.net', 'bam.nr-data.net', 'newrelic.com',
  'events.launchdarkly.com', 'clientstream.launchdarkly.com', 'mediavine.com',
  'consentmanager.net', 'ingage.tech', 'analytics.tiktok.com', 'fonts.gstatic.com',
  'fonts.googleapis.com', 'fonts.net', 'update.googleapis.com', 'aus5.mozilla.org',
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
  'static.xx.fbcdn.net', 'js.stripe.com', 'cdn.jsdelivr.net',
  'cdnjs.cloudflare.com', 'unpkg.com',
  'gstatic.com', 'ssl.gstatic.com', 'content.sheerid.com', 'assets-resources.sheerid.com',
  'aadcdn.msftauth.net', 'aadcdn.msauth.net', 'logincdn.msftauth.net', 'oktacdn.com',
  'ajax.aspnetcdn.com', 'stackpath.bootstrapcdn.com', 'maxcdn.bootstrapcdn.com',
  'use.fontawesome.com', 'ka-f.fontawesome.com', 'esm.sh', 'cdn.shopify.com',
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
// Includes LexisNexis ThreatMetrix (`online-metrix.net`), DataDome, PerimeterX, Kasada, FPJS & CAPTCHA hosts
const NEVER_CACHE_DOMAINS = [
  'auth.meta.com', 'auth.muse.ai', 'api.muse.ai', 'auth.app.example', 'api.app.example',
  'm.stripe.com', 'm.stripe.network', 'api.stripe.com', 'challenges.cloudflare.com',
  'hcaptcha.com', 'recaptcha.net', 'arkoselabs.com', 'funcaptcha.com',
  'online-metrix.net', 'captcha-delivery.com', 'datadome.co',
  'perimeterx.net', 'px-cdn.net', 'px-cloud.net', 'px-client.net',
  'kasada.io', 'fpjs.io', 'fptls.com',
  'services.sheerid.com', 'services.domain.example', 'dt.sheerid.com',
  'accounts.google.com', 'one.google.com', 'duosecurity.com', 'safelinks.protection.outlook.com',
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
  const locallyFulfilled = new WeakSet<object>();

  const blockedHostsRe = [...FALLBACK_BLOCKED_DOMAINS, ...FALLBACK_STUB_SCRIPTS]
    .map((d) => d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('|');
  const routePattern = cfg.blockBloat
    ? new RegExp(
        `^https?://(?:[^/?#]*(?:${blockedHostsRe})[^/?#]*|[^/?#]+/[^?#]*(?:\\.(?:js|mjs|css|wasm|svg|png|jpe?g|webp|ico|mp4|webm|m3u8|mpd|m4s|ts|ogg|flac|wav|woff2?|ttf|lottie|riv|map)|/(?:sw|service-worker|workbox-(?!window\\b)[^/?#]+|ngsw-worker|firebase-messaging-sw)\\.js))(?:\\?[^#]*)?$`,
        'i'
      )
    : /^https?:\/\/[^/?#]+\/[^?#]*\.(?:js|mjs|css|wasm|svg|png|jpe?g|webp|ico)(?:\?[^#]*)?$/i;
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
      const hasCookie = Object.keys(rawReqHdrs).some((k) => k.toLowerCase() === 'cookie' && Boolean(rawReqHdrs[k]));
      if (hasAuth || (hasCookie && !IMMUTABLE_BUNDLE_RE.test(cleanUrl))) return route.continue();

      const key = crypto.createHash('sha256').update(url).digest('hex');
      const cacheFile = path.join(cfg.assetCacheDir, `${key}.bin`);
      const metaFile = path.join(cfg.assetCacheDir, `${key}.meta.json`);
      try {
        const meta = JSON.parse(await fs.promises.readFile(metaFile, 'utf8'));
        if (typeof meta?.expiresAtMs === 'number' && Date.now() < meta.expiresAtMs) {
          const cachedBody = await fs.promises.readFile(cacheFile);
          if (cachedBody.length > 0) {
            locallyFulfilled.add(req);
            return route.fulfill({ status: 200, headers: meta.headers || { 'content-type': guessContentType(cleanUrl) }, body: cachedBody });
          }
        }
      } catch {
        // Cache miss or corrupted metadata; refetch cleanly
      }
    }
    return route.continue();
  });

  if (cfg.assetCacheDir) {
    const cacheDir = cfg.assetCacheDir;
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
        const hasCookie = Object.keys(rawReqHdrs).some((k) => k.toLowerCase() === 'cookie' && Boolean(rawReqHdrs[k]));
        if (hasAuth || (hasCookie && !IMMUTABLE_BUNDLE_RE.test(cleanUrl))) return;
        const rawRespHdrs = typeof resp.allHeaders === 'function' ? await resp.allHeaders() : resp.headers();
        const hdrs: Record<string, string> = {};
        for (const [k, v] of Object.entries(rawRespHdrs)) hdrs[k.toLowerCase()] = v;
        const ttlMs = parseFreshnessMs(hdrs);
        if (ttlMs <= 0) return;
        const body = await resp.body();
        if (body.length === 0 || body.length > 4 * 1024 * 1024) return;
        const key = crypto.createHash('sha256').update(url).digest('hex');
        const cacheFile = path.join(cacheDir, `${key}.bin`);
        const metaFile = path.join(cacheDir, `${key}.meta.json`);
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
      } catch {
        // Ignore transient body read errors on navigated/closed pages
      }
    });
  }
}
"#
    .to_string()
}
