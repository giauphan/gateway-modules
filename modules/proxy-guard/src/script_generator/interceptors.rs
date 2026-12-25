//! Puppeteer & mitmproxy Interception Script Generators.

pub(super) fn puppeteer_ts() -> String {
    r#"// [Proxy Guard] Zero-Bandwidth Puppeteer Interceptor (Node.js)
import { Page, HTTPRequest } from 'puppeteer';

// Never block CAPTCHA, MFA/QR, or anti-fraud device profiling (`online-metrix.net`)
const PROTECTED_ANTI_BOT_DOMAINS = [
  'online-metrix.net', 'challenges.cloudflare.com', 'hcaptcha.com',
  'recaptcha.net', 'arkoselabs.com', 'funcaptcha.com', 'gstatic.com',
  'google.com', 'services.sheerid.com', 'dt.sheerid.com', 'duosecurity.com'
];

const BLOCKED_DOMAINS = [
  'google-analytics.com', 'googletagmanager.com', 'analytics.google.com', 'doubleclick.net',
  'connect.facebook.net', 'pixel.facebook.com', 'fbthirdpartypixel.com',
  'hotjar.com', 'clarity.ms', 'sentry.io', 'bam.nr-data.net', 'newrelic.com',
  'hatch.metaaivm.com', 'gvt1.com', 'ciscobinary.openh264.org', 'scontent.xx.fbcdn.net',
  'events.launchdarkly.com', 'clientstream.launchdarkly.com',
  'mediavine.com', 'consentmanager.net', 'ingage.tech', 'analytics.tiktok.com',
  'cdn.cookielaw.org', 'geolocation.onetrust.com',
  'fonts.gstatic.com', 'fonts.googleapis.com', 'fonts.net', 'update.googleapis.com',
  'aus5.mozilla.org', 'incoming.telemetry.mozilla.org', 'telemetry.mozilla.org',
  'activity.windows.com', 'events.data.microsoft.com', 'radar.cedexis.com'
];

export async function setupPuppeteerProxyGuard(page: Page, blockImages = true) {
  await page.setRequestInterception(true);

  page.on('request', (request: HTTPRequest) => {
    const url = request.url();
    const lowerUrl = url.toLowerCase();
    const type = request.resourceType();
    const host = new URL(url).hostname.toLowerCase();

    if (
      PROTECTED_ANTI_BOT_DOMAINS.some(d => host === d || host.endsWith('.' + d)) ||
      ['/captcha', '/turnstile/', '/hcaptcha', '/recaptcha/', '/cdn-cgi/', '/qr/', 'qrcode'].some(k => lowerUrl.includes(k))
    ) {
      return request.continue();
    }

    if (['media', 'font'].includes(type) || (blockImages && type === 'image')) {
      return request.abort();
    }

    if (BLOCKED_DOMAINS.some(d => host === d || host.endsWith('.' + d))) {
      if (type === 'script') {
        return request.respond({
          status: 200,
          contentType: 'application/javascript',
          body: 'window.dataLayer = window.dataLayer || []; window.gtag = function(){};'
        });
      }
      return request.respond({ status: 204, body: '' });
    }

    return request.continue();
  });
}
"#
    .to_string()
}

pub(super) fn mitmproxy_py() -> String {
    r#"# [Proxy Guard] mitmproxy Bandwidth Saver Addon (Python)
# WARNING (TLS Fingerprint): mitmproxy terminates client TLS and re-handshakes with OpenSSL.
# Always bypass sensitive anti-bot hosts (services.domain.example, app.example, auth.meta.com) using
# --ignore-hosts so their original browser TLS fingerprint stays intact, or prefer non-MITM
# domain split-routing via Proxy Guard (127.0.0.1:3128) / mihomo / proxy-chain.
# Usage:
#   mitmproxy -s proxy_guard_addon.py \
#     --mode upstream:http://upstream-proxy:8080 --set upstream_auth=user:pass \
#     --ignore-hosts '^(services\.domain\.example|app\.example|.*\.app\.example|auth\.meta\.com|.*\.online-metrix\.net):443$'

from mitmproxy import http

PROTECTED_DOMAINS = {
    "online-metrix.net", "challenges.cloudflare.com", "hcaptcha.com", "recaptcha.net",
    "arkoselabs.com", "services.sheerid.com", "dt.sheerid.com", "app.launchdarkly.com",
}

BLOCKED_DOMAINS = {
    "google-analytics.com", "googletagmanager.com", "analytics.google.com", "doubleclick.net", "googlesyndication.com",
    "connect.facebook.net", "pixel.facebook.com", "fbthirdpartypixel.com", "analytics.tiktok.com",
    "hotjar.com", "clarity.ms", "smartlook.com", "fullstory.com",
    "sentry.io", "browser-intake-datadoghq.com", "segment.io", "amplitude.com",
    "bam.nr-data.net", "newrelic.com", "hatch.metaaivm.com", "gvt1.com",
    "ciscobinary.openh264.org", "events.launchdarkly.com",
    "clientstream.launchdarkly.com", "mediavine.com", "consentmanager.net", "ingage.tech",
    "cdn.cookielaw.org", "geolocation.onetrust.com",
    "fonts.gstatic.com", "fonts.googleapis.com", "fonts.net", "update.googleapis.com",
    "aus5.mozilla.org", "incoming.telemetry.mozilla.org", "telemetry.mozilla.org",
    "activity.windows.com", "events.data.microsoft.com", "radar.cedexis.com",
}

BLOCKED_EXTENSIONS = (".mp4", ".webm", ".m3u8", ".ts", ".woff2", ".woff", ".ttf")

class ProxyGuard:
    def request(self, flow: http.HTTPFlow) -> None:
        host = flow.request.pretty_host.lower()
        path = flow.request.path.lower()

        if any(host == d or host.endswith("." + d) for d in PROTECTED_DOMAINS):
            return

        # Check domain suffix or Facebook scontent media CDN
        if "scontent" in host or any(host == d or host.endswith("." + d) for d in BLOCKED_DOMAINS):
            flow.response = http.Response.make(
                204,
                b"",
                {"Content-Type": "text/plain", "X-Proxy-Guard": "Blocked-Analytics"}
            )
            return

        # Check media extensions
        clean_path = path.split("?")[0]
        if clean_path.endswith(BLOCKED_EXTENSIONS):
            flow.response = http.Response.make(
                204,
                b"",
                {"Content-Type": "text/plain", "X-Proxy-Guard": "Blocked-Media"}
            )
            return

addons = [ProxyGuard()]
"#
    .to_string()
}
