//! Puppeteer & mitmproxy Interception Script Generators.

pub(super) fn puppeteer_ts() -> String {
    r#"// [Proxy Guard] Zero-Bandwidth Puppeteer Interceptor (Node.js)
import { Page, HTTPRequest } from 'puppeteer';

const BLOCKED_DOMAINS = [
  'google-analytics.com', 'googletagmanager.com', 'analytics.google.com', 'doubleclick.net',
  'connect.facebook.net', 'pixel.facebook.com', 'fbthirdpartypixel.com',
  'hotjar.com', 'clarity.ms', 'sentry.io', 'bam.nr-data.net', 'newrelic.com',
  'hatch.metaaivm.com', 'gvt1.com', 'ciscobinary.openh264.org', 'scontent.xx.fbcdn.net',
  'events.launchdarkly.com', 'app.launchdarkly.com', 'clientstream.launchdarkly.com',
  'mediavine.com', 'consentmanager.net', 'ingage.tech', 'analytics.tiktok.com',
  'fonts.gstatic.com', 'fonts.googleapis.com', 'fonts.net', 'update.googleapis.com',
  'aus5.mozilla.org', 'online-metrix.net', 'activity.windows.com',
  'events.data.microsoft.com', 'radar.cedexis.com'
];

export async function setupPuppeteerProxyGuard(page: Page, blockImages = true) {
  await page.setRequestInterception(true);

  page.on('request', (request: HTTPRequest) => {
    const url = request.url();
    const type = request.resourceType();

    if (['media', 'font'].includes(type) || (blockImages && type === 'image')) {
      return request.abort();
    }

    const host = new URL(url).hostname.toLowerCase();
    if (BLOCKED_DOMAINS.some(d => host === d || host.endsWith('.' + d))) {
      if (host === 'app.launchdarkly.com') {
        return request.respond({ status: 200, contentType: 'application/json', body: '{}' });
      }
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
#     --ignore-hosts '^(services\.domain\.example|app\.example|.*\.app\.example|auth\.meta\.com):443$'

from mitmproxy import http

BLOCKED_DOMAINS = {
    "google-analytics.com", "googletagmanager.com", "analytics.google.com", "doubleclick.net", "googlesyndication.com",
    "connect.facebook.net", "pixel.facebook.com", "fbthirdpartypixel.com", "analytics.tiktok.com",
    "hotjar.com", "clarity.ms", "smartlook.com", "fullstory.com",
    "sentry.io", "browser-intake-datadoghq.com", "segment.io", "amplitude.com",
    "bam.nr-data.net", "newrelic.com", "hatch.metaaivm.com", "gvt1.com",
    "ciscobinary.openh264.org", "events.launchdarkly.com", "app.launchdarkly.com",
    "clientstream.launchdarkly.com", "mediavine.com", "consentmanager.net", "ingage.tech",
    "fonts.gstatic.com", "fonts.googleapis.com", "fonts.net", "update.googleapis.com",
    "aus5.mozilla.org", "online-metrix.net", "activity.windows.com",
    "events.data.microsoft.com", "radar.cedexis.com",
}

BLOCKED_EXTENSIONS = (".mp4", ".webm", ".m3u8", ".ts", ".woff2", ".woff", ".ttf")

class ProxyGuard:
    def request(self, flow: http.HTTPFlow) -> None:
        host = flow.request.pretty_host.lower()
        path = flow.request.path.lower()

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
